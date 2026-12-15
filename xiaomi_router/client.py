"""HTTP access to a MiWiFi router: the LuCI JSON API, the login hash, the session token file and the automatic
login with the stored password.

Credential chain for a login: 1. the password file ~/.config/xiaomi-router/admin.password (a password
manager or a 600 file), 2. the macOS keychain item (service xiaomi-router, account = router host), 3. getpass
(`login` only). One login attempt per run. When the router refuses a stored password, that is recorded
(login-refused.json) and the same password is never tried again automatically.

Every reply goes through one gate (`Router._json`): a body that is not JSON, JSON that is not an object, code 401
(session expired) and any other non-zero code become errors that name the endpoint (`module/method`), never the URL
(it holds the session token) and never the body (some replies carry passwords).
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
import random
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import fcntl
except ImportError:  # not on Windows; there is no keychain and no second process to race there either
    fcntl = None

from . import keychain
from .errors import AuthRequired, RouterError, Unreachable, UsageError

DEFAULT_ROUTER = "http://192.168.31.1"  # Xiaomi's factory default LAN address
CLOCK = time.time  # the clock nonces are made from (tests replace it)
MAX_BODY = 4 << 20
CALLS = [0]  # authenticated API/page requests attempted in this process (a write checks it to know if one went out)
TOKEN_RE = re.compile(r"[0-9A-Za-z]{8,128}")


# --- files ------------------------------------------------------------------

def config_dir() -> str:
    return os.environ.get("XIAOMI_ROUTER_CONFIG_DIR") or os.path.expanduser("~/.config/xiaomi-router")


def keychain_ignored() -> bool:
    """The keychain belongs to the user, not to a config dir: a run with its own XIAOMI_ROUTER_CONFIG_DIR never reads,
    writes or reports keychain items, so a password stored for another setup is never sent from this one."""
    return bool(os.environ.get("XIAOMI_ROUTER_CONFIG_DIR"))


def router_key(router: str) -> str:
    """A file-name-safe key for a router address: its host[:port] ('192.168.50.1', '192.168.50.1_8080')."""
    return re.sub(r"[^A-Za-z0-9.-]", "_", urllib.parse.urlsplit(router).netloc)


def routers_dir() -> str:
    return os.path.join(config_dir(), "routers")


def registry_path() -> str:
    return os.path.join(config_dir(), "routers.json")


def stok_path(router: str | None = None) -> str:
    """The session token file. With no router: the single-router file `stok` an earlier prototype reads (kept
    in step for the default router); with one: routers/<host>.stok, so one router's session is never read for
    another."""
    return os.path.join(config_dir(), "stok") if router is None else os.path.join(routers_dir(),
                                                                                  router_key(router) + ".stok")


def refused_path() -> str:
    return os.path.join(config_dir(), "login-refused.json")


def password_path(router: str | None = None) -> str:
    """The admin password file (mode 600, no trailing newline). With no router: `admin.password`, written from a
    password manager or by hand, used for the default router only; with one: routers/<host>.password."""
    return os.path.join(config_dir(), "admin.password") if router is None else \
        os.path.join(routers_dir(), router_key(router) + ".password")


def is_loopback(router: str) -> bool:
    """`router` is a loopback address (localhost, 127.x, ::1): a port forward or tunnel made outside this run."""
    host = urllib.parse.urlsplit(router).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def lan_path(router: str) -> str:
    """routers/<host>.lan: for a loopback `router` (a port forward), the LAN address of the unit behind it as this CLI
    last learned it (`init`'s final reply, the address `lan set` sent); the Host header that unit wants."""
    return os.path.join(routers_dir(), router_key(router) + ".lan")


def load_lan(router: str) -> dict | None:
    """{"ip", "source", "time", "routerId", "answered", "verified"} from lan_path (answered / verified: True, False or
    None), or None when missing, unreadable or not an IPv4 address. Text for the --host-header advice only: never part
    of a credential decision."""
    try:
        with open(lan_path(router), encoding="utf-8") as f:
            data = json.load(f)
        ipaddress.IPv4Address(data["ip"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    rec = {k: str(data.get(k) or "") for k in ("ip", "source", "time", "routerId")}
    rec.update({k: data.get(k) if isinstance(data.get(k), bool) else None for k in ("answered", "verified")})
    return rec


def save_lan(router: str, ip: str, source: str, router_id: str | None = None, answered: bool | None = None,
             verified: bool | None = None) -> None:
    """Record the LAN address of the unit behind the loopback `router`: where it came from, the unit's routerId,
    whether the request that set it was answered, whether a request with it as the Host header worked."""
    _write_private(lan_path(router), json.dumps({
        "ip": ip, "source": source, "routerId": router_id, "answered": answered, "verified": verified,
        "time": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=2, sort_keys=True) + "\n")


def _write_private(path: str, text: str, exclusive: bool = False) -> None:
    """Write `text` to `path` (mode 600, its directory 700, and the config dir when the path is in it). By rename, so
    a reader sees the old file or the new one; with `exclusive`, a new file only (O_EXCL: FileExistsError when one is
    there)."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    for private in {d} | ({config_dir()} if path.startswith(os.path.join(config_dir(), "")) else set()):
        os.chmod(private, 0o700)
    if exclusive:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(path)
            raise
        return
    tmp = "%s.tmp%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())  # on disk before the rename: a crash leaves the old file or the whole new one
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)  # a reader sees the old file or the new one, never half of it
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


@contextlib.contextmanager
def login_lock():
    """An exclusive lock across processes (flock on `login.lock`) held from the refusal check to the recorded
    result, so parallel runs make one login attempt, not one each."""
    if fcntl is None:
        yield
        return
    d = config_dir()
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(d, "login.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the lock


def _binding(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:16]


def _saved() -> tuple:
    """(token, router it belongs to) from the token file, or (None, None).

    `stok` holds only the token on one line, as an earlier prototype writes and reads it. `stok.router` says
    which router the token is for, with a short hash of the token: when the token was rewritten by something else
    (the prototype), the binding no longer matches and the token counts for the default router."""
    try:
        with open(stok_path()) as f:
            token = f.read().strip()
    except OSError:
        return None, None
    if not TOKEN_RE.fullmatch(token):
        return None, None
    try:
        with open(stok_path() + ".router") as f:
            router, digest = (f.read().split() + ["", ""])[:2]
    except OSError:
        router, digest = "", ""
    return token, (router if router and digest == _binding(token) else DEFAULT_ROUTER)


def _read_token(path: str):
    try:
        with open(path) as f:
            token = f.read().strip()
    except OSError:
        return None
    return token if TOKEN_RE.fullmatch(token) else None


def load_session(router: str) -> str | None:
    """The saved token for this router, or None. routers/<host>.stok first; else the single-router file when it
    says (stok.router) it belongs to this router."""
    token = _read_token(stok_path(router))
    if token:
        return token
    token, saved_for = _saved()
    return token if token and saved_for == router else None


def session_router() -> str | None:
    return _saved()[1]


def save_session(router: str, token: str) -> None:
    if not TOKEN_RE.fullmatch(token or ""):
        raise RouterError("xqsystem/login: unexpected reply (the token is not a plain alphanumeric string)")
    _write_private(stok_path(router), token + "\n")
    if router == DEFAULT_ROUTER:  # the prototype reads this one
        _write_private(stok_path(), token + "\n")
        _write_private(stok_path() + ".router", "%s %s\n" % (router, _binding(token)))


def drop_session(router: str | None = None) -> bool:
    """Delete the token file(s): this router's (and the single-router file when it belongs to it); with no router,
    the single-router file."""
    removed = False
    if router is not None:
        with contextlib.suppress(FileNotFoundError):
            os.remove(stok_path(router))
            removed = True
        if _saved()[1] != router:
            return removed
    with contextlib.suppress(FileNotFoundError):
        os.remove(stok_path() + ".router")
    with contextlib.suppress(FileNotFoundError):
        os.remove(stok_path())
        removed = True
    return removed


# --- which unit a stored password / session belongs to (routers/<host>.unit) ----------------------------------------
#
# Several units can answer at one address over time (every factory unit is 192.168.31.1). The stored password file,
# the keychain item and the session of an address are each bound to the unit they were made for (keys "password",
# "keychain", "session"): its init_info `routerId` and `hardware` (and, for a unit that reports no routerId, the MAC of
# misystem/router_info). A later run that finds another unit at that address, or a unit in factory state, does not
# send them. An unbound one (files from before 0.4.1) is refused when another binding of the address names another
# unit; at the default address (where every Xiaomi unit answers) it is refused altogether until an explicit `login`
# binds it; elsewhere it is used and bound once a request with it succeeded. The default router's shared
# admin.password has its own binding file, admin.unit, so a routers/<host>.password that shadows it, and moves away
# with `lan set`, never changes it.

def unit_path(router: str | None = None) -> str:
    """routers/<host>.unit; with no router: admin.unit, the binding of the shared admin.password."""
    return os.path.join(config_dir(), "admin.unit") if router is None else \
        os.path.join(routers_dir(), router_key(router) + ".unit")


def load_unit(router: str | None) -> dict:
    """{"password": {...}, "session": {...}} (each {"routerId", "hardware"}); {} when missing or unreadable."""
    try:
        with open(unit_path(router), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else {}


def unit_of(info: dict) -> dict:
    rid, hw = info.get("routerId"), info.get("hardware")
    return {"routerId": rid if isinstance(rid, str) and rid else None,
            "hardware": hw if isinstance(hw, str) and hw else None}


def is_bound(bound: dict | None) -> bool:
    """A binding that names one unit: a routerId, or (a unit that reports none) a MAC. Hardware alone does not."""
    return bool(bound and (bound.get("routerId") or bound.get("mac")))


def save_unit(router: str | None, kind: str, unit: dict | None) -> None:
    """Record (or with None forget) which unit the stored password / keychain item / session of `router` belongs
    to."""
    data = load_unit(router)
    if unit is None:
        data.pop(kind, None)
    else:
        data[kind] = {"routerId": unit.get("routerId"), "hardware": unit.get("hardware")}
        if unit.get("mac") and not unit.get("routerId"):
            data[kind]["mac"] = unit["mac"]
    if data:
        _write_private(unit_path(router), json.dumps(data, indent=2, sort_keys=True) + "\n")
    else:
        with contextlib.suppress(FileNotFoundError):
            os.remove(unit_path(router))


def unit_mismatch(bound: dict | None, info: dict, mac_now=lambda: None) -> str | None:
    """Why `info` (init_info now) is not the unit `bound` describes, or None. A recorded routerId decides (a unit that
    reports none now counts as another unit); without one, the hardware and a recorded MAC (`mac_now()` reads the
    unit's; unknown counts as another unit)."""
    if not bound:
        return None
    now = unit_of(info)
    if bound.get("routerId"):
        if now["routerId"] == bound["routerId"]:
            return None
        return "it belongs to the unit with routerId %s%s, and the unit there now reports %s" % (
            bound["routerId"], " (%s)" % bound["hardware"] if bound.get("hardware") else "",
            "routerId %s" % now["routerId"] if now["routerId"] else "no routerId")
    if bound.get("hardware") and now["hardware"] and bound["hardware"] != now["hardware"]:
        return "it belongs to a %s unit, and the unit there now is a %s" % (bound["hardware"], now["hardware"])
    if bound.get("mac"):
        mac = mac_now()
        if mac != bound["mac"]:
            return "it belongs to the unit with LAN MAC %s, and the unit there now reports %s" % (
                bound["mac"], "MAC %s" % mac if mac else "no MAC (misystem/router_info)")
    return None


def describe_unit(info: dict) -> str:
    """One line naming the unit init_info describes: routerId, hardware, model, name, firmware, factory or set up."""
    def t(k):
        return _text(info.get(k)) if isinstance(info.get(k), str) else ""
    rid = t("routerId")
    return "routerId %s, %s%s%s, firmware %s, %s" % (
        rid or "NOT REPORTED", t("hardware") or "?", " (%s)" % t("displayName") if t("displayName") else "",
        ", name '%s'" % t("routername") if t("routername") else "", t("romversion") or "?",
        "factory state (inited 0)" if str(info.get("inited")) == "0" else "set up")


# --- the routers registry (names for addresses; no secrets) ---------------------------------------------------------

NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")


def load_registry() -> dict:
    try:
        with open(registry_path(), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, dict) and isinstance(v.get("url"), str)} \
        if isinstance(data, dict) else {}


def save_registry(data: dict) -> None:
    if data:
        _write_private(registry_path(), json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    else:
        with contextlib.suppress(FileNotFoundError):
            os.remove(registry_path())


def labels_path() -> str:
    return os.path.join(config_dir(), "labels.json")


def load_labels() -> dict:
    """{MAC (upper case, ':'): label}; {} when the file is missing or cannot be read (labels are only names)."""
    try:
        with open(labels_path(), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return {k.strip().upper().replace("-", ":"): v for k, v in data.items() if isinstance(k, str) and
            isinstance(v, str)} if isinstance(data, dict) else {}


def save_labels(data: dict) -> None:
    if data:
        _write_private(labels_path(), json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    else:
        with contextlib.suppress(FileNotFoundError):
            os.remove(labels_path())


def resolve_router(value: str) -> str:
    """A registry name becomes its URL; anything else is taken as an address."""
    entry = load_registry().get((value or "").strip())
    return entry["url"] if entry else value


def fingerprint(source: str, password: str) -> str:
    """Identifies a stored password in the refusal record without keeping it: sha256 over source and password."""
    return hashlib.sha256(("xiaomi-router/%s\0%s" % (source, password)).encode("utf-8")).hexdigest()[:32]


def _load_refusals() -> tuple:
    """(records, readable). A missing file is an empty record; a file that cannot be read or parsed is NOT: the
    caller must treat every stored password as refused (fail closed) until a person looks at it."""
    try:
        with open(refused_path(), encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}, True
    except (OSError, ValueError):
        return {}, False
    return (data, True) if isinstance(data, dict) else ({}, False)


def refusal(source: str, password: str) -> dict | None:
    """The record that stops logins with this stored password (same source, same password, any router address),
    or a synthetic one when login-refused.json is unreadable."""
    data, ok = _load_refusals()
    if not ok:
        return {"time": "unknown", "kind": "unreadable", "source": source,
                "reply": "%s cannot be read; delete it once you have checked the stored password" % refused_path()}
    rec = data.get("%s:%s" % (source, fingerprint(source, password)))
    return rec if isinstance(rec, dict) else None


def refusals() -> dict:
    """Every record (for `credentials`); {} when the file is missing or unreadable."""
    return _load_refusals()[0]


def clear_refusal(source: str, password: str) -> None:
    """Forget the record of this stored password (it logged in, or a person asked for another try)."""
    _set_refusal("%s:%s" % (source, fingerprint(source, password)), None)


def _set_refusal(key: str, record: dict | None) -> None:
    data, ok = _load_refusals()
    if not ok:
        return  # unreadable: leave it alone, everything stays blocked
    if record is None:
        if key not in data:
            return
        del data[key]
    else:
        data[key] = record
    if data:
        _write_private(refused_path(), json.dumps(data, indent=2, sort_keys=True) + "\n")
    else:
        with contextlib.suppress(FileNotFoundError):
            os.remove(refused_path())


# --- router address and login hash -------------------------------------------

def normalize_router(url: str) -> str:
    """http(s)://HOST[:PORT] with nothing else; a bare host or IP gets http://."""
    url = (url or "").strip()
    if "://" not in url:
        url = "http://" + url
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password or p.query or p.fragment \
            or p.path not in ("", "/"):
        raise UsageError("--router must look like http://192.168.31.1 (scheme, host and optional port only)")
    try:
        port = p.port
    except ValueError:
        raise UsageError("--router has an invalid port")
    host = p.hostname.rstrip(".") if ":" not in p.hostname else "[%s]" % p.hostname
    if port == {"http": 80, "https": 443}[p.scheme]:
        port = None
    return "%s://%s%s" % (p.scheme, host.lower(), ":%d" % port if port else "")


def router_account(router: str) -> str:
    """The keychain account for a router: its host[:port]."""
    return urllib.parse.urlsplit(router).netloc


def sha(text: str, sha256: bool) -> str:
    return (hashlib.sha256 if sha256 else hashlib.sha1)(text.encode("utf-8")).hexdigest()


def hash_password(password: str, key: str, nonce: str, sha256: bool) -> str:
    """MiWiFi login hash: sha256(nonce + sha256(password + key)) when newEncryptMode is 1, else the same with sha1."""
    return sha(nonce + sha(password + key, sha256), sha256)


def make_nonce(device_id: str, now: float | None = None, rand: int | None = None) -> str:
    """`0_<deviceId>_<unix time>_<random 0-9999>` (type 0 = web client), as the router's own login page builds it."""
    return "0_%s_%d_%d" % (device_id, int(CLOCK() if now is None else now),
                           random.randint(0, 9999) if rand is None else rand)


def parse_login_page(html: str) -> tuple:
    """(key, deviceId, page_says_sha256) from /cgi-bin/luci/web; key/deviceId are None when not found."""
    key = re.search(r"key:\s*['\"]([0-9a-fA-F]{8,})['\"]", html)
    dev = re.search(r"deviceId\s*=\s*['\"]([^'\"]+)['\"]", html)
    new_mode = re.search(r"newEncryptMode\s*=\s*['\"]?1\b", html) is not None
    return (key.group(1) if key else None, dev.group(1) if dev else None, new_mode)


def parse_login_iv(html: str):
    """The hex IV of the login page's GLOBALCONFIG (used by the wizard's password encryption), or None."""
    m = re.search(r"iv:\s*['\"]([0-9a-fA-F]{32})['\"]", html)
    return m.group(1) if m else None


def safari_urls() -> list:
    """URLs of every Safari tab (macOS, osascript). Replaced in tests."""
    import subprocess
    if sys.platform != "darwin":
        raise RouterError("stok-from-safari needs macOS (Safari and osascript)")
    try:
        p = subprocess.run(["osascript", "-e", 'tell application "Safari" to get URL of every tab of every window'],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise RouterError("osascript: %s" % e)
    if p.returncode != 0:
        raise RouterError("could not read Safari's tabs (%s)" % ((p.stderr or "").strip()[:200] or "osascript failed"))
    return [u.strip() for u in (p.stdout or "").split(",") if u.strip()]


# --- HTTP ---------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # a 3xx comes back as an HTTPError with its status


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


class Router:
    """One router at `url`. `call` (API) and `page` (web UI HTML) use the saved session; with none, or when the router
    answers code 401, they log in once with the stored password (password file, else keychain) unless that password
    was refused before, then repeat the request once. At most one login per run (per Router object)."""

    def __init__(self, url: str = DEFAULT_ROUTER, timeout: float = 15.0):
        self.url = normalize_router(url)
        self.timeout = timeout
        self.token = None
        self.login_tried = False  # one login attempt per run, whatever started it
        self.auto_logged_in = False
        self.host_header = None  # Host header to send (auto: router.miwifi.com after a factory unit's redirect)
        self.host_auto = False  # True: host_header was set by that redirect, not given (--host-header)
        self.ok_replies = 0  # replies that passed _json (HTTP 200, JSON, code 0)
        self.lan_recorded = False  # True: this run recorded routers/<host>.lan itself (init, lan set)
        self.connect_url = None  # where to connect when that differs from `url` (--via, --proxy-command)
        self.password_file = None  # the file the stored password came from
        self.no_auto = False  # True: never log in by itself (the extras of `status`)
        self.no_stored = False  # True: never load a stored session or password (init on a factory unit)
        self.info = None  # init_info, read once per run when a binding is checked
        self.mac = None  # misystem/router_info's MAC, read once when a binding without a routerId is checked
        self.foreign_token = None  # a saved session that is not used here (another unit's, or unbound): never adopted
        self.unbound_session = None  # a saved session in use that has no binding yet: bound once a request succeeds
        self.session_skipped = None  # why a saved session was not used
        self.expected_router_id = None  # --expect-router-id, checked before anything else is sent

    # raw HTTP
    def _open(self, path: str, form=None, timeout: float | None = None, raw: bool = False) -> tuple:
        """(HTTP status, text); with `raw`, the body of a 200 as bytes (at most MAX_BODY + 1, so a caller can tell
        a body that was cut). `form` is a dict (url-encoded here) or an already url-encoded str."""
        body = None if form is None else (form if isinstance(form, str) else urllib.parse.urlencode(form)).encode()
        req = urllib.request.Request((self.connect_url or self.url) + path, data=body,
                                     headers={"Accept": "application/json, */*"})
        host = self.host_header or (urllib.parse.urlsplit(self.url).netloc if self.connect_url else None)
        if host:
            req.add_header("Host", host)
        try:
            with _OPENER.open(req, timeout=timeout or self.timeout) as r:
                if raw:
                    return r.status, r.read(MAX_BODY + 1)
                return r.status, r.read(MAX_BODY).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location", "") if e.headers else ""
            if 300 <= e.code < 400 and "miwifi.com" in loc and not self.host_header:
                # a factory unit redirects every request whose Host is not its own name: use that name (nothing was
                # processed, so repeating the request is safe)
                self.host_header, self.host_auto = "router.miwifi.com", True
                return self._open(path, form, timeout, raw)
            try:
                text = e.read(MAX_BODY).decode("utf-8", "replace")
            except Exception:
                text = ""
            return e.code, text
        except http.client.InvalidURL:
            raise Unreachable("router %s did not answer (invalid request URL)" % self.url)  # the URL holds the token
        except (urllib.error.URLError, socket.timeout, ConnectionError, OSError, http.client.HTTPException) as e:
            reason = getattr(e, "reason", e)
            raise Unreachable("router %s did not answer (%s)" % (self.url, reason))

    def _http(self, what: str, status: int) -> str:
        """`what: HTTP N`. A set-up router behind a port forward answers only when the Host header is its LAN address
        (RN06 2.0.61, seen live: Host 127.0.0.1:PORT gets HTTP 502, router.miwifi.com 400): for a loopback address
        without --host-header, a 400 or 502 names the fix, with the LAN address only when this CLI learned it."""
        text = "%s: HTTP %d" % (what, status)
        if status not in (400, 502) or (self.host_header and not self.host_auto) or not is_loopback(self.url):
            return text
        rec = load_lan(self.url)
        if rec:
            facts = ["recorded for routerId %s" % rec["routerId"] if rec["routerId"] else "no routerId recorded"]
            for k in ("answered", "verified"):
                if rec[k] is not None:
                    facts.append(k if rec[k] else "not " + k)
            lan = "%s (%s; %s, %s; check it is this unit's)" % (rec["ip"], rec["source"], ", ".join(facts), rec["time"])
        else:
            lan = "<LAN address> (the unit's address on its own LAN; this CLI has not learned it for %s)" % self.url
        return text + ("; %s is a loopback address (a port forward or tunnel): a set-up router answers only when the "
                       "Host header is its LAN address. Add --host-header %s, or reach it with --via / "
                       "--proxy-command" % (self.url, lan))

    def _json(self, endpoint: str, path: str, form: dict | None = None, auth: bool = False,
              timeout: float | None = None) -> dict:
        status, text = self._open(path, form, timeout)
        if auth and (300 <= status < 400 or status in (401, 403)):
            raise SessionExpired("%s: the session has expired or is not valid (HTTP %d)" % (endpoint, status))
        if status != 200:
            raise (NotReady if status >= 500 else RouterError)(self._http(endpoint, status))
        try:
            data = json.loads(text)
        except ValueError:
            if auth and text.lstrip().startswith("<"):
                raise SessionExpired("%s: the router answered with its login page (session expired)" % endpoint)
            raise NotReady("%s: unexpected reply (not JSON)" % endpoint)
        if not isinstance(data, dict):
            raise RouterError("%s: unexpected reply (a JSON %s, not an object)" % (endpoint, type(data).__name__))
        code = data.get("code", 0)
        try:
            code = int(code)
        except (TypeError, ValueError):
            raise RouterError("%s: unexpected reply (code %r)" % (endpoint, code))
        if code == 401 and auth:
            raise SessionExpired("%s: the session has expired or is not valid (code 401)" % endpoint)
        if code != 0:
            msg = _text(data.get("msg"))
            e = RouterCode("%s: the router answered code %d%s" % (endpoint, code, ": %s" % msg if msg else ""))
            e.code = code
            raise e
        self.ok_replies += 1
        return data

    def note_lan(self) -> None:
        """After a command: a request with an explicitly given IPv4 --host-header worked at this loopback address, so
        that is the LAN address of the unit behind the forward. Record it, with the unit's routerId (routers/<host>.lan:
        text for the --host-header advice only, never part of a credential decision). Not when the command recorded
        the address itself (init, lan set)."""
        if self.lan_recorded or not self.ok_replies or not self.host_header or self.host_auto or \
                not is_loopback(self.url):
            return
        try:
            ipaddress.IPv4Address(self.host_header)
        except ValueError:
            return
        if self.info is None:
            with contextlib.suppress(RouterError):
                self.unit_info()
        rid = unit_of(self.info)["routerId"] if self.info else None
        rec = load_lan(self.url)
        if rec and rec["ip"] == self.host_header and rec["verified"] and rec["routerId"] == (rid or ""):
            return  # nothing new
        with contextlib.suppress(OSError):
            save_lan(self.url, self.host_header, "a request with --host-header %s worked" % self.host_header, rid,
                     None, True)

    # unauthenticated
    def public(self, endpoint: str, form=None) -> dict:
        """GET (or POST when `form` is given) /cgi-bin/luci/api/ENDPOINT without a session."""
        return self._json(endpoint, "/cgi-bin/luci/api/" + endpoint, form)

    def public_file(self, path: str) -> bytes:
        """The bytes of a static file of the web UI (e.g. /init.html, /static/js/...) without a session; at most
        MAX_BODY."""
        status, body = self._open(path, raw=True)
        if status != 200:
            raise RouterError(self._http(path, status))
        if len(body) > MAX_BODY:
            raise RouterError("%s: larger than %d MiB; not saved" % (path, MAX_BODY >> 20))
        return body

    def public_page(self, page: str) -> str:
        """The HTML of /cgi-bin/luci/web/PAGE without a session (init pages of a factory router)."""
        status, text = self._open("/cgi-bin/luci/web/" + page)
        if status != 200:
            raise RouterError(self._http("web/" + page, status))
        return text

    def login_page(self) -> str:
        status, text = self._open("/cgi-bin/luci/web")
        if status != 200:
            raise RouterError(self._http("login page /cgi-bin/luci/web", status))
        return text

    # authenticated
    def call(self, endpoint: str, query: dict | None = None, form=None, auto: bool = True,
             timeout: float | None = None) -> dict:
        """GET (or POST when `form`, a dict or an url-encoded str, is given) /cgi-bin/luci/;stok=TOKEN/api/ENDPOINT."""
        path = endpoint + ("?" + urllib.parse.urlencode(query) if query else "")

        def request():
            try:
                data = self._json(endpoint, "/cgi-bin/luci/;stok=%s/api/%s" % (self.token, path), form, auth=True,
                                  timeout=timeout)
            except (SessionExpired, RouterCode):
                raise  # the router said no: nothing was done
            except RouterError:
                CALLS[0] += 1  # sent, and no usable answer: it may have been done
                raise
            CALLS[0] += 1
            return data
        return self._with_session(request, auto)

    def page(self, page: str, auto: bool = True) -> str:
        """The HTML of /cgi-bin/luci/;stok=TOKEN/web/PAGE (the router's own UI)."""
        def fetch():
            status, text = self._open("/cgi-bin/luci/;stok=%s/web/%s" % (self.token, page))
            if 300 <= status < 400 or status in (401, 403) or _is_login_page(text):
                raise SessionExpired("web/%s: the session has expired or is not valid" % page)
            if status != 200:
                raise RouterError(self._http("web/" + page, status))
            return text
        return self._with_session(fetch, auto)

    def download(self, endpoint: str, auto: bool = True) -> bytes:
        """The raw body of GET /cgi-bin/luci/;stok=TOKEN/api/ENDPOINT: a file the router made (a settings backup), at
        most MAX_BODY bytes. A redirect, 401/403, the login page or JSON with code 401 is an expired session; other
        JSON with a non-zero code is the router's refusal; any other status is an error naming the endpoint only."""
        name = "/".join(endpoint.split("/")[:2])  # MODULE/METHOD: the file name after it is not echoed

        def fetch():
            status, body = self._open("/cgi-bin/luci/;stok=%s/api/%s" % (self.token, endpoint), raw=True)
            if isinstance(body, str):
                body = body.encode("utf-8", "replace")
            if 300 <= status < 400 or status in (401, 403):
                raise SessionExpired("%s: the session has expired or is not valid (HTTP %d)" % (name, status))
            if status != 200:
                raise (NotReady if status >= 500 else RouterError)(self._http(name, status))
            if len(body) > MAX_BODY:
                raise RouterError("%s: larger than %d MiB; not saved" % (name, MAX_BODY >> 20))
            head = body[:64].lstrip()
            if head.startswith(b"<") and _is_login_page(body.decode("utf-8", "replace")):
                raise SessionExpired("%s: the router answered with its login page (session expired)" % name)
            if head.startswith(b"{"):
                try:
                    data = json.loads(body.decode("utf-8"))
                except ValueError:
                    data = None
                if isinstance(data, dict) and "code" in data:
                    code = str(data.get("code"))
                    if code == "401":
                        raise SessionExpired("%s: the session has expired or is not valid (code 401)" % name)
                    if code != "0":
                        raise RouterCode("%s: the router answered code %s%s" % (
                            name, _text(code), ": %s" % _text(data.get("msg")) if _text(data.get("msg")) else ""))
            return body
        return self._with_session(fetch, auto)

    def _with_session(self, request, auto: bool):
        """Run `request` with the session; with none, or on code 401, log in once with the stored password (auto)
        and run it once more."""
        auto = auto and not self.no_auto
        if self.token is None and not self.no_stored:
            token = load_session(self.url)
            if token:
                try:
                    if not self._check_unit("session", "the saved session"):
                        self.unbound_session = token  # bound below, once a request with it succeeded
                except AuthRequired as e:
                    if not auto:
                        raise
                    self.foreign_token = token  # another unit's (or an unbound) session counts as none
                    self.session_skipped = str(e).replace(". Nothing was sent", "")
                    token = None
            self.token = token
        if self.token is None:
            if not auto:
                raise AuthRequired(self._not_logged_in())
            self._auto_login(None)
        try:
            result = request()
            self._bind_session()
            return result
        except SessionExpired as e:
            if not auto or self.login_tried:
                raise AuthRequired(str(e) + ("" if self.no_stored else ". Log in again: `xiaomi-router login`"))
            self._auto_login(str(e))
        try:
            return request()
        except SessionExpired as e:
            raise AuthRequired(str(e) + " right after a login; not logging in again in this run. Log in again: "
                               "`xiaomi-router login`")

    def _not_logged_in(self) -> str:
        other = session_router()
        return ("not logged in to %s%s: run `xiaomi-router login` (uses the stored password, else a person types "
                "it; `--save-to-keychain` keeps a typed one) or `xiaomi-router stok-from-safari`"
                % (self.url, " (%s)" % self.session_skipped if self.session_skipped else
                   " (the saved session is for %s)" % other if other and other != self.url else ""))

    def unit_info(self) -> dict:
        """init_info of the unit at this address, read once per run."""
        if self.info is None:
            self.info = self.public("xqsystem/init_info")
        return self.info

    def refuse_factory(self) -> None:
        """AuthRequired (nothing sent) when the unit here is in factory state: no login of any kind goes to it."""
        if str(self.unit_info().get("inited")) == "0":
            raise AuthRequired("the unit at %s is in factory state (inited 0): it has no admin password of its own yet, "
                               "and a login is not how it is set up. Use `xiaomi-router --router %s init router ...` "
                               "(docs/RUNBOOK-NEW-UNIT.md). Nothing was sent" % (self.url, self.url))

    def unit_mac(self) -> str | None:
        """The unit's MAC from misystem/router_info (no token: the wizard's first read), read once per run; None when
        it cannot be read. Used only for a unit that reports no routerId."""
        if self.mac is None:
            from .commands import _mac_norm
            try:
                d = self.public("misystem/router_info")
                self.mac = _mac_norm(d.get("mac")) or ""
            except RouterError as e:
                if isinstance(e, Unreachable):
                    raise
                self.mac = ""
        return self.mac or None

    def unit_now(self, info: dict | None = None) -> dict:
        """The binding for the unit answering now: routerId and hardware; its MAC when it reports no routerId."""
        unit = unit_of(info if info is not None else self.unit_info())
        if not unit["routerId"]:
            unit["mac"] = self.unit_mac()
        return unit

    def _unit_file(self, kind: str) -> str | None:
        """Whose .unit file holds the binding of `kind`: admin.unit for the shared admin.password, else this
        address's."""
        return None if kind == "password" and self.password_file == password_path() else self.url

    def _bind_session(self) -> None:
        """A saved session that had no binding just worked: bind it to the unit it worked with."""
        if self.unbound_session and self.unbound_session == self.token:
            save_unit(self.url, "session", self.unit_now())
        self.unbound_session = None

    def _check_unit(self, kind: str, what: str, explicit: bool = False) -> bool:
        """AuthRequired (nothing sent) when the stored password file / keychain item / session (`kind`) of this
        address belongs to another unit than the one answering now (another unit at the same address, or a factory
        reset), or the unit answering is in factory state. An unbound one is refused when another binding of this
        address names another unit, and at the default address altogether (every Xiaomi unit answers there) unless
        this is an explicit `login`. Returns True when it is bound to this unit, False when it is unbound but may be
        used (the caller binds it once a request with it succeeded)."""
        info = self.unit_info()
        if str(info.get("inited")) == "0":
            raise AuthRequired("not using %s for %s: the unit there is in factory state (inited 0), so it is not the "
                               "unit it was made for. Nothing was sent" % (what, self.url))
        own = load_unit(self._unit_file(kind)).get(kind)
        why = unit_mismatch(own, info, self.unit_mac)
        if why:
            if kind == "password" and self.password_file == password_path() and self.url == DEFAULT_ROUTER:
                fix = ("write the admin password of the unit there to %s (mode 600): that file is used first" %
                       password_path(self.url))
            elif kind == "password" and self.url == DEFAULT_ROUTER and os.path.exists(password_path()):
                fix = ("if it is the password of a new unit that also answers here (`init --save-password`), leave it: "
                       "`lan set` on that unit moves it away, and then %s is used again; else remove it (and %s), "
                       "then log in" % (password_path(), unit_path(self._unit_file(kind))))
            else:
                fix = "remove it (and %s), then log in" % unit_path(self._unit_file(kind))
            raise AuthRequired("not using %s for %s: %s. Nothing was sent. If this is that unit after a factory reset "
                               "or the stored value is wrong, %s" % (what, self.url, why, fix))
        if is_bound(own):
            return True
        if explicit:
            return False  # `login` binds it once the router took it
        for other, bound in sorted(load_unit(self.url).items()):
            if (other, self._unit_file(kind)) == (kind, self.url) or not is_bound(bound):
                continue
            why = unit_mismatch(bound, info, self.unit_mac)
            if why:
                raise AuthRequired("not using %s for %s: it is not bound to a unit, and the %s of this address %s. "
                                   "Nothing was sent. If it belongs to the unit there now, bind it with an explicit "
                                   "`xiaomi-router --router %s login`" % (
                                       what, self.url, {"session": "saved session", "password": "password file",
                                                        "keychain": "keychain item"}.get(other, other),
                                       why.replace("it belongs", "belongs", 1), self.url))
        if self.url == DEFAULT_ROUTER:
            raise AuthRequired("not using %s for %s: it is not bound to a unit, and every Xiaomi unit answers at this "
                               "address (now: %s). Nothing was sent. If it belongs to that unit, bind it once: "
                               "`xiaomi-router --router %s login`" % (what, self.url, describe_unit(info), self.url))
        return False

    def stored_password(self):
        """(source, password) from the first credential source that has one, else None:
        1. the password file (a password manager or a 600 file), 2. the macOS keychain item."""
        if self.no_stored:
            return None
        paths = [password_path(self.url)] + ([password_path()] if self.url == DEFAULT_ROUTER else [])
        path = next((p for p in paths if os.path.exists(p)), None)
        self.password_file = path
        if path:
            st = os.stat(path)
            if st.st_mode & 0o077:
                raise AuthRequired("%s can be read by other users (mode %o); run `chmod 600 %s`. Nothing was sent"
                                   % (path, st.st_mode & 0o777, path))
            try:
                with open(path, encoding="utf-8") as f:
                    password = f.read().rstrip("\r\n")
            except UnicodeDecodeError:
                raise AuthRequired("%s is not valid UTF-8; nothing was sent" % path)
            if not password:
                raise AuthRequired("%s is empty; nothing was sent" % path)
            return "file", password
        kc = keychain.backend
        if kc.available() and not keychain_ignored():
            password = kc.read(router_account(self.url))
            if password:
                return "keychain", password
        return None

    def blocked(self, source: str, password: str) -> dict | None:
        """The record that stops logins with this stored password."""
        return refusal(source, password)

    def login_stored(self, why: str | None = None, cred: tuple | None = None, retry: bool = False,
                     adopt: bool = True, explicit: bool = False) -> dict:
        """One login with the stored password, under the cross-process lock. AuthRequired when there is none, it was
        refused before (or a login with it got no reply: recorded, never tried again automatically; `retry` is the
        explicit `login --retry-stored`), it is bound to another unit (or unbound where that is refused; `explicit`:
        the `login` command, which may bind an unbound one) or the router refuses it now (recorded). With `adopt`, a
        session another process saved while this one waited for the lock is used instead of logging in."""
        prefix = (why + ". ") if why else ""
        with login_lock():
            if adopt:
                fresh = load_session(self.url)
                if fresh and fresh != self.token and fresh != self.foreign_token:
                    self.token = fresh
                    return {"router": self.url, "hash": None, "source": "session"}
            cred = cred or self.stored_password()
            if cred is None:
                raise AuthRequired(prefix + self._not_logged_in())
            source, password = cred
            where = (self.password_file or password_path(self.url)) if source == "file" else "the keychain item (service %s, account %s)" % (
                keychain.SERVICE, router_account(self.url))
            rec = None if retry else self.blocked(source, password)
            if rec:
                raise AuthRequired(prefix + "Not logging in with %s: %s at %s (%s), and that password is not tried "
                                   "again automatically. Fix it (%s), then run `xiaomi-router login`%s." % (
                                       where, "the router refused it" if rec.get("kind") != "pending" else
                                       "a login with it got no reply (it may have been counted)",
                                       rec.get("time"), rec.get("reply"),
                                       "rewrite the file from a password manager or by hand" if source == "file"
                                       else "`xiaomi-router login --save-to-keychain` types a new one",
                                       " (`--retry-stored` tries the stored one again, once)"
                                       if rec.get("kind") in ("pending", "refused") else ""))
            kind = "password" if source == "file" else "keychain"
            self._check_unit(kind, "the stored password (%s)" % where, explicit=explicit)
            key = "%s:%s" % (source, fingerprint(source, password))
            try:
                result = self.login(password)
            except LoginRefused as e:
                if e.kind != "unknown":  # a 5xx or a non-JSON reply says nothing about the password
                    _set_refusal(key, {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "reply": e.reply, "source": source,
                                       "kind": e.kind, "router": self.url})
                raise AuthRequired(prefix + "The router %s the password from %s (%s). Not retried (the "
                                   "router locks the login after repeated failures); %s." % (
                                       {"refused": "refused", "pending": "gave no answer to",
                                        "unknown": "gave no clear answer to"}[e.kind], where, e.reply, "it will not be tried again automatically until it changes"
                                       if e.kind != "unknown" else "nothing was recorded, but this run does not "
                                       "try again"))
            finally:
                password = None
            _set_refusal(key, None)
            if not is_bound(load_unit(self._unit_file(kind)).get(kind)):  # the router took it: bound to this unit
                save_unit(self._unit_file(kind), kind, self.unit_now())
                result["bound"] = describe_unit(self.unit_info())
            result["source"] = source
            return result

    def _auto_login(self, why: str | None) -> None:
        if self.login_tried:
            raise AuthRequired((why or self._not_logged_in()) + "; already logged in once in this run, not again")
        result = self.login_stored(why)
        if result["source"] == "session":
            return  # another process logged in while this one waited for the lock
        self.auto_logged_in = True
        print("xiaomi-router: logged in to %s with the stored password (%s); session saved"
              % (self.url, result["source"]), file=sys.stderr)

    def login(self, password: str) -> dict:
        """Exactly one login request per run. Raises before sending anything when the login page cannot be read."""
        if self.login_tried:
            raise AuthRequired("already tried to log in once in this run; not again")
        self.refuse_factory()
        info = self.unit_info()
        self.login_tried = True
        key, device_id, page_sha256 = parse_login_page(self.login_page())
        if not key or not device_id:
            raise RouterError("the login page has no key/deviceId (firmware changed?); nothing was sent. Log in "
                              "with a browser and use `xiaomi-router stok-from-safari`")
        mode = info.get("newEncryptMode")
        sha256 = str(mode) == "1" if mode is not None else page_sha256
        nonce = make_nonce(device_id)
        form = {"username": "admin", "password": hash_password(password, key, nonce, sha256), "logtype": "2",
                "nonce": nonce}
        try:
            status, text = self._open("/cgi-bin/luci/api/xqsystem/login", form)
        except Unreachable:
            e = LoginRefused("the login request to %s got no reply; it may have been counted. Not retried" % self.url)
            e.reply, e.kind = "request sent, no reply", "pending"
            raise e
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        token = data.get("token") if isinstance(data, dict) else None
        if status != 200 or not isinstance(data, dict) or str(data.get("code")) != "0" or not isinstance(token, str) \
                or not token:
            reply = _reply(status, data)
            e = LoginRefused("login not accepted by %s (%s). Not retried: the router locks the login after repeated "
                             "failures" % (self.url, reply))
            e.reply = reply
            if status >= 500 or not isinstance(data, dict):
                e.kind = "unknown"  # a server error or a page that is not the API: no verdict on the password
            raise e
        save_session(self.url, token)
        save_unit(self.url, "session", self.unit_now())
        self.token = token
        return {"router": self.url, "hash": "sha256" if sha256 else "sha1"}

    def init_login(self, key: str, device_id: str, sha256: bool, timeout: float | None = None) -> int:
        """The first-run wizard's own login on a factory unit (its home page): GET xqsystem/login as admin with the
        factory password `admin`, `init=1` and `privacy=1` (the wizard's "I agree" box). Exactly one request, never
        retried. `device_id` is the nonce's device field: `init` passes "" as the wizard does (init.js
        `Encrypt.nonceCreat`). Returns the time field of its nonce (the router takes a later nonce only when its time
        is greater)."""
        if self.login_tried:
            raise AuthRequired("already tried to log in once in this run; not again")
        self.login_tried = True
        nonce = make_nonce(device_id)
        query = {"username": "admin", "logtype": 2, "nonce": nonce,
                 "password": hash_password("admin", key, nonce, sha256), "init": 1, "privacy": 1}
        try:
            data = self._json("xqsystem/login", "/cgi-bin/luci/api/xqsystem/login?" + urllib.parse.urlencode(
                query, quote_via=urllib.parse.quote), timeout=timeout)
        except RouterCode as e:
            raise RouterError("the factory login (admin, init=1) was refused (%s); nothing else was sent. Is the unit "
                              "in factory state?" % e)
        except RouterError:
            CALLS[0] += 1  # sent, no usable answer: it may have been taken
            raise
        CALLS[0] += 1
        token = data.get("token")
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise RouterError("xqsystem/login (init=1) answered without a usable token; nothing else was sent")
        self.token = token
        return int(nonce.split("_")[-2])

    def logout(self) -> bool:
        """Ends the session on the router (web/logout); False when it could not be reached."""
        token = load_session(self.url)
        if not token:
            return False
        try:
            self._check_unit("session", "the saved session")
        except RouterError:
            return False  # another unit answers here now (or none): its token is not sent
        try:
            self._open("/cgi-bin/luci/;stok=%s/web/logout" % token)
            return True
        except Unreachable:
            return False


def _is_login_page(html: str) -> bool:
    return "xqsystem/login" in html and re.search(r"deviceId\s*=", html) is not None


def _text(v) -> str:
    """A message from the router as data: control characters replaced (commands._str), at most 200 characters."""
    from .commands import _str
    return _str(v)[:200] if isinstance(v, str) else ""


def _reply(status: int, data) -> str:
    if not isinstance(data, dict):
        return "HTTP %d, not a JSON object" % status
    msg = _text(data.get("msg"))
    return "code %s%s" % (_text(str(data.get("code"))), ", %s" % msg if msg else "") + \
        ("" if status == 200 else ", HTTP %d" % status)


class RouterCode(RouterError):
    """The router answered with a non-zero code: it refused, so the request changed nothing."""
    code = None  # the code it answered


class NotReady(RouterError):
    """HTTP 5xx, or a reply that is not JSON: the router (or its web server) may be starting up."""


class SessionExpired(AuthRequired):
    pass


class LoginRefused(AuthRequired):
    reply = ""
    kind = "refused"  # "refused" (the router said no), "pending" (sent, no reply) or "unknown" (5xx / not JSON)
