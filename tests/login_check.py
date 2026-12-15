"""Offline checks of the login: hash vectors computed outside Python (shasum), both encrypt modes, one attempt only,
the credential chain (password file, keychain, typed), the refusal record, session expiry, stok-from-safari, logout,
and the keychain wrapper's use of `security` (password on stdin, never argv)."""
import json
import os
import subprocess
import sys
import time

import _env
from _env import CONFIG, run
from fakerouter import DEVICE_ID, KEY, PASSWORD, FakeRouter

from xiaomi_router import client, keychain
from xiaomi_router.errors import RouterError

# --- hash vectors: printf '%s' ... | shasum -a 256 / -a 1 (see tests/README in docs/API-NOTES.md) -------------------
NONCE = "0_02:00:00:00:00:01_1700000000_1234"
assert client.make_nonce(DEVICE_ID, now=1700000000, rand=1234) == NONCE
assert client.hash_password(PASSWORD, KEY, NONCE, True) == \
    "4e11f755fd4c894c6c1b4393a7e088a136e807e130d9a36743c3283d4cb8a90e"
assert client.hash_password(PASSWORD, KEY, NONCE, False) == "e80687fe1bbef19cdf9f243e233a9757fd68bbf8"
key, dev, s256 = client.parse_login_page(FakeRouter()._page())
assert (key, dev, s256) == (KEY, DEVICE_ID, True), (key, dev, s256)
assert client.parse_login_page("<html>no key</html>") == (None, None, False)
assert client.normalize_router("192.168.31.1") == "http://192.168.31.1"
assert client.normalize_router("http://192.168.31.1/") == "http://192.168.31.1"
assert client.router_account("http://127.0.0.1:8080") == "127.0.0.1:8080"
for bad in ("ftp://x", "http://h/path", "http://u:p@h", "http://h?x=1"):
    try:
        client.normalize_router(bad)
        raise AssertionError(bad)
    except RouterError as e:
        assert e.exit_code == 2


def files():
    return sorted(os.listdir(CONFIG)) if os.path.isdir(CONFIG) else []


def write_pw(text, mode=0o600, url=None):
    """The stored password of router `url` (default: the current `fake`): routers/<host>.password."""
    path = client.password_path(url or fake.url)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    if os.path.exists(path):
        os.remove(path)  # a rewrite, as a password manager does: new inode and mtime
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


def clean(*texts):
    for t in texts:
        assert PASSWORD not in t, "the password leaked"


# --- typed login, both modes ---------------------------------------------------------------------------------
for mode, expect in ((1, "sha256"), (0, "sha1"), (None, "sha1")):
    _env.reset_config()
    fake = FakeRouter(encrypt=mode).start()
    rc, out, err = run(["--router", fake.url, "--json", "login"], tty=True, password=PASSWORD)
    assert rc == 0, (mode, rc, out, err)
    assert json.loads(out)["hash"] == expect and json.loads(out)["source"] == "typed"
    assert fake.login_attempts == 1
    clean(out, err)
    st = os.stat(client.stok_path(fake.url))
    assert st.st_mode & 0o777 == 0o600 and os.stat(CONFIG).st_mode & 0o777 == 0o700
    token = open(client.stok_path(fake.url)).read().strip()  # one line
    assert token in fake.tokens and open(client.stok_path(fake.url)).read() == token + "\n"
    assert client.load_session(fake.url) == token and not os.path.exists(client.stok_path())  # not the default router
    fake.stop()

fake = FakeRouter().start()
R = ["--router", fake.url]

# refused typed login: one request, exit 4, no token, no refusal record (a person is there)
_env.reset_config()
rc, out, err = run(R + ["login"], tty=True, password="wrong")
assert rc == 4 and fake.login_attempts == 1 and "Not retried" in err, (rc, err)
assert files() == [], files()
# no terminal: exit 3, nothing sent, no prompt
before = len(fake.log)
rc, out, err = run(R + ["login"])
assert rc == 3 and fake.login_attempts == 1 and len(fake.log) == before and run.prompts == []
rc, out, err = run(R + ["--no-input", "login"], tty=True, password=PASSWORD)
assert rc == 3 and fake.login_attempts == 1 and run.prompts == []
# a login page without the key: nothing is posted
fake.page_has_key = False
rc, out, err = run(R + ["login"], tty=True, password=PASSWORD)
assert rc == 1 and fake.login_attempts == 1 and "nothing was sent" in err, err
fake.page_has_key = True

# --- session expiry: code 401, nothing stored -> exit 4 ---------------------------------------------------------
rc, out, err = run(R + ["login"], tty=True, password=PASSWORD)
assert rc == 0 and fake.login_attempts == 2
assert run(R + ["devices"])[0] == 0
fake.expire()
rc, out, err = run(R + ["devices"])
assert rc == 4 and "code 401" in err and fake.login_attempts == 2, (rc, err)
rc, out, err = run(R + ["--json", "status"])  # status reports an expired session, needs no login
assert rc == 0 and json.loads(out)["session"] == "expired"

# --- password file (first source) ------------------------------------------------------------------------------
_env.reset_config()
write_pw(PASSWORD)
rc, out, err = run(R + ["devices"])  # no session: one automatic login
assert rc == 0 and fake.login_attempts == 3 and "stored password (file)" in err, (rc, err)
clean(out, err)
fake.expire()
rc, out, err = run(R + ["devices"])  # code 401: one automatic login, the request repeated once
assert rc == 0 and fake.login_attempts == 4, (rc, err)
fake.expire()
fake.accept_tokens = False  # the new session is refused too: no second login in the same run
rc, out, err = run(R + ["devices"])
assert rc == 4 and fake.login_attempts == 5 and "Log in again" in err, (rc, err)
fake.accept_tokens = True
rc, out, err = run(R + ["login"], tty=True, password="typed-not-used")
assert rc == 0 and run.prompts == [] and fake.login_attempts == 6  # `login` uses the file, no prompt
# a wrong password in the file: refused once, recorded, never tried again until the file changes
fake.expire()
write_pw("wrong")
rc, out, err = run(R + ["devices"])
assert rc == 4 and fake.login_attempts == 7 and "refused the password" in err, (rc, err)
assert "login-refused.json" in files()
for argv in (["devices"], ["login"], ["portfwd", "list"]):
    rc, out, err = run(R + argv, tty=True)
    assert rc == 4 and fake.login_attempts == 7 and "not tried again" in err, (argv, rc, err)
rc, out, err = run(R + ["--json", "credentials", "status"])
cs = json.loads(out)
assert rc == 0 and cs["source"] == "file" and cs["auto_login"] == "off" and cs["refused"]["source"] == "file"
time.sleep(0.01)
write_pw(PASSWORD)  # rewritten (by a password manager): one new attempt
rc, out, err = run(R + ["devices"])
assert rc == 0 and fake.login_attempts == 8, (rc, err)
# a password file other users can read is not used
write_pw(PASSWORD, 0o644)
fake.expire()
rc, out, err = run(R + ["devices"])
assert rc == 4 and fake.login_attempts == 8 and "chmod 600" in err, err
os.remove(client.password_path(fake.url))
# credentials status never shows the password
write_pw(PASSWORD)
rc, out, err = run(R + ["credentials", "status"])
rc2, out2, err2 = run(R + ["--json", "credentials"])
assert rc == 0 and rc2 == 0 and "present (mode 600)" in out
clean(out, err, out2, err2)
os.remove(client.password_path(fake.url))

# --- keychain (second source), through an injected fake ----------------------------------------------------------
_env.reset_config()
kc = _env.fresh_keychain()
account = client.router_account(fake.url)
rc, out, err = run(R + ["login", "--save-to-keychain"], tty=True, password="wrong")
assert rc == 4 and kc.items == {} and fake.login_attempts == 9  # refused: nothing stored
rc, out, err = run(R + ["login", "--save-to-keychain"], tty=True, password=PASSWORD)
assert rc == 0 and kc.items == {account: PASSWORD} and fake.login_attempts == 10, (rc, err)
clean(out, err)
fake.expire()
rc, out, err = run(R + ["dhcp", "list"])
assert rc == 0 and fake.login_attempts == 11 and "stored password (keychain)" in err, err
kc.items[account] = "wrong"  # changed outside the tool
fake.expire()
rc, out, err = run(R + ["devices"])
assert rc == 4 and fake.login_attempts == 12
rc, out, err = run(R + ["devices"])
assert rc == 4 and fake.login_attempts == 12 and "login --save-to-keychain" in err, err
rc, out, err = run(R + ["login", "--save-to-keychain"], tty=True, password=PASSWORD)  # types a new one
assert rc == 0 and fake.login_attempts == 13 and kc.items[account] == PASSWORD
assert client.refusal("keychain", PASSWORD) is None  # the new password has no record (the old one keeps its own)
fake.expire()
assert run(R + ["devices"])[0] == 0 and fake.login_attempts == 14
rc, out, err = run(R + ["--json", "credentials", "status"])
assert json.loads(out)["source"] == "keychain" and json.loads(out)["auto_login"] == "on"
clean(out, err)
rc, out, err = run(R + ["--json", "login", "--forget"])
assert rc == 0 and json.loads(out)["keychain_item_removed"] is True and kc.items == {}
# no keychain on this system: --save-to-keychain stops before the prompt
_env.fresh_keychain(available=False)
rc, out, err = run(R + ["login", "--save-to-keychain"], tty=True, password=PASSWORD)
assert rc == 1 and run.prompts == [] and fake.login_attempts == 14 and "macOS" in err
rc, out, err = run(R + ["--json", "credentials"])
assert json.loads(out)["keychain"]["available"] is False
_env.fresh_keychain()

# --- the refusal record: per stored password, not per address; fail closed; atomic; locked ------------------------
def attempts_of(*routers):
    return sum(f.login_attempts for f in routers)


assert client.normalize_router("http://Router.Example:80/") == client.normalize_router("http://router.example.") \
    == "http://router.example" and client.normalize_router("https://h:443") == "https://h" \
    and client.normalize_router("http://h:8080") == "http://h:8080"
_env.reset_config()
a, b = FakeRouter().start(), FakeRouter().start()
write_pw("wrong", url=a.url)
assert run(["--router", a.url, "devices"])[0] == 4 and a.login_attempts == 1
rec = open(os.path.join(CONFIG, "login-refused.json")).read()
assert "wrong" not in rec and json.loads(rec)  # a fingerprint, never the password
# the same password in another router's file is refused there too (same fingerprint) without a request
write_pw("wrong", url=b.url)
rc, out, err = run(["--router", b.url, "devices"])
assert rc == 4 and b.login_attempts == 0 and "not tried again" in err, err
assert run(["--router", a.url.replace("127.0.0.1", "127.0.0.1") + "/", "devices"])[0] == 4 and a.login_attempts == 1
assert [f for f in files() if ".tmp" in f] == []  # written by rename, nothing left behind
# a second source keeps its own record (the file one is not overwritten)
os.remove(client.password_path(a.url))
kc = _env.fresh_keychain()
kc.items[client.router_account(a.url)] = "also-wrong"
assert run(["--router", a.url, "devices"])[0] == 4 and a.login_attempts == 2
assert sorted(k.split(":")[0] for k in json.load(open(os.path.join(CONFIG, "login-refused.json")))) == \
    ["file", "keychain"]
write_pw("wrong", url=b.url)  # the refused file password is still refused after the keychain one was recorded
assert run(["--router", b.url, "devices"])[0] == 4 and b.login_attempts == 0
# an unreadable or truncated record fails closed: nothing is sent
for junk in ("{", "", "[]", '{"file:abc": '):
    with open(os.path.join(CONFIG, "login-refused.json"), "w") as f:
        f.write(junk)
    write_pw(PASSWORD, url=b.url)
    rc, out, err = run(["--router", b.url, "devices"])
    assert rc == 4 and b.login_attempts == 0 and "cannot be read" in err, (junk, rc, err)
    cs = json.loads(run(["--router", b.url, "--json", "credentials"])[1])
    assert cs["auto_login"] == "off", cs
os.remove(os.path.join(CONFIG, "login-refused.json"))
assert run(["--router", b.url, "devices"])[0] == 0 and b.login_attempts == 1
a.stop()
b.stop()

# a login whose reply never came is recorded as pending: not retried until `login --retry-stored`
_env.reset_config()
fake = FakeRouter().start()
R = ["--router", fake.url]
write_pw(PASSWORD)
fake.login_drop = 1
rc, out, err = run(R + ["devices"])
assert rc == 4 and fake.login_attempts == 1 and "no answer" in err, (rc, err)
assert [v["kind"] for v in json.load(open(os.path.join(CONFIG, "login-refused.json"))).values()] == ["pending"]
for argv in (["devices"], ["login"]):
    rc, out, err = run(R + argv, tty=True)
    assert rc == 4 and fake.login_attempts == 1 and "no reply" in err and "--retry-stored" in err, (argv, rc, err)
assert json.loads(run(R + ["--json", "credentials"])[1])["auto_login"] == "off"
rc, out, err = run(R + ["login", "--retry-stored"], tty=True)
assert rc == 0 and fake.login_attempts == 2 and "login-refused.json" not in files(), (rc, err)
# a server error or a page that is not JSON is no verdict on the password: not recorded, but one try per run
fake.expire()
fake.override["xqsystem/login"] = "<html>502</html>"
rc, out, err = run(R + ["devices"])
assert rc == 4 and len(fake.sent("xqsystem/login")) == 3 and "login-refused.json" not in files(), (rc, err)
del fake.override["xqsystem/login"]
assert run(R + ["devices"])[0] == 0 and len(fake.sent("xqsystem/login")) == 4  # tried again in a new run

# parallel runs: one attempt with a wrong password, one login with the right one (the others use its session)
def parallel(n=4):
    env = dict(os.environ, XIAOMI_ROUTER_CONFIG_DIR=CONFIG)
    ps = [subprocess.Popen([sys.executable, "-I", "-B", os.path.join(_env.ROOT, "bin", "xiaomi-router"), "--router",
                            fake.url, "--no-input", "devices"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, env=env, text=True) for _ in range(n)]
    return [(p.wait(timeout=60), p.stdout.read(), p.stderr.read()) for p in ps]


_env.reset_config()
write_pw("wrong")
n = fake.login_attempts
res = parallel()
assert fake.login_attempts == n + 1 and all(r[0] == 4 for r in res), (fake.login_attempts - n, res)
_env.reset_config()
write_pw(PASSWORD)
n = fake.login_attempts
res = parallel()
assert fake.login_attempts == n + 1 and all(r[0] == 0 for r in res), (fake.login_attempts - n, res)

# credentials: a file other users can read, an empty one and one that is not UTF-8 are not "on"
for text, mode, word in ((PASSWORD, 0o644, "mode 644"), ("", 0o600, "empty"), (None, 0o600, "UTF-8")):
    _env.reset_config()
    path = write_pw(PASSWORD if text is None else text, mode)
    if text is None:
        with open(path, "wb") as f:
            f.write(b"\xff\xfe\x80pw")
    cs = json.loads(run(R + ["--json", "credentials"])[1])
    assert cs["auto_login"] == "off" and word in cs["auto_login_detail"], (word, cs)
    n = fake.login_attempts
    rc, out, err = run(R + ["devices"])
    assert rc == 4 and fake.login_attempts == n and "0xff" not in err and "0x80" not in err, (word, rc, err)
_env.reset_config()

# token shape and URL errors never echo the token
assert client.TOKEN_RE.fullmatch("abcdef0123456789\n") is None and client.TOKEN_RE.fullmatch("abcdef0123456789")
rt = client.Router(fake.url)
rt.token = "abcdef01\x7f23456789"
try:
    rt.call("misystem/status", auto=False)
    raise AssertionError("control character in the token accepted")
except RouterError as e:
    assert "abcdef01" not in str(e) and "23456789" not in str(e), str(e)

# --- stok-from-safari ---------------------------------------------------------------------------------------------
_env.reset_config()
good = fake.new_token()
client.safari_urls = lambda: ["https://example.com/", "%s/cgi-bin/luci/;stok=%s/web/home" % (fake.url, good)]
rc, out, err = run(R + ["stok-from-safari"])
assert rc == 0 and client.load_session(fake.url) == good, (rc, err)
client.safari_urls = lambda: ["%s/cgi-bin/luci/;stok=%s/web/home" % (fake.url, "f" * 32)]
rc, out, err = run(R + ["stok-from-safari"])
assert rc == 4 and "expired" in err and not os.path.exists(client.stok_path(fake.url))
client.safari_urls = lambda: ["http://192.0.2.9/cgi-bin/luci/;stok=%s/web/home" % good]
assert run(R + ["stok-from-safari"])[0] == 4

# --- logout --------------------------------------------------------------------------------------------------------
client.save_session(fake.url, good)
rc, out, err = run(R + ["--json", "logout"])
d = json.loads(out)
assert rc == 0 and d["router_logout"] and d["token_file_removed"] and good not in fake.tokens
assert fake.sent("web/logout")
assert run(R + ["logout"])[0] == 0  # nothing to end

# a token the prototype wrote (token only; the binding no longer matches) counts for the default router
client.save_session(fake.url, good)
client.drop_session(fake.url)
with open(client.stok_path(), "w") as f:
    f.write("abcdef0123456789\n")
assert client.load_session(client.DEFAULT_ROUTER) == "abcdef0123456789" and client.load_session(fake.url) is None
_env.reset_config()
os.makedirs(CONFIG)
with open(client.stok_path(), "w") as f:
    f.write("abcdef0123456789\n")
assert client.load_session(client.DEFAULT_ROUTER) == "abcdef0123456789"
assert client.drop_session() and not os.listdir(CONFIG)
fake.stop()

# --- the keychain wrapper: `security` gets the password on stdin, never on argv ------------------------------------
calls = []
store = {}


def fake_run(argv, input=None, capture_output=True, text=True, timeout=None):
    calls.append((list(argv), input))
    if argv[:2] == ["security", "-i"]:
        store["pw"] = input.split(' -w "', 1)[1].rsplit('"', 1)[0].replace('\\"', '"').replace("\\\\", "\\")
        return subprocess.CompletedProcess(argv, 0, "", "")
    if argv[1] == "find-generic-password":
        if "pw" not in store:
            return subprocess.CompletedProcess(argv, 44, "", "The specified item could not be found in the keychain.")
        return subprocess.CompletedProcess(argv, 0, store["pw"] + "\n" if "-w" in argv else "attributes", "")
    if argv[1] == "delete-generic-password":
        store.pop("pw", None)
        return subprocess.CompletedProcess(argv, 0, "", "")
    raise AssertionError(argv)


secret = 'p@ss "quoted" \\ back'
k = keychain.Keychain(run=fake_run, platform="darwin", which=lambda name: "/usr/bin/security")
assert k.available() and k.read("192.168.31.1") is None and not k.exists("192.168.31.1")
k.write("192.168.31.1", secret)
assert k.read("192.168.31.1") == secret and k.exists("192.168.31.1")
assert all(secret not in " ".join(a) for a, _ in calls), "password on argv"
expected = 'add-generic-password -U -s "xiaomi-router" -a "192.168.31.1" -l "xiaomi-router" -w ' \
           '"p@ss \\"quoted\\" \\\\ back"\n'  # security(1): double quotes, backslash escapes
assert ("security", "-i") == tuple(next(a for a, i in calls if i)[:2]) and expected in [i for _, i in calls], calls
assert ["security", "find-generic-password", "-s", "xiaomi-router", "-a", "192.168.31.1", "-w"] in [a for a, _ in calls]
assert k.delete("192.168.31.1") and not k.exists("192.168.31.1")
try:
    k.write("192.168.31.1", "two\nlines")
    raise AssertionError("line break accepted")
except RouterError:
    pass
linux = keychain.Keychain(run=fake_run, platform="linux", which=lambda name: None)
assert not linux.available() and linux.read("x") is None and not linux.delete("x")
try:
    linux.write("x", "y")
    raise AssertionError("no keychain, but stored")
except RouterError:
    pass


# a read-back that differs from what was written: the mangled item is deleted
seen = []


def mangling_run(argv, input=None, capture_output=True, text=True, timeout=None):
    seen.append(list(argv))
    if argv[1] == "find-generic-password":
        return subprocess.CompletedProcess(argv, 0, "mangled\n", "")
    return subprocess.CompletedProcess(argv, 0, "", "")


try:
    keychain.Keychain(run=mangling_run, platform="darwin", which=lambda n: "/usr/bin/security").write("h", "right")
    raise AssertionError("a mismatch was accepted")
except RouterError as e:
    assert "removed" in str(e)
assert ["security", "delete-generic-password", "-s", "xiaomi-router", "-a", "h"] in seen, seen


def slow_run(argv, **kw):
    raise subprocess.TimeoutExpired(argv, kw.get("timeout"))


assert keychain.Keychain(run=slow_run, platform="darwin", which=lambda n: "/usr/bin/security").read("x") is None
print("login checks ok (python %s)" % sys.version.split()[0])
