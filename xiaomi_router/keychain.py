"""The router admin password in the macOS login keychain (service `xiaomi-router`, account = router host).

Same approach as synology-nas-cli (nas/credentials.py): `/usr/bin/security` with the password on stdin
(`security -i` reads `add-generic-password ... -w "..."` as a command line from stdin), never on argv. Reads use
`find-generic-password -w`, whose stdout is captured and never printed. In an SSH session the login keychain
answers -25308 "User interaction is not allowed"; then the same `security` command runs once as a one-shot
LaunchAgent in the GUI session (`_security_via_launchd`), its output read through a FIFO.

Other systems have no keychain here: `login` is interactive only.
Tests replace `keychain.backend` with a fake (see tests/_env.py); nothing in the tests touches a real keychain.
"""

from __future__ import annotations

import os
import plistlib
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time

from .errors import RouterError

SERVICE = "xiaomi-router"
TIMEOUT = 30  # seconds one direct `security` call may take (a locked keychain can wait on a dialog)

# `security` in a session that cannot use the login keychain (SSH): errSecInteractionNotAllowed
_LOCKED = ("-25308", "User interaction is not allowed")
_LOCKED_RC = 36  # the low byte of -25308; `find-generic-password -w` over SSH may print nothing at all


def _locked(p) -> bool:
    if p.returncode == _LOCKED_RC and not (p.stdout or "").strip() and not (p.stderr or "").strip():
        return True
    text = (p.stderr or "") + ("\n" + (p.stdout or "") if p.returncode != 0 else "")
    return any(m in text for m in _LOCKED)


def _quote(value: str) -> str:
    """Quote one argument for `security -i` (it reads commands from stdin, so nothing lands on argv)."""
    if "\n" in value or "\r" in value:
        raise RouterError("a password with a line break cannot be stored in the keychain by this CLI")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Keychain:
    """The macOS login keychain through /usr/bin/security."""

    kind = "macOS login keychain"

    def __init__(self, run=None, platform: str | None = None, which=None, uid=None):
        self.run = run or subprocess.run
        self.platform = platform or sys.platform
        self.which = which or shutil.which
        self.uid = uid or getattr(os, "getuid", lambda: 0)
        self.gui_timeout = 20.0  # seconds a LaunchAgent keychain access may take

    def available(self) -> bool:
        return self.platform == "darwin" and bool(self.which("security"))

    def _security(self, args: list, input_text: str | None = None):
        argv = ["security"] + args
        try:
            p = self.run(argv, input=input_text, capture_output=True, text=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(argv, 1, "", f"security did not answer within {TIMEOUT} s "
                                                            "(a locked keychain waiting on a dialog?)")
        except OSError as e:
            return subprocess.CompletedProcess(argv, 1, "", f"security: {e}")
        if self.platform != "darwin" or not _locked(p):
            return p
        g = self._security_via_launchd(args, input_text)
        if g.returncode != 0 and "could not be found" not in (g.stderr or ""):
            print("xiaomi-router: the login keychain cannot be used in this session (SSH?) and the LaunchAgent "
                  "route failed: " + ((g.stderr or "").strip()[:200] or "no answer"), file=sys.stderr)
        return g

    def exists(self, account: str) -> bool:
        """Whether an item exists (attributes only; the password is not read)."""
        if not self.available():
            return False
        return self._security(["find-generic-password", "-s", SERVICE, "-a", account]).returncode == 0

    def read(self, account: str) -> str | None:
        if not self.available():
            return None
        p = self._security(["find-generic-password", "-s", SERVICE, "-a", account, "-w"])
        if p.returncode != 0 or not p.stdout:
            return None
        return p.stdout.rstrip("\r\n")

    def write(self, account: str, password: str) -> None:
        if not self.available():
            raise RouterError("no keychain on this system (macOS only); `login` stays interactive")
        cmd = (f"add-generic-password -U -s {_quote(SERVICE)} -a {_quote(account)} -l {_quote(SERVICE)} "
               f"-w {_quote(password)}\n")
        p = self._security(["-i"], input_text=cmd)
        if p.returncode != 0 or _locked(p):
            raise RouterError("keychain: could not store the password (" + ((p.stderr or "").strip()[:200]
                                                                           or "exit %s" % p.returncode) + ")")
        if self.read(account) != password:
            self._security(["delete-generic-password", "-s", SERVICE, "-a", account])  # never keep a mangled item
            raise RouterError("keychain: the stored password did not read back (the item was removed)")

    def delete(self, account: str) -> bool:
        if not self.available() or not self.exists(account):
            return False
        return self._security(["delete-generic-password", "-s", SERVICE, "-a", account]).returncode == 0

    def _security_via_launchd(self, args: list, input_text: str | None = None):
        """Run /usr/bin/security ARGS as a one-shot LaunchAgent in gui/<uid>, which can use the login keychain.

        Only the keychain access goes this way (a LaunchAgent may not reach the LAN on macOS 15+). The job's stdout
        (it can carry the password) is a FIFO read here; input (a `security -i` command with the password) goes in
        through a FIFO on its stdin; neither is on argv, in the plist or in a file. The FIFOs are mode 600 in a
        mkdtemp (700) folder, held open read-write and non-blocking here so nothing blocks; every wait ends after
        gui_timeout. The job is booted out and the folder removed afterwards."""
        argv = ["security"] + args
        if not hasattr(os, "mkfifo"):
            return subprocess.CompletedProcess(argv, 1, "", "no FIFOs on this system")
        d = tempfile.mkdtemp(prefix="xiaomi-router-keychain-")
        label = "com.xiaomi-router-cli.keychain.%d.%s" % (os.getpid(), secrets.token_hex(4))
        domain = "gui/%d" % self.uid()
        fifo = os.path.join(d, "out" if input_text is None else "in")
        err_file = os.path.join(d, "err")
        job = {"Label": label, "ProgramArguments": ["/usr/bin/security"] + args, "RunAtLoad": True,
               "ProcessType": "Interactive", "StandardErrorPath": err_file}
        if input_text is None:
            job["StandardOutPath"] = fifo
        else:
            job.update(StandardInPath=fifo, StandardOutPath="/dev/null")
        out, rc, err, loaded, fd = b"", None, "", False, None
        try:
            os.mkfifo(fifo, 0o600)
            fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
            if input_text is not None:
                data = input_text.encode()
                try:
                    while data:
                        data = data[os.write(fd, data):]
                except BlockingIOError:
                    return subprocess.CompletedProcess(argv, 1, "", "input too long for the FIFO buffer")
            plist = os.path.join(d, label + ".plist")
            with open(plist, "wb") as f:
                plistlib.dump(job, f)
            try:
                b = self.run(["launchctl", "bootstrap", domain, plist], capture_output=True, text=True, timeout=30)
            except (OSError, subprocess.SubprocessError) as e:
                loaded = True  # launchd may have taken the job before launchctl failed: boot it out
                return subprocess.CompletedProcess(argv, 1, "", "launchctl bootstrap: %s" % e)
            if b.returncode != 0:
                return subprocess.CompletedProcess(argv, 1, "", "launchctl bootstrap %s: %s" % (
                    domain, ((b.stderr or "") + (b.stdout or "")).strip()[:200]))
            loaded = True
            deadline = time.monotonic() + self.gui_timeout
            if input_text is not None:
                while select.select([fd], [], [], 0)[0]:  # read once the FIFO holds nothing unread
                    if time.monotonic() > deadline:
                        return subprocess.CompletedProcess(argv, 1, "", "the LaunchAgent did not read its input")
                    time.sleep(0.05)
                os.close(fd)
                fd = None
                rc = self._job_exit(domain, label, deadline)
            else:
                last = None
                while time.monotonic() < deadline:
                    while select.select([fd], [], [], 0)[0]:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        out += chunk
                        last = time.monotonic()
                    if rc is not None or (last and time.monotonic() - last > 1.0):
                        break
                    rc = self._job_exit_once(domain, label)
                    if rc is None:
                        time.sleep(0.1)
                while select.select([fd], [], [], 0)[0]:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    out += chunk
            try:
                with open(err_file, encoding="utf-8", errors="replace") as f:
                    err = f.read(4096)
            except OSError:
                pass
        finally:
            if fd is not None:
                os.close(fd)
            if loaded:
                try:
                    self.run(["launchctl", "bootout", "%s/%s" % (domain, label)], capture_output=True, text=True,
                             timeout=30)
                except (OSError, subprocess.SubprocessError):
                    pass
            shutil.rmtree(d, ignore_errors=True)
        text = out.decode("utf-8", "replace")
        if input_text is not None:
            if rc is None:
                rc, err = 1, (err.strip() + "\n" if err.strip() else "") + "the LaunchAgent reported no exit status"
            elif err.strip() and rc == 0:  # `security -i` exits 0 after a failed command; the message is on stderr
                rc = 1
        elif rc is None:
            rc = 0 if text else 1
        elif not text and rc == 0:
            rc = 1
        if rc != 0 and not err.strip() and not text:
            err = "no answer from the LaunchAgent within %g s" % self.gui_timeout
        return subprocess.CompletedProcess(argv, rc, text, err)

    def _job_exit_once(self, domain: str, label: str):
        try:
            p = self.run(["launchctl", "print", "%s/%s" % (domain, label)], capture_output=True, text=True,
                         timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        m = re.search(r"last exit code = (-?\d+)", p.stdout or "")
        return int(m.group(1)) if m else None

    def _job_exit(self, domain: str, label: str, deadline: float):
        while True:
            rc = self._job_exit_once(domain, label)
            if rc is not None or time.monotonic() > deadline:
                return rc
            time.sleep(0.1)


backend = Keychain()  # replaced in tests
