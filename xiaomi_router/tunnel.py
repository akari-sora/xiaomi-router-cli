"""Reach a router that is only reachable from another machine: `--via SSH_DEST` (a local `ssh -L` forward) or
`--proxy-command CMD` (a command that connects stdin/stdout to the router, like ssh's ProxyCommand; %h and %p are the
router's host and port). Both listen on 127.0.0.1 only and are closed when the run ends."""

from __future__ import annotations

import shlex
import socket
import subprocess
import threading
import time
import urllib.parse

from .errors import RouterError, UsageError


class Tunnel:
    def __init__(self, url: str, proc=None, server=None):
        self.url, self._proc, self._server = url, proc, server
        self.conns = []

    def close(self) -> None:
        if self._server:
            try:
                self._server.close()
            except OSError:
                pass
        for p in self.conns:
            _kill(p)
        if self._proc:
            _kill(self._proc)


def _kill(p) -> None:
    try:
        p.terminate()
        p.wait(timeout=3)
    except (OSError, subprocess.SubprocessError):
        try:
            p.kill()
        except OSError:
            pass


def _target(router: str) -> tuple:
    p = urllib.parse.urlsplit(router)
    return p.hostname, p.port or (443 if p.scheme == "https" else 80)


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def ssh_command(dest: str, local_port: int, host: str, port: int) -> list:
    if dest.startswith("-") or not dest:
        raise UsageError("--via must be an ssh destination like user@host")
    return ["ssh", "-N", "-o", "ExitOnForwardFailure=yes", "-o", "BatchMode=yes", "-L",
            "127.0.0.1:%d:%s:%d" % (local_port, host, port), dest]


def open_tunnel(router: str, via: str | None, proxy_command: str | None) -> Tunnel:
    if via and proxy_command:
        raise UsageError("use --via or --proxy-command, not both")
    host, port = _target(router)
    scheme = urllib.parse.urlsplit(router).scheme
    if via:
        lp = _free_port()
        try:
            proc = subprocess.Popen(ssh_command(via, lp, host, port), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except OSError as e:
            raise RouterError("--via: could not run ssh (%s)" % e.strerror)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RouterError("--via: ssh exited (%s)" % ((proc.stderr.read() or b"").decode("utf-8", "replace")
                                                              .strip()[:200] or "status %s" % proc.returncode))
            try:
                socket.create_connection(("127.0.0.1", lp), timeout=0.5).close()
                return Tunnel("%s://127.0.0.1:%d" % (scheme, lp), proc=proc)
            except OSError:
                time.sleep(0.2)
        _kill(proc)
        raise RouterError("--via: the ssh forward did not come up within 15 s")
    argv = [a.replace("%h", host).replace("%p", str(port)) for a in shlex.split(proxy_command)]
    if not argv:
        raise UsageError("--proxy-command is empty")
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    tun = Tunnel("%s://127.0.0.1:%d" % (scheme, server.getsockname()[1]), server=server)

    def pump(src, dst):
        try:
            while True:
                data = src(65536)
                if not data:
                    break
                dst(data)
        except (OSError, ValueError):
            pass

    def handle(conn):
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError:
            conn.close()
            return
        tun.conns.append(proc)

        def to_proc(data):
            proc.stdin.write(data)
            proc.stdin.flush()
        t = threading.Thread(target=pump, args=(conn.recv, to_proc), daemon=True)
        t.start()
        pump(lambda n: proc.stdout.read1(n), conn.sendall)
        for f in (conn.close, proc.stdin.close):
            try:
                f()
            except OSError:
                pass

    def accept():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    return tun
