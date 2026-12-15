"""Shared test setup: a throwaway config dir, a fake keychain, and `run()` that calls the CLI in-process."""
import atexit
import contextlib
import io
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="xiaomi-router-test-")
_OWNER = os.getpid()


def _cleanup():
    if os.getpid() == _OWNER:
        shutil.rmtree(TMP, ignore_errors=True)


atexit.register(_cleanup)
for k in [k for k in os.environ if k.startswith("XIAOMI_ROUTER_")]:
    del os.environ[k]
# HOME is a throwaway directory too: the config (~/.config/xiaomi-router, the default, so the fake keychain is used;
# XIAOMI_ROUTER_CONFIG_DIR turns the keychain off) and the init records (~/.local/state/xiaomi-router) live there,
# never in the real home, also when a check is run directly
HOME = os.path.join(TMP, "home")
os.makedirs(HOME)
os.environ["HOME"] = HOME
CONFIG = os.path.join(HOME, ".config", "xiaomi-router")

from xiaomi_router import cli, client, commands, errors, keychain, setup  # noqa: E402

assert client.config_dir() == CONFIG and setup._markers_dir().startswith(TMP + os.sep), "tests must stay in TMP"

commands.POLL = 0.01
setup.PS_SETTLE = 0.0  # set_ps_service's settle time (10 s live); checks that need it set their own


class FakeKeychain:
    kind = "fake keychain"

    def __init__(self, available=True):
        self.on = available
        self.items = {}
        self.reads = 0

    def available(self):
        return self.on

    def exists(self, account):
        return account in self.items

    def read(self, account):
        self.reads += 1
        return self.items.get(account)

    def write(self, account, password):
        self.items[account] = password

    def delete(self, account):
        return self.items.pop(account, None) is not None


def fresh_keychain(available=True):
    keychain.backend = FakeKeychain(available)
    return keychain.backend


fresh_keychain()


def reset_config():
    shutil.rmtree(CONFIG, ignore_errors=True)


def run(argv, tty=False, answer="", password=None):
    """(exit code, stdout, stderr) of `xiaomi-router ARGV`. tty: prompts are possible; `answer` is what is typed at
    a confirmation, `password` at getpass."""
    out, err = io.StringIO(), io.StringIO()
    prompts = []
    saved = (commands.can_prompt, commands.getpass.getpass, sys.stdin)

    def fake_getpass(prompt=""):
        prompts.append(prompt)
        return password or ""
    commands.can_prompt = (lambda: not errors._no_input) if tty else (lambda: False)
    commands.getpass.getpass = fake_getpass
    sys.stdin = io.StringIO(answer + "\n")
    errors.set_no_input(False)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(argv))
            except SystemExit as e:
                rc = e.code
    finally:
        commands.can_prompt, commands.getpass.getpass, sys.stdin = saved
        errors.set_no_input(False)
    run.prompts = prompts
    return rc, out.getvalue(), err.getvalue()


run.prompts = []
