#!/usr/bin/env bash
# Every offline test (no router, no network beyond 127.0.0.1, no real keychain; stdin is /dev/null so nothing
# prompts), with the current python3 and, when `uv python find 3.8` finds one, with Python 3.8 too.
set -u
cd "$(dirname "$0")/.."
tests="login_check offline_check mcp_check demo_check setup_check identify_check crypt_check features_check
  netid_check review042_check audit_check track_check"
pys=(python3)
if command -v uv >/dev/null 2>&1 && py38=$(uv python find 3.8 2>/dev/null) && [ -n "$py38" ]; then
  pys+=("$py38")
fi
scratch=$(mktemp -d "${TMPDIR:-/tmp}/xiaomi-router-offline-XXXXXX")
trap 'rm -rf "$scratch"' EXIT
fail=0
for py in "${pys[@]}"; do
  for t in $tests; do
    if out=$(cd tests && HOME="$scratch" "$py" -E -s -B "$t.py" 2>&1 </dev/null); then
      echo "$out" | tail -1
    else
      echo "FAIL $t ($py):"; echo "$out" | tail -15; fail=1
    fi
  done
done
# every module compiles and the CLI answers --help without a config
for py in "${pys[@]}"; do
  "$py" -I -B -m py_compile xiaomi_router/*.py || fail=1
  XIAOMI_ROUTER_CONFIG_DIR="$scratch/none" HOME="$scratch" "$py" -I -B bin/xiaomi-router --help >/dev/null \
    || { echo "FAIL bin/xiaomi-router --help ($py)"; fail=1; }
done
bash tests/install_check.sh || fail=1
sh tests/guard_check.sh || fail=1
[ $fail = 0 ] && echo "all offline tests passed (${#pys[@]} interpreter(s))"
exit $fail
