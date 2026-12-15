#!/usr/bin/env bash
# Offline check of skills/install.sh against a throwaway HOME.
set -eu
cd "$(dirname "$0")/.."
REPO="$(pwd -P)"
H=$(mktemp -d)
trap 'rm -rf "$H"' EXIT
mkdir -p "$H/.claude/skills" "$H/.config/opencode/skills" "$H/.codex/skills"
mkdir -p "$H/.codex/skills/xiaomi-router"            # someone else's skill with the same name
run() { HOME="$H" skills/install.sh "$@"; }
fail() { echo "FAIL install_check: $*"; exit 1; }

out=$(run --dry-run)
[ -z "$(ls "$H/.claude/skills")" ] || fail "dry run changed something"
echo "$out" | grep -q "(dry run) linked $H/.claude/skills/xiaomi-router" || fail "dry run output: $out"
run >/dev/null
[ "$(readlink "$H/.claude/skills/xiaomi-router")" = "$REPO/skills/xiaomi-router" ] || fail "no link in .claude"
[ -L "$H/.config/opencode/skills/home-network-port-forward" ] || fail "no link in opencode"
for s in xiaomi-router-setup network-identify; do                # every skill folder, the new ones too
  [ "$(readlink "$H/.claude/skills/$s")" = "$REPO/skills/$s" ] || fail "no link for $s"
done
[ -d "$H/.codex/skills/xiaomi-router" ] && [ ! -L "$H/.codex/skills/xiaomi-router" ] || fail "foreign skill replaced"
[ -L "$H/.codex/skills/home-network-port-forward" ] || fail "no link in codex"
[ ! -e "$H/.cursor" ] || fail "created a directory that did not exist"
run >/dev/null                                        # idempotent
run --copy >/dev/null
[ -f "$H/.claude/skills/xiaomi-router/SKILL.md" ] && [ ! -L "$H/.claude/skills/xiaomi-router" ] || fail "copy mode"
[ -f "$H/.claude/skills/xiaomi-router/.installed-by-xiaomi-router-cli" ] || fail "copy marker"
[ -f "$H/.claude/skills/xiaomi-router-setup/references/cutover.md" ] || fail "copy mode: references"
run --uninstall >/dev/null
[ -z "$(ls "$H/.claude/skills")" ] || fail "uninstall left files in .claude"
[ -d "$H/.codex/skills/xiaomi-router" ] || fail "uninstall removed a foreign skill"
echo "install checks ok"
