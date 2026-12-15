# Troubleshooting

| Symptom | Meaning | What to do |
|---|---|---|
| exit 6, "did not answer" | not on the router's LAN, wrong address, or the router is restarting (after `portfwd apply` or `reboot`) | check the address; after a write wait up to ~30 s; do not scan |
| exit 4, "not logged in" and no stored password | nothing to log in with | ask the person to run `xiaomi-router login` in a terminal |
| exit 4, "refused the password" | the stored password is wrong; the router counts failures and locks the login | stop. The refusal is recorded, so nothing retries it. The person fixes the stored password (rewrite the file, or `login --save-to-keychain`) |
| exit 4, "got no answer / no reply" | a login request was sent and no reply came, so it may have been counted | stop; `login --retry-stored` (person only) tries it once more |
| exit 4, "session has expired" right after a login | the router rejected the new token | do not loop; report |
| exit 1, "already forwarded" | the external port is taken (also inside a range) | choose another port or `portfwd rm` the old rule (with the person's yes) |
| exit 1, NOT VERIFIED | the read-back did not match, or something else changed too | read `portfwd list` / `dhcp list`; report both states |
| exit 3 | confirmation or password needed and input is off | show the plan, ask, rerun with `--yes` |
| "password file ... readable by other users" | file mode is too open | `chmod 600` it (a person's decision) |
