# Sourced by demo.tape and agent-demo*.tape: a fresh simulated router (demo_router.py on 127.0.0.1:$DEMO_PORT),
# `demo/xiaomi-router` first on PATH, a stored demo password, a short prompt. Nothing here touches a real router.
export DEMO_PORT=18031 DEMO_HOME="$(mktemp -d)"
export XIAOMI_ROUTER_CONFIG_DIR="$DEMO_HOME/config" PATH="$PWD/demo:$PATH"
mkdir -p -m 700 "$XIAOMI_ROUTER_CONFIG_DIR/routers"
printf 'demo-only-password' > "$XIAOMI_ROUTER_CONFIG_DIR/routers/127.0.0.1_$DEMO_PORT.password"
chmod 600 "$XIAOMI_ROUTER_CONFIG_DIR/routers/127.0.0.1_$DEMO_PORT.password"
pkill -f "demo_router.py $DEMO_PORT" 2>/dev/null
python3 -B "$PWD/demo/demo_router.py" "$DEMO_PORT" > "$DEMO_HOME/router.log" 2>&1 &
until grep -q "demo router" "$DEMO_HOME/router.log" 2>/dev/null; do sleep 0.1; done
xiaomi-router --no-input devices > /dev/null 2>&1    # log in once, so the recording shows no login line
alias xr=xiaomi-router
export PS1='\[\e[1;35m\]$\[\e[0m\] '
clear
