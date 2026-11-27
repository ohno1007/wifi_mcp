#!/usr/bin/env bash
# Push mcpd to a rooted Android device over adb and start it as root.
#   scripts/android_run.sh wms://relay.example.com:8080 <relay-public-key> <enroll-key> [arm64|arm|x86_64]
# The relay prints its public key (and this command) when it starts. The enroll
# key is only needed on the first run: afterwards the device keeps its own keys
# in /data/local/tmp/mcpd-state.json and its address stays stable.
set -euo pipefail
SERVER=${1:?usage: $0 <wms://relay:port> <relay-public-key> <enroll-key> [arm64|arm|x86_64]}
RELAYKEY=${2:?relay public key missing (the relay prints it at startup)}
KEY=${3:?enroll key missing}
ABI=${4:-arm64}
BIN="$(dirname "$0")/../dist/mcpd-android-$ABI"
[ -x "$BIN" ] || { echo "missing $BIN — run: make android"; exit 1; }

adb push "$BIN" /data/local/tmp/mcpd
adb shell "su -c 'chmod 755 /data/local/tmp/mcpd; pkill -f /data/local/tmp/mcpd; true'"
# environment variables instead of flags keep the keys out of `ps`
adb shell "su -c 'cd /data/local/tmp && MCPD_SERVER=$SERVER MCPD_RELAY_KEY=$RELAYKEY MCPD_ENROLL_KEY=$KEY nohup ./mcpd > mcpd.log 2>&1 &'"
sleep 3
adb shell "su -c 'cat /data/local/tmp/mcpd.log'"
echo
echo "later: adb shell su -c '/data/local/tmp/mcpd -show'   # reprint the address"
echo "stop : adb shell su -c 'pkill -f /data/local/tmp/mcpd'"
