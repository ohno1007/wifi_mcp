#!/usr/bin/env bash
# Push mcpd to a rooted Android device over adb and start it as root.
#   scripts/android_run.sh https://mcp.example.com ek_xxx [arm64|arm|x86_64]
# The enroll key is only needed on the first run (the device then keeps its own
# secret in /data/local/tmp/mcpd-state.json and the MCP URL stays stable).
set -euo pipefail
SERVER=${1:?usage: $0 <relay-url> <enroll-key> [arm64|arm|x86_64]}
KEY=${2:?enroll key missing}
ABI=${3:-arm64}
BIN="$(dirname "$0")/../dist/mcpd-android-$ABI"
[ -x "$BIN" ] || { echo "missing $BIN — run: make android"; exit 1; }

adb push "$BIN" /data/local/tmp/mcpd
adb shell "su -c 'chmod 755 /data/local/tmp/mcpd; pkill -f /data/local/tmp/mcpd; true'"
# env var instead of a flag keeps the key out of `ps`
adb shell "su -c 'cd /data/local/tmp && MCPD_SERVER=$SERVER MCPD_ENROLL_KEY=$KEY nohup ./mcpd > mcpd.log 2>&1 &'"
sleep 3
adb shell "su -c 'cat /data/local/tmp/mcpd.log'"
echo
echo "later: adb shell su -c '/data/local/tmp/mcpd -show'   # reprint the URL"
echo "stop : adb shell su -c 'pkill -f /data/local/tmp/mcpd'"
