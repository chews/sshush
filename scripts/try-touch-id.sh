#!/bin/bash
# Signs with the first key in SSHush (running app) and verifies it.
# Expect ONE Touch ID prompt: the first signature approves this terminal
# session and unlocks the key; the second signature shouldn't prompt.
set -euo pipefail
export SSH_AUTH_SOCK="$HOME/.sshush/agent.sock"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ssh-add -L | head -1 > "$T/key.pub"
echo "Using: $(ssh-keygen -lf "$T/key.pub")"
echo "hello from sshush" > "$T/msg"
printf 'me %s\n' "$(cut -d' ' -f1,2 "$T/key.pub")" > "$T/allowed"

for i in 1 2; do
  echo; echo "Signature $i$([[ $i == 1 ]] && echo ' (touch the sensor when asked)' || echo ' (should not prompt)')"
  start=$(date +%s)
  rm -f "$T/msg.sig"
  ssh-keygen -q -Y sign -n git -f "$T/key.pub" "$T/msg" </dev/null
  ssh-keygen -q -Y verify -f "$T/allowed" -I me -n git -s "$T/msg.sig" < "$T/msg" \
    && echo "  ✓ valid signature ($(( $(date +%s) - start ))s)"
done
echo; echo "Now try the menu bar: Lock All Keys, then run this again — it should prompt once more."
