#!/bin/zsh
# End-to-end test of the core against the real OpenSSH tools, using the
# development binary (software "device" key) and a throwaway sshd on a local
# port. Nothing outside a temp directory is touched.
set -eu
ROOT=${0:A:h:h}
export PATH=/opt/homebrew/opt/rustup/bin:$PATH
(cd "$ROOT/core" && cargo build -q --bin sshush-dev)
BIN="$ROOT/core/target/debug/sshush-dev"

T=$(mktemp -d /tmp/kwtest.XXXXXX)
cleanup() { [[ -n "${AGENT_PID:-}" ]] && kill $AGENT_PID 2>/dev/null; [[ -n "${SSHD_PID:-}" ]] && kill $SSHD_PID 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
pass() { print -P "%F{green}✓%f $1"; }
fail() { print -P "%F{red}✗%f $1"; exit 1; }

ssh-keygen -q -t ed25519 -N "" -C "kw-test" -f "$T/user_key"
ssh-keygen -q -t ed25519 -N "" -f "$T/host_key"
ssh-keygen -q -t ed25519 -N "" -f "$T/other_key"

"$BIN" --dir "$T/kw" import "$T/user_key" "test key" > "$T/import.json"
KEY_ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$T/import.json")
PUB="$T/kw/keys/$KEY_ID.pub"
grep -q "BEGIN OPENSSH PRIVATE KEY" "$T/kw/keys/$KEY_ID.age" && fail "plaintext key on disk" || pass "imported; private key only stored encrypted"

start_agent() {
  "$BIN" --dir "$T/kw" serve --approve "$1" > "$T/agent.out" 2> "$T/agent.err" &
  AGENT_PID=$!
  for _ in {1..50}; do [[ -S "$T/kw/agent.sock" ]] && return; sleep 0.1; done
  fail "agent didn't start"
}
stop_agent() { kill $AGENT_PID; wait $AGENT_PID 2>/dev/null || true; AGENT_PID=; rm -f "$T/kw/agent.sock"; }

start_agent session
export SSH_AUTH_SOCK="$T/kw/agent.sock"

ssh-add -l | grep -q "$(ssh-keygen -lf "$T/user_key.pub" | awk '{print $2}')" && pass "ssh-add -l lists the key" || fail "key not listed"
ssh-add "$T/other_key" 2>/dev/null && fail "agent accepted ssh-add" || pass "ssh-add of a new key is refused"
ssh-add -D 2>/dev/null && fail "agent accepted ssh-add -D" || pass "ssh-add -D is refused"
ssh-add -l | grep -q "kw-test\|test key" && pass "key still present after refused -D" || fail "key removed"

echo "commit payload" > "$T/msg"
rm -f "$T/msg.sig"; ssh-keygen -Y sign -n git -f "$PUB" "$T/msg" </dev/null 2>/dev/null && pass "ssh-keygen -Y sign (git namespace) works" || fail "sshsig sign failed"
echo "me $(cat "$PUB")" > "$T/allowed_signers"
ssh-keygen -Y verify -f "$T/allowed_signers" -I me -n git -s "$T/msg.sig" < "$T/msg" >/dev/null 2>&1 && pass "signature verifies with ssh-keygen" || fail "signature didn't verify"

# Throwaway sshd on a local port
PORT=$(( 20000 + RANDOM % 20000 ))
cp "$T/user_key.pub" "$T/authorized_keys"
cat > "$T/sshd_config" <<CFG
Port $PORT
ListenAddress 127.0.0.1
HostKey $T/host_key
AuthorizedKeysFile $T/authorized_keys
PidFile $T/sshd.pid
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
CFG
/usr/sbin/sshd -f "$T/sshd_config" -D -e 2> "$T/sshd.log" &
SSHD_PID=$!
sleep 1
SSHOPTS=(-p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentityAgent="$SSH_AUTH_SOCK" -o IdentityFile="$PUB" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR)
ssh "${SSHOPTS[@]}" "$USER@127.0.0.1" true && pass "ssh login through the agent works" || fail "ssh login failed (see $T/sshd.log)"
grep -q '"event":"signed".*"kind":"auth"' "$T/agent.err" "$T/agent.out" 2>/dev/null || true

# Restrict the key to the test server's host key: login still works.
HOST_FP=$(ssh-keygen -lf "$T/host_key.pub" | awk '{print $2}')
python3 - "$T/kw/keys/$KEY_ID.json" "$HOST_FP" <<'PY'
import json, sys
p, fp = sys.argv[1], sys.argv[2]
m = json.load(open(p)); m["policy"]["hosts"] = [{"name": "test-sshd", "host_key_fingerprint": fp}]
json.dump(m, open(p, "w"))
PY
ssh "${SSHOPTS[@]}" "$USER@127.0.0.1" true && pass "key restricted to this server: login allowed (session-bind verified)" || fail "restricted login failed"

# Restrict it to some other server: login is denied.
python3 - "$T/kw/keys/$KEY_ID.json" <<'PY'
import json, sys
p = sys.argv[1]
m = json.load(open(p)); m["policy"]["hosts"] = [{"name": "elsewhere", "host_key_fingerprint": "SHA256:not-this-server"}]
json.dump(m, open(p, "w"))
PY
ssh "${SSHOPTS[@]}" "$USER@127.0.0.1" true 2>/dev/null && fail "login to an unassigned server succeeded" || pass "key restricted to another server: login denied"
rm -f "$T/msg.sig"; ssh-keygen -Y sign -n git -f "$PUB" "$T/msg" </dev/null 2>/dev/null && pass "git signing still allowed for the restricted key" || fail "git signing blocked"

# Deny mode: nothing gets signed.
python3 - "$T/kw/keys/$KEY_ID.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["policy"]["hosts"] = []; json.dump(m, open(p, "w"))
PY
stop_agent; start_agent deny
rm -f "$T/msg.sig"; ssh-keygen -Y sign -n git -f "$PUB" "$T/msg" </dev/null 2>/dev/null && fail "signed although the user denied" || pass "user denies: no signature"
ssh "${SSHOPTS[@]}" "$USER@127.0.0.1" true 2>/dev/null && fail "login although the user denied" || pass "user denies: no login"

# Hardware-resident key (ECDSA P-256 on the stand-in device, the same path
# the app uses for Secure Enclave keys): signing is forwarded to the device.
stop_agent
"$BIN" --dir "$T/kw" create-hardware "hw key" > "$T/hw.json"
HW_ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$T/hw.json")
HW_PUB="$T/kw/keys/$HW_ID.pub"
grep -q '^ecdsa-sha2-nistp256 ' "$HW_PUB" && pass "hardware key created (ecdsa-sha2-nistp256)" || fail "unexpected hardware public key"
HW_HANDLE=$(ls "$T/kw/dev-hardware")
grep -rq "$HW_HANDLE" "$T/kw/keys" && fail "hardware key reference stored in the clear" || pass "hardware key reference stored only encrypted (sealed)"
python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1]))["exportable"])' "$T/hw.json" && pass "hardware key is not exportable" || fail "hardware key claims to be exportable"
start_agent session
ssh-add -l | grep -q "$(ssh-keygen -lf "$HW_PUB" | awk '{print $2}').*(ECDSA)" && pass "ssh-add -l lists the hardware key" || fail "hardware key not listed"
rm -f "$T/msg.sig"; ssh-keygen -Y sign -n git -f "$HW_PUB" "$T/msg" </dev/null 2>/dev/null && pass "ssh-keygen -Y sign with the hardware key" || fail "hardware sshsig sign failed"
echo "me $(cat "$HW_PUB")" > "$T/allowed_signers_hw"
ssh-keygen -Y verify -f "$T/allowed_signers_hw" -I me -n git -s "$T/msg.sig" < "$T/msg" >/dev/null 2>&1 && pass "hardware signature verifies with ssh-keygen" || fail "hardware signature didn't verify"
cp "$HW_PUB" "$T/authorized_keys"
HWOPTS=(-p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentityAgent="$SSH_AUTH_SOCK" -o IdentityFile="$HW_PUB" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR)
ssh "${HWOPTS[@]}" "$USER@127.0.0.1" true && pass "ssh login with the hardware key works" || fail "hardware ssh login failed (see $T/sshd.log)"
stop_agent; start_agent deny
ssh "${HWOPTS[@]}" "$USER@127.0.0.1" true 2>/dev/null && fail "hardware login although the user denied" || pass "user denies: no hardware login"

print "\nAll OpenSSH checks passed."
