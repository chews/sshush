#!/bin/bash
# Signs a commit in a throwaway repo through SSHush, using the same helper
# and settings the app writes, but as repo-local config (your global git
# config is not touched). May show one Touch ID prompt.
set -euo pipefail
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export SSH_AUTH_SOCK="$HOME/.sshush/agent.sock"
PUB=$(ssh-add -L | head -1 | cut -d' ' -f1,2)
cat > "$T/git-sign" <<'H'
#!/bin/sh
SSH_AUTH_SOCK="$HOME/.sshush/agent.sock" exec /usr/bin/ssh-keygen "$@"
H
chmod +x "$T/git-sign"
echo "test@example.com namespaces=\"git\" $PUB" > "$T/allowed_signers"
unset SSH_AUTH_SOCK   # prove git reaches SSHush via the helper, not the env

git init -q "$T/repo" && cd "$T/repo"
git config user.email test@example.com; git config user.name "SSHush test"
git config gpg.format ssh
git config gpg.ssh.program "$T/git-sign"
git config user.signingkey "key::$PUB"
git config gpg.ssh.allowedSignersFile "$T/allowed_signers"
git config commit.gpgsign true

echo hi > f && git add f
git commit -q -m "signed by sshush" && echo "✓ commit created"
git log --show-signature -1 2>&1 | grep -E "Good|BAD|No signature|error" || true
git verify-commit HEAD 2>/dev/null && echo "✓ git verify-commit passed"
