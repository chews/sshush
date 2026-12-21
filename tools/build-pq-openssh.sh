#!/bin/bash
# Builds ssh, ssh-add, ssh-keygen, ssh-keyscan, scp and sftp with pure ML-DSA
# (ssh-mldsa-44/65/87, draft-sfluhrer-ssh-mldsa) from Red Hat's OpenSSH
# branch (see open-quantum-safe/openssh discussion #195), for macOS with
# Homebrew OpenSSL 3.5+. Installs into ~/.local/opt/pq-openssh; the system
# ssh is untouched. Use bin/pq-ssh: it reads ~/.ssh/config past the
# Apple-only options this ssh doesn't know.
#
#   tools/build-pq-openssh.sh
#   SSH_AUTH_SOCK=~/.sshush/agent.sock ~/.local/opt/pq-openssh/bin/pq-ssh user@host
#   ~/.local/opt/pq-openssh/bin/scp -S ~/.local/opt/pq-openssh/bin/pq-ssh FILE host:   (sftp: same -S)
set -euo pipefail
export PATH="/opt/homebrew/bin:$PATH"
BRANCH=beldmit-f45-106p1
WORK="$HOME/.cache/pq-openssh"
PREFIX="$HOME/.local/opt/pq-openssh"
SSL=$(brew --prefix openssl@3)
"$SSL/bin/openssl" list -signature-algorithms | grep -qi ml-dsa || { echo "needs OpenSSL 3.5+ with ML-DSA (brew install openssl@3)" >&2; exit 1; }

[ -d "$WORK/src/.git" ] || git clone -q --depth 1 -b "$BRANCH" https://github.com/beldmit/openssh-portable.git "$WORK/src"
# Red Hat's OpenSSL has <openssl/fips.h> and FIPS_mode(); upstream OpenSSL 3 doesn't.
mkdir -p "$WORK/shim/openssl"
cat > "$WORK/shim/openssl/fips.h" <<'H'
#include <openssl/evp.h>
#define FIPS_mode() EVP_default_properties_is_fips_enabled(NULL)
H
cd "$WORK/src"
autoconf && autoheader
CPPFLAGS="-I$WORK/shim" ./configure -q --prefix="$PREFIX" --sysconfdir="$PREFIX/etc" \
  --with-ssl-dir="$SSL" --without-pam --without-selinux --without-audit
make -j4 ssh ssh-add ssh-keygen ssh-keyscan scp sftp
mkdir -p "$PREFIX/bin" "$PREFIX/etc"
cp ssh ssh-add ssh-keygen ssh-keyscan scp sftp "$PREFIX/bin/"
cat > "$PREFIX/etc/pq_ssh_config" <<'C'
# ~/.ssh/config may have Apple-only options (UseKeychain) this ssh doesn't know.
IgnoreUnknown UseKeychain
Include ~/.ssh/config
C
cat > "$PREFIX/bin/pq-ssh" <<'W'
#!/bin/sh
exec "$(dirname "$0")/ssh" -F "$(dirname "$0")/../etc/pq_ssh_config" "$@"
W
chmod +x "$PREFIX/bin/pq-ssh"
"$PREFIX/bin/ssh" -V
"$PREFIX/bin/ssh" -Q key | grep -c mldsa | xargs echo "ML-DSA key types:"
