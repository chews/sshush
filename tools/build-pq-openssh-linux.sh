#!/bin/bash
# Builds Red Hat's OpenSSH with pure ML-DSA (ssh-mldsa-44/65/87,
# draft-sfluhrer-ssh-mldsa) for a Linux server, including sshd, against its
# own OpenSSL 3.6.2 (ML-DSA needs 3.5+). Installs into /opt/pq-openssh; the
# system OpenSSH is untouched. Run as a sudo-capable user; then configure
# /opt/pq-openssh/etc/sshd_config and run sbin/sshd from a systemd unit
# (see README, "Google Cloud KMS keys").
#
#   tools/build-pq-openssh-linux.sh
set -euo pipefail
BRANCH=beldmit-f45-106p1
OPENSSL=3.6.2
WORK="$HOME/.cache/pq-openssh"
PREFIX=/opt/pq-openssh
mkdir -p "$WORK"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q build-essential autoconf zlib1g-dev libpam0g-dev libkrb5-dev >/dev/null

cd "$WORK"
[ -f "openssl-$OPENSSL.tar.gz" ] || curl -sSLO "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz"
curl -sSL "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz.sha256" \
  | awk -v f="openssl-$OPENSSL.tar.gz" '{print $1"  "f}' | sha256sum -c -
rm -rf "openssl-$OPENSSL" && tar xzf "openssl-$OPENSSL.tar.gz"
(cd "openssl-$OPENSSL" && ./Configure --prefix="$PREFIX/openssl" --libdir=lib shared no-tests "-Wl,-rpath,$PREFIX/openssl/lib" >/dev/null \
  && make -j"$(nproc)" >/dev/null && sudo make install_sw >/dev/null)

[ -d src/.git ] || git clone -q --depth 1 -b "$BRANCH" https://github.com/beldmit/openssh-portable.git src
# Red Hat's OpenSSL has <openssl/fips.h> and FIPS_mode(); upstream OpenSSL 3 doesn't.
mkdir -p shim/openssl
cat > shim/openssl/fips.h <<'H'
#include <openssl/evp.h>
#define FIPS_mode() EVP_default_properties_is_fips_enabled(NULL)
H
cd src
autoreconf -i >/dev/null 2>&1 || { autoconf && autoheader; }
# The branch's servconf.c needs the Kerberos options compiled in.
CPPFLAGS="-I$WORK/shim" LDFLAGS="-Wl,-rpath,$PREFIX/openssl/lib" ./configure -q --prefix="$PREFIX" \
  --sysconfdir="$PREFIX/etc" --with-ssl-dir="$PREFIX/openssl" --with-pam --with-kerberos5 \
  --with-privsep-path=/run/sshd --with-pid-dir=/run --without-selinux
make -j"$(nproc)" >/dev/null
sudo make install-nokeys >/dev/null
"$PREFIX/sbin/sshd" -V 2>&1 | head -1
"$PREFIX/bin/ssh" -Q key | grep -c mldsa | xargs echo "ML-DSA key types:"
