# SSHush

A policy-aware SSH agent for macOS. Your SSH keys are encrypted to this Mac's
Secure Enclave and unlocked with Touch ID once per session, not once per
signature. Every request shows which app (and which AI coding agent, terminal,
or git command) is asking, and you decide what gets remembered.

- Works with plain `ssh`, `git` over SSH, and SSH commit signing. Git hosts need
  nothing new, just the usual public key.
- Ed25519 keys (import yours, or 1Password's), hardware-bound Secure Enclave
  keys that can never leave the Mac, YubiKey PIV keys, and Google Cloud KMS
  keys (software or HSM) that never leave Google.
- Only changes what you tell it to: one `Include` line in `~/.ssh/config` and
  one `[include]` in `~/.gitconfig`, each pointing at a file SSHush generates
  for this Mac. Both lines are safe in dotfiles shared with other Macs, and
  both can be undone from the app.

> **Early preview.** SSHush hasn't had a security audit yet. Keep your old key
> as a fallback until you trust it. Design notes:
> [ssh-agent-design.md](ssh-agent-design.md).

## Requirements

- An Apple silicon Mac on **macOS 26 or later** (it uses Secure Enclave ML-KEM,
  which macOS 26 introduced)
- Xcode 26+ or the Command Line Tools (`xcode-select --install`)
- Rust ([rustup.rs](https://rustup.rs), or `brew install rustup && rustup-init`)

## Install (build from source)

There are no prebuilt downloads yet. You build it yourself, which also lets you
(or your coding agent) read the code first.

```bash
git clone https://github.com/theoephraim/sshush.git
cd sshush
scripts/build-app.sh --install
```

This builds the app, copies it to `/Applications/SSHush.app` and starts it. It
shows up in the menu bar, not the Dock. Then:

1. **Keys:** create a key, or import an existing one (a file, or from 1Password).
2. Add the public key to GitHub/GitLab, and add those servers to the key.
3. **Setup:** turn on *Use SSHush with SSH*, optionally sign git commits with
   the key, and turn on *Open SSHush at login*. ssh and git can only reach
   your keys while SSHush is running.

To update, `git pull` and run `scripts/build-app.sh --install` again. Your
keys and settings stay where they are.

### Signing (why macOS may ask again after updates)

The build is ad-hoc signed, since there's no Apple Developer ID. Your keys
don't depend on the signature, but macOS treats each rebuild as a new app, so
things it remembers per app (like the login item) may need turning on again.
To avoid that, create a code-signing certificate in Keychain Access
(Certificate Assistant → Create a Certificate… → type *Code Signing*) and build
with it:

```bash
SSHUSH_SIGN_IDENTITY="My Code Signing Cert" scripts/build-app.sh --install
```

## Google Cloud KMS keys

**Create a New Key… → Google Cloud KMS** makes a signing key in your Google
Cloud project: P-256 with software or HSM (FIPS 140-2 Level 3) protection, or
post-quantum ML-DSA-65 (`ssh-mldsa-65`, draft-sfluhrer-ssh-mldsa) with
software protection (Cloud KMS refused HSM for ML-DSA-65 in 2026-12). OpenSSH
9.6's `ssh`, `ssh-add` and `ssh-keygen` don't know `ssh-mldsa-65` keys, and
few servers accept them: use ML-DSA-65 with SSH software that implements the
draft, and P-256 for everything else.
The private key never leaves Cloud KMS; each signature is one
`asymmetricSign` call. SSHush walks you through it: sign in to Google (or pick
a service-account key file), pick or create a project, turn on billing and the
Cloud KMS API if needed, pick a location and key ring, then software or HSM.

- The Google sign-in is sealed to the Secure Enclave like a YubiKey PIN, and
  opened with Touch ID once until the keys lock. No `gcloud` is needed.
- The account needs Cloud KMS Admin on the key ring to create keys, and Cloud
  KMS Signer/Verifier to sign. Creating a project or linking billing needs the
  matching project and billing roles.
- Google bills API calls to the project of the OAuth client (or of the service
  account). That project needs the Cloud Resource Manager, Cloud Billing and
  Service Usage APIs turned on, or listing projects fails.
- Keys cost money: about $0.06 a month (software P-256) or $1–2.50 a month (HSM P-256; ML-DSA: see Cloud KMS pricing),
  plus a small charge per 10,000 signatures. Deleting a key in SSHush leaves it
  in Cloud KMS; destroy it in the Google Cloud console. SSHush creates keys
  with a 24-hour destruction period (Google's minimum; the default is 30 days):
  a destroyed version can be restored for a day, then deleted for good.
- KMS keys aren't moved by *Move to Another Mac*: create a new one there.

To try an ML-DSA-65 key before your `ssh` supports it, use `tools/pqssh`: a
small client and test server built on Go's `golang.org/x/crypto/ssh`, which
speaks `ssh-mldsa-65`. Build it with Go 1.27+ (`cd tools/pqssh && go build`), then:

```bash
export SSH_AUTH_SOCK=~/.sshush/agent.sock
pqssh keys | grep ssh-mldsa-65 > /tmp/pq.pub         # the agent's ML-DSA keys
pqssh serve -authorized /tmp/pq.pub &                # test server on 127.0.0.1:2222; prints its host key
pqssh -p 2222 -i /tmp/pq.pub -host-key-fp SHA256:… $USER@127.0.0.1 hello
```

The test server runs nothing; it answers with the key that signed in.

For a real OpenSSH client with ML-DSA, `tools/build-pq-openssh.sh` builds Red
Hat's OpenSSH branch (pure ML-DSA, the same draft) on macOS into
`~/.local/opt/pq-openssh`; use its `bin/pq-ssh` with `SSH_AUTH_SOCK` set to
SSHush's agent, and `bin/scp` / `bin/sftp` with `-S …/bin/pq-ssh`. For a
server, `tools/build-pq-openssh-linux.sh` builds the same branch with `sshd`
(and its own OpenSSL 3.6) into `/opt/pq-openssh` on Debian or Ubuntu.

Google sign-in needs an OAuth client of type **Desktop app** (APIs & Services →
Credentials in the Google Cloud console). Build with it:

```bash
SSHUSH_GCP_CLIENT_ID=….apps.googleusercontent.com SSHUSH_GCP_CLIENT_SECRET=… scripts/build-app.sh
```

Google documents a desktop client's secret as not confidential. Without a
client, only service-account key files work. While the client's consent screen
is in *Testing*, only its test users can sign in and Google expires the
sign-in after 7 days (use **Sign In to Google Again…** on the key, or publish
the consent screen).

## Changing settings from the command line (or an AI agent)

`~/.sshush/settings.json` lists every key's name and policy (which servers
it may be used with, git signing, and so on). Editing it doesn't change
anything by itself: SSHush shows you exactly what changed, and only what you
approve with Touch ID takes effect. That makes it safe to let an AI agent set
up keys for you:

```sh
# 1. edit ~/.sshush/settings.json, then:
~/.sshush/bin/sshush review --wait   # opens the review in SSHush; exits 0 approved, 1 rejected
```

The format and the rest of the commands (`status`, `keys`, `public-key`,
`host-keys`) are documented in [docs/settings-file.md](docs/settings-file.md),
which SSHush also writes to `~/.sshush/SETTINGS.md` so agents find it next to
the file. Point your agent at it: "read ~/.sshush/SETTINGS.md".

## Uninstall

1. In **Setup**, click *Stop Using SSHush with SSH* and *Stop Signing Commits
   with SSHush*. This removes SSHush's lines from `~/.ssh/config` and
   `~/.gitconfig`.
2. Turn off *Open SSHush at login*, quit from the menu bar, and delete
   `/Applications/SSHush.app`.
3. Optionally delete your data. **Export any keys you want to keep first:**
   they're encrypted to this Mac's Secure Enclave and can't be recovered.

   ```bash
   rm -rf ~/Library/Application\ Support/SSHush ~/.sshush
   ```

## Development

| Path | What |
|---|---|
| `core/` | Rust core: agent protocol, policy engine, key store, YubiKey PIV and Google Cloud KMS backends (Cargo) |
| `app/` | Swift menu bar app (SwiftPM), links the core via FFI |
| `scripts/` | Build and manual test scripts |
| `website/` | Marketing site for [sshu.sh](https://sshu.sh) (Astro, pnpm workspace). A static Cloudflare Worker (`sshush-website`); Workers Builds deploys it on every push to `main` that touches `website/` |

```bash
scripts/build-app.sh            # build core + app → build/SSHush.app
scripts/build-app.sh --debug    # debug build of the Swift app
(cd core && cargo test)         # core tests
scripts/test-with-openssh.sh    # end-to-end against real ssh/sshd (temp dir only)
pnpm install && pnpm dev:website
pnpm deploy:website             # build + deploy to Cloudflare Workers
```

## License

[MIT](LICENSE)
