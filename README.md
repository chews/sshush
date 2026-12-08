# SSHush

A policy-aware SSH agent for macOS. See [ssh-agent-design.md](ssh-agent-design.md).

## Layout

| Path | What |
|---|---|
| `core/` | Rust core: agent protocol, policy engine, key store (Cargo) |
| `app/` | Swift menu bar app (SwiftPM), links the core via FFI |
| `scripts/` | Build and manual test scripts |
| `website/` | Marketing site for [sshu.sh](https://sshu.sh) (Astro, pnpm workspace) |

## Common commands

```bash
scripts/build-app.sh     # build core + app → build/SSHush.app
pnpm install             # JS workspace deps (website)
pnpm dev:website         # local dev server
pnpm deploy:website      # build + deploy to Cloudflare Workers
```
