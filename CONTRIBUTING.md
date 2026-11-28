# Contributing to VDrop

Thank you for your interest in contributing to **VDrop**!

## Development Setup

Requirements: **Node.js ≥ 20** and **npm**.

```bash
git clone https://github.com/phuchong04/VDrop.git
cd VDrop
npm install
npm test
```

## Monorepo Layout

- `packages/core` — FastCDC Gear chunker, Tar stream, manifest diff, `.vdropignore`, X25519 + AES-256-GCM E2EE
- `packages/transport` — Binary wire protocol, `FrameDecoder`, NAT/STUN upgrade, windowed transfer, `sync --watch`
- `packages/relay` — Signaling, UDP STUN reflector, zero-knowledge blind relay
- `packages/cli` — `vdrop` CLI & Live TUI

## Coding Standards

- TypeScript strict mode (`"strict": true`, `"noUncheckedIndexedAccess": true`) — **no `any`**.
- Prefer Node.js built-in modules (`node:crypto`, `node:net`, `node:dgram`, `node:fs/promises`) with zero runtime third-party bloat.
- Every bug fix or feature must include automated tests using `node:test` and pass `npm test` cleanly before opening a PR.

## Building Standalone Binaries

```bash
npm run build:sea
```
