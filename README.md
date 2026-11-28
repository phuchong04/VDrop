# VDrop

**Zero-Knowledge E2EE P2P File Transfer & Delta Sync Engine for Node.js (TypeScript)**

[![Node.js](https://img.shields.io/badge/Node.js-%E2%89%A520-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![CI](https://img.shields.io/github/actions/workflow/status/phuchong04/VDrop/ci.yml?label=CI)](./.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

VDrop transfers files of unlimited size and continuously delta-syncs folders directly between any two machines (including devices behind Wi-Fi/NAT) using a short human-readable pairing code (e.g. `7-alpha-rocket`) with **Zero-Knowledge End-to-End Encryption**.

- **No intermediate cloud storage:** Data streams directly between peers (or byte-to-byte through a blind relay in RAM, never touching relay disks).
- **Content-Defined Delta Sync & Auto-Resume:** FastCDC (`64 KB / 256 KB / 1 MB`) detects byte shifts even when bytes are inserted at the beginning of multi-GB files, transferring only missing chunks and resuming seamlessly from `.vdrop.part`.
- **Zero-Temp Streaming Folders:** Folders stream through a deterministic USTAR/PAX Tar stream directly into FastCDC without creating temporary archives on disk.
- **Zero-Bloat Node.js Core:** Built primarily on `node:crypto`, `node:net`, `node:dgram`, and `node:fs/promises` with strict TypeScript (`"strict": true`, `"noUncheckedIndexedAccess": true`).

---

## Architecture

```text
                      ┌─────────────────────────────────────────┐
                      │      VDROP SIGNALING & RELAY SERVER     │
                      │  - Room Pairing (Opaque RoomID Hash)    │
                      │  - UDP STUN Public Endpoint Reflection  │
                      │  - Zero-Knowledge Blind Relay Fallback  │
                      └───────────▲─────────────────▲───────────┘
                     (Signaling)  │                 │  (Signaling)
        ┌─────────────────────────┘                 └─────────────────────────┐
        ▼                                                                     ▼
┌───────────────────────────────┐     1. Direct LAN / P2P (Priority)  ┌───────────────────────────────┐
│      VDROP SENDER (Peer A)    │◄═════════[AES-256-GCM E2EE]════════►│     VDROP RECEIVER (Peer B)   │
│  - FastCDC Content Chunker    │     2. UDP/TCP Hole Punching        │  - Manifest Diff Engine       │
│  - X25519 + PSK Handshake     │     3. Blind Relay (3s NAT Fallback)│  - Chunk Verifier (SHA-256)   │
│  - Windowed Backpressure (16) │                                     │  - Atomic File Reassembler    │
└───────────────────────────────┘                                     └───────────────────────────────┘
```

### Smart 3-Tier Connection Upgrade
1. **Tier 1 — Direct LAN:** Enumerates local IPv4 interfaces and upgrades immediately to a direct TCP connection on the local network (`● DIRECT P2P`).
2. **Tier 2 — NAT Hole Punching:** Probes the relay's built-in UDP STUN reflector to discover NAT-mapped public endpoints, exchanges endpoints via signaling, and runs UDP punch + public TCP connect attempts.
3. **Tier 3 — Zero-Knowledge Blind Relay:** If P2P cannot connect within `3000 ms` (e.g., Symmetric NAT or strict corporate firewall), both peers seamlessly fall back to the Blind Relay (`● E2EE RELAY`), which splices sockets byte-to-byte without access to session keys.

---

## Monorepo Structure

| Package | Responsibility |
| --- | --- |
| [`@vdrop/core`](./packages/core) | FastCDC Gear Rolling Hash chunker, deterministic USTAR/PAX Tar stream, Manifest Diff Engine, X25519 + HKDF + AES-256-GCM crypto |
| [`@vdrop/transport`](./packages/transport) | 13-byte Binary Wire Protocol, TCP-fragmentation-safe `FrameDecoder`, windowed pipelining, backpressure, STUN/NAT upgrade, `sync --watch` |
| [`@vdrop/relay`](./packages/relay) | Lightweight TCP Signaling + Blind Relay Server + built-in UDP STUN Reflector |
| [`@vdrop/cli`](./packages/cli) | CLI (`send`, `receive`, `sync`, `relay`) with Live Terminal UI (TUI) |

---

## Quickstart

### Option 1: One-Line Install or Direct Download (No Node.js Required)

**One-line install (adds `vdrop` to PATH):**

- **Windows (PowerShell):**
  ```powershell
  irm https://raw.githubusercontent.com/phuchong04/VDrop/main/scripts/install.ps1 | iex
  ```
- **Linux / macOS:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/phuchong04/VDrop/main/scripts/install.sh | sh
  ```

**Or direct 1-click download:**

| Platform | Direct Download |
| --- | --- |
| **Windows (x64)** | [vdrop-win-x64.exe](https://github.com/phuchong04/VDrop/releases/latest/download/vdrop-win-x64.exe) *(double-click to open interactive menu, or run via terminal)* |
| **Linux (x64)** | [vdrop-linux-x64](https://github.com/phuchong04/VDrop/releases/latest/download/vdrop-linux-x64) |
| **macOS (Apple Silicon)** | [vdrop-macos-arm64](https://github.com/phuchong04/VDrop/releases/latest/download/vdrop-macos-arm64) |

Then run:
```bash
vdrop send ./backup.iso

# On the receiving machine:
vdrop 7-alpha-rocket
```

To build the standalone executable yourself from source:
```bash
npm install
npm run build:sea
```

### Option 2: Build from Source with Node.js (≥ 20)

```bash
npm install
npm run build
npm link   # optional: makes `vdrop` available globally in your terminal
```

### Zero-Config Transfer (Same Machine or Same Wi-Fi/LAN — No Relay Setup Needed!)

1. **Sender:**
   ```bash
   vdrop send ./backup.iso
   # or stream an entire folder without creating a temporary .tar:
   vdrop send ./my-project
   ```
   Prints a short pairing code (e.g. `7-alpha-rocket`).

2. **Receiver:**
   ```bash
   vdrop 7-alpha-rocket
   ```
   Peers auto-discover over LAN, upgrade to `DIRECT P2P` with X25519 + AES-256-GCM E2EE, and transfer immediately.

*(Or simply run `vdrop` with no arguments for the interactive menu!)*

### Cross-Internet Transfer (Different Networks / NAT)

If peers are on different networks, pass your self-hosted relay with `--relay` (or `VDROP_RELAY` env var):

```bash
# On VPS:
vdrop relay --port 8787

# Sender:
vdrop send ./backup.iso --relay your-vps-ip:8787

# Receiver:
vdrop 7-alpha-rocket --relay your-vps-ip:8787 --out ./received
```

### Continuous Real-Time Directory Delta Sync (`--watch`)

**Receiver:**
```bash
vdrop sync ./mirror-target --code 42-cobalt-falcon --receive
```

**Sender:**
```bash
vdrop sync ./source-folder --code 42-cobalt-falcon --watch
```

`sync --watch` propagates additions, FastCDC delta modifications, and file deletions in real time, and respects `.vdropignore` patterns (plus `.git/` and `.vdrop.part` by default).

---

## Security Model (Zero-Knowledge E2EE)

1. **Key Separation (`scrypt`):** The pairing code derives two domain-separated outputs locally:
   - `RoomID` (16-byte hex): sent to the Signaling Server purely for room matching.
   - `psk` (`SecretPhrase`, 32 bytes): **never leaves the peers** in any form.
2. **Mutual X25519 + PSK Key Confirmation:** Both peers generate ephemeral **X25519** keypairs, derive independent directional keys (`txKey`, `rxKey`) and `authKey` via **HKDF-SHA256(ECDH || transcriptHash, salt=psk)**, and exchange `HMAC-SHA256(authKey, transcriptHash)` before transferring any data. A 1-character typo or Relay MITM substitution aborts immediately.
3. **Per-Frame AES-256-GCM + Anti-Replay:** Each wire frame has a fixed 13-byte header (`Version | FrameType | SequenceID | PayloadLength | Flags`) authenticated as GCM AAD and encrypted with a strict monotonic 12-byte counter nonce, rejecting bit-flips and replay attacks.

---

## Benchmarks

Measured locally on **Node.js v24.14.0 (`win32 x64`)**:

| Operation | Measured Result |
| --- | --- |
| **FastCDC + SHA-256** (`50 MB` random buffer, `64KB/256KB/1MB`) | `188` chunks, **`9.6 MB/s`** |
| **Delta Sync Byte-Shift Resilience** (`10 MB` file + `128 B` prepended at offset 0) | **`99.15%`** bytes saved |
| **E2EE AES-256-GCM Roundtrip** (`256 KB` frames encrypt + decrypt + 13B AAD) | **`23.0 MB/s`** |

*Memory design bound:* Streaming FastCDC and windowed pipelining (`DEFAULT_WINDOW_SIZE = 16`, socket `drain` + `pause`/`resume`) keep in-flight chunk buffers bounded to `~16 MB` regardless of file size.

---

## Self-Hosting Relay with Docker

Run the Signaling, UDP STUN Reflector, and Blind Relay Server on any VPS with one command:

```bash
cd docker
docker compose up -d --build
```

Exposed ports:
- `8787/tcp` — Signaling & Zero-Knowledge Blind Relay
- `8787/udp` — STUN Public Endpoint Reflection

---

## Running Tests

```bash
npm test
```

Runs `tsc -b` across all workspace packages followed by `node --test` covering:
- FastCDC 10 MB + 128 B prepend stability (`> 90%` chunk hash preservation)
- Streaming USTAR/PAX Tar pack/extract + path traversal rejection
- X25519 + HKDF + Key Confirmation mismatch, MITM detection, 1-bit GCM tamper & replay rejection
- Binary `FrameDecoder` 1-byte split & sticky packet resilience
- UDP STUN reflection, Tier-1 `DIRECT P2P` upgrade, Tier-3 `E2EE RELAY` fallback, `.vdrop.part` mid-transfer interrupt + Auto-Resume, and `sync --watch` (add, modify, delete, `.vdropignore`)
- 3-process CLI (`relay` -> `send` -> `receive` for files & folders) and 2-process zero-config LAN transfer (`send` + `<code>`)
