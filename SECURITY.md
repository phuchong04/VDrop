# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Cryptographic Design Summary

VDrop enforces zero-knowledge end-to-end encryption (E2EE) between peers:

- **RoomID / SecretPhrase Isolation:** `scrypt` (`N=16384, r=8, p=1`) derives a public `RoomID` for signaling separately from the local 32-byte `psk` (`SecretPhrase`), which is never transmitted over the network.
- **Authenticated Key Exchange:** Ephemeral **X25519** ECDH combined with `psk` and canonical handshake transcript via **HKDF-SHA256**, followed by mutual **HMAC-SHA256** key confirmation. Any mismatched pairing code or relay MITM key substitution terminates the handshake immediately.
- **Transport Confidentiality & Integrity:** Every frame is encrypted with **AES-256-GCM** using a strict monotonic 12-byte counter nonce and the 13-byte binary wire header as Additional Authenticated Data (AAD), preventing bit-flips, truncation, and replay attacks.
- **Path Safety:** Directory tar extraction and sync path resolution reject absolute paths, drive prefixes, and `..` traversal attempts.

## Reporting a Vulnerability

If you discover a security vulnerability in VDrop:

1. **Do not** open a public GitHub issue with exploit details.
2. Email **hongphuc2024lapvo@gmail.com** or open a private GitHub Security Advisory on `phuchong04/VDrop`.
3. Include steps to reproduce, affected package (`@vdrop/core`, `@vdrop/transport`, `@vdrop/relay`, or `@vdrop/cli`), and impact assessment.

We aim to acknowledge reports within 48 hours and release a patched build promptly.
