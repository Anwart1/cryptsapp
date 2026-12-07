# Changelog

## [1.1.3] - 2026-12-07 — Windows Bug Fix 1

### Fixed
- Enabled `SO_REUSEADDR` (`socket2`) on the UDP beacon socket in `src-tauri/src/p2p.rs` so multiple windows on the same Windows machine can auto-discover each other in P2P Radar.
- Fixed the WiX v3 firewall fragment (`src-tauri/wix/firewall.wxs`) to use pure `netsh` `CustomAction` entries without requiring an external `FirewallExtension` binary in `candle.exe`.
- Kept all allowed loopback stream CORS origins in a single list pre-populated with defaults so users can remove any default entry individually or restore via **Reset Defaults**.

## [1.1.2] - 2026-12-07 — Bug Fix

### Changed
- Pre-populated allowed stream CORS origins with default Tauri origins in a single configurable list so users can remove default entries individually or restore them with **Reset Defaults**.
- Added a Windows NSIS installer firewall hook (`src-tauri/nsis/firewall.nsh`) wired via `tauri.conf.json` to add/remove `CryptsApp` firewall rules during install and uninstall.

## [1.1.1] - 2026-12-07 — Security Update

### Security
- Replaced permissive CORS headers on the local loopback media streaming server (`streamer.rs`) with a strict origin allowlist.
- Hardened stream responses with `Vary: Origin`, `X-Content-Type-Options: nosniff`, and `no-store` cache headers.

### Added
- Dynamic Tauri commands (`get_stream_allowed_origins`, `add_stream_allowed_origin`, `remove_stream_allowed_origin`, `reset_stream_allowed_origins`) to manage trusted streaming origins at runtime.
- **Loopback Stream Allowed Origins** section in the Settings modal to view default Tauri origins and add, remove, or reset custom origins.

### Fixed
- Managed `CustomCorsOrigins` as a dedicated Tauri state to ensure safe runtime access across stream commands and the TCP server.
- Resolved Clippy lint warnings in `streamer.rs`.

All notable changes to **CryptsApp** are documented in this file.

## [v1.1.0] - 2026-12-06

### Security & Hardening
- **Local Streamer Hardening (`streamer.rs`):** Enforced constant-time session token comparison (`constant_time_eq`), strict `127.0.0.1` origin CORS policy, `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff` headers.
- **P2P Session Verification (`p2p.rs`):** Added deterministic SHA-256 Short Authentication String (`compute_sas_code`) fingerprint generation for X25519 key exchanges to help detect active LAN MITM attacks out-of-band.
- **Memory Zeroization (`crypto.rs`):** Added volatile memory scrubbing (`zeroize_bytes`) across derived Argon2id keys, temporary nonces, file chunk buffers, and plaintext buffers prior to release.
- **Security Policy & Threat Model:** Added [`SECURITY.md`](SECURITY.md) documenting cryptographic primitives, threat model boundaries, audit status, and unit test verification.

### Added & Improved
- **Current Version Badge:** Displayed the active application version dynamically in the main sidebar header via Tauri's `getVersion()` API.
- **Smart Update Banner (`UpdateBanner.tsx`):** Replaced the hardcoded version string with `getVersion()` and SemVer comparison so the update notification automatically stays hidden when the installed version matches the latest GitHub release.
- **Codebase Cleanup & Lint Compliance:** Replaced manual nul-terminated C-string byte literals in `main.rs` with `c"..."` literals (`cargo clippy --all-targets` passes with zero warnings) and standardized source comments in English.

## [v1.0.0] - Initial Release
- **Zero-Knowledge Local Vault:** Argon2id key derivation + ChaCha20-Poly1305 (`64 KB` chunked `CRYPTSV2` streaming) for encrypted notes and files with local HTTP range-request playback.
- **LAN P2P Messenger & File Drop:** mDNS + UDP peer discovery, X25519 end-to-end encrypted messaging, read acknowledgments, remote message deletion, and direct file transfers.
