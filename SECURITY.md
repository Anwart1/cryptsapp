# Security Policy

## Project Status & Audit Notice
CryptsApp (`v1.0.0`) is an active, open-source project maintained by a single developer (`Anwart1`). It has **not yet undergone an independent third-party cryptographic or security audit**, and should be treated as experimental software—especially for high-stakes or adversarial threat environments.

## Cryptographic Primitives & Architecture
- **Key Derivation:** Argon2id (`derive_key`) for vault passwords/notes; master passwords are not stored persistently.
- **Authenticated Encryption:** ChaCha20-Poly1305 AEAD (`encrypt_with_raw_key`, `decrypt_with_raw_key`, and chunked `64 KB` `CRYPTSV2` vault streaming).
- **LAN Peer-to-Peer Messaging:** Ephemeral and session X25519 Diffie-Hellman key exchange (`x25519-dalek`) with explicit user approval and short authentication string (SAS) verification (`compute_sas_code`).
- **Memory Hardening:** Sensitive temporary key and buffer slices use volatile zeroization (`zeroize_bytes`) before release where practical.

## Threat Model

### What CryptsApp Defends Against
- **Offline Disk Theft / Unencrypted Storage Exposure:** Vault files (`.crypt`) and encrypted notes are authenticated and encrypted at rest using Argon2id + ChaCha20-Poly1305.
- **Passive LAN Eavesdropping:** LAN P2P transport and session traffic use X25519 key exchange and ChaCha20-Poly1305 encryption rather than cleartext transmission.
- **Unapproved Peer Connections:** Incoming LAN handshakes require explicit user acceptance (`handshake_ack` / `handshake_rej`) rather than auto-trusting discovered mDNS/UDP peers.

### What CryptsApp Does Not Defend Against (Out of Scope / Limitations)
- **Compromised Host OS, Root/Admin Malware, or Keyloggers:** If an attacker controls the local machine or runs with elevated privileges, they can intercept keystrokes, inspect process memory, or read decrypted streams/files.
- **Active LAN Man-in-the-Middle (MITM) Without Out-of-Band Verification:** LAN discovery (mDNS/UDP beacons) is unauthenticated; users should verify the displayed SAS fingerprint (`A1B2-C3D4-E5F6`) out-of-band before trusting a session on untrusted networks.
- **OS Swap & WebView/Browser Caching:** While the Rust streamer binds strictly to `127.0.0.1`, requires a per-session token, and sets `Cache-Control: no-store` headers, full "zero-disk" guarantees cannot be made against OS swap space or underlying platform/WebView behavior. Disable swap or use encrypted swap/LUKS if memory swap exposure is a concern.

## Verification, Static Analysis & Dynamic Testing
- **Static Analysis:** Run `cargo clippy --all-targets` inside `src-tauri/`.
- **Dynamic Testing:** Run `cargo test` inside `src-tauri/`.
- **Latest Recorded Test Run:**
  - `crypto::tests::roundtrip_bytes_and_wrong_password` — **ok**
  - `crypto::tests::roundtrip_file_size_and_range` — **ok**
  - **Summary:** `2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`

## Reporting a Vulnerability
Please do not disclose security vulnerabilities in public issues before giving the maintainer time to investigate and respond. Report details (affected version/component, reproduction steps, and impact) directly via the repository (`https://github.com/Anwart1/cryptsapp`).
