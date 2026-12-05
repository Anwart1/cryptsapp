# Security Policy

## Supported Versions & Architecture
CryptsApp is a local-first encrypted vault and messaging desktop application built with Rust (Tauri) and React/TypeScript:
- **Key Derivation:** Argon2id (`derive_key`)
- **Authenticated Encryption:** ChaCha20Poly1305 AEAD (`encrypt_with_raw_key`, `decrypt_with_raw_key`, chunked `CRYPTSV2` vault streaming)
- **Runtime Hardening:** Linux sandboxing/hardening practices (such as `firejail`) alongside Rust memory safety.

## Verification, Static Analysis & Dynamic Testing

### Static Analysis
Run Clippy across all targets in `src-tauri`:

cd src-tauri
cargo clippy --all-targets
Status: Passes with 0 warnings after fixing duplicate #[allow(dead_code)] attributes in src/crypto.rs and adopting c"..." literals in src/main.rs.

Dynamic Testing (cargo test)
Run the automated test suite in src-tauri:

cd src-tauri
cargo test
Latest recorded dynamic test run results:

crypto::tests::roundtrip_bytes_and_wrong_password — ok (verifies round-trip byte encryption/decryption and confirms wrong password decryption fails cleanly)

crypto::tests::roundtrip_file_size_and_range — ok (verifies multi-chunk 64 KB encrypted file streaming, decrypted size calculation, byte-range reading, and full disk restoration)

Summary: 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

Reporting a Vulnerability
If you discover a security vulnerability in CryptsApp, please avoid opening a public issue with exploit details first. Instead, contact the maintainer directly via the GitHub repository (https://github.com/Anwart1/cryptsapp) with steps to reproduce, affected components, and potential impact.
