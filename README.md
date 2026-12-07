# 🛡️ CryptsApp

[![OpenSSF Best Practices](https://bestpractices.dev/projects/17508/badge)](https://bestpractices.dev/projects/17508)


**CryptsApp** is a cross-platform, zero-knowledge **Encrypted Personal Vault** and **End-to-End Encrypted (E2EE) LAN Peer-to-Peer Messenger** built with **Rust**, **Tauri v2**, and **React + TypeScript**.

---

## ✨ Key Features

### 🔐 Zero-Knowledge Encrypted Vault
* **Master Password Protection:** Derived locally using **Argon2id** (`m=65536, t=3, p=4`) — never stored or transmitted.
* **Chunked 64KB AEAD Encryption:** Files and notes are encrypted with **ChaCha20-Poly1305** in independent 64KB chunks, allowing instant random-access seeking on multi-gigabyte files.
* **Zero-Disk RAM Streaming:** Preview videos, audio, images, PDFs, and code/text files directly in memory via a local `127.0.0.1` HTTP range streamer without writing decrypted bytes to disk.
* **Vault Management:** Lock/unlock anytime, export decrypted copies, or permanently delete vault items.

### 📡 Serverless LAN P2P Messenger
* **Automatic Peer Discovery:** Discovers nearby devices on the same network automatically via **mDNS (`_cryptsapp._tcp.local.`)** and **UDP LAN Beacons**, plus manual `IP:Port` connection support.
* **Mutual X25519 Handshake:** Every peer session establishes an isolated **X25519 Elliptic-Curve Diffie-Hellman** shared secret after explicit user approval.
* **Full Messaging Suite:**
  * Encrypted text & direct file drops
  * **Reply** with quoted message previews
  * **Multi-Select Forward** to multiple active peers and/or your Secret Vault simultaneously
  * **Read Receipts** (gray double-check on delivery, blue double-check when opened/seen)
  * **Delete for Me** & **Delete for Everyone** (cryptographically propagated control packet)
  * Configurable **Inactivity Auto-Disconnect** to wipe session keys automatically

---

## 🛠️ Platform Dependencies & Setup

### Linux (Gentoo / Debian / Ubuntu / Fedora / Arch)
Tauri uses the system **WebKitGTK** engine and **GStreamer** for inline media playback:
* **Gentoo:** `net-libs/webkit-gtk`, `media-libs/gst-plugins-base`, `media-libs/gst-plugins-good`, `media-libs/gst-plugins-bad`, `media-plugins/gst-plugins-libav`
* **Debian / Ubuntu:** `sudo apt install libwebkit2gtk-4.1-dev gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-plugins-bad gstreamer1.0-libav`
* **Fedora:** `sudo dnf install webkit2gtk4.1-devel gstreamer1-plugins-base gstreamer1-plugins-good gstreamer1-plugins-bad-free gstreamer1-libav`

### Windows & Android
* **Windows 10/11:** Uses built-in **Microsoft Edge WebView2** & **Media Foundation** (no extra runtime plugins required).
* **Android:** Uses built-in **Android System WebView** & native **MediaCodec**.

---

## 🚀 Building from Source

* **Install dependencies:** `npm install`
* **Run in development mode:** `npm run tauri dev`
* **Build standalone Linux binary:** `npm run tauri build -- --no-bundle`
* **Build full OS installers (.deb, .rpm, .AppImage / .exe / .msi):** `npm run tauri build`

---

## 📜 License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the [LICENSE](LICENSE) file for details.

## Security & Threat Model
- **Zero-Knowledge Vault:** Uses Argon2id key derivation and ChaCha20-Poly1305 (`64 KB` chunked `CRYPTSV2` streaming). Localhost streaming binds to `127.0.0.1` with a per-session token and `Cache-Control: no-store` headers.
- **LAN P2P Messenger:** Uses X25519 key exchange, explicit connection approval, and SAS verification codes (`compute_sas_code`).
- **Important Caveats:** This is an experimental single-author project without an independent security audit. It does not protect against a compromised OS/malware, unverified MITM on untrusted networks, or OS swap exposure. See [`SECURITY.md`](SECURITY.md) for full details.
- See [`CHANGELOG.md`](CHANGELOG.md) for release history and security updates.

### Windows Installation Note (SmartScreen Warning)

Because pre-built Windows binaries (`.exe` / `.msi`) are currently **not signed with a commercial code-signing certificate**, Windows Defender SmartScreen may show a **"Windows protected your PC"** prompt on first launch.

To run the installer:
1. Click **More info** on the SmartScreen dialog.
2. Click **Run anyway**.

If you prefer not to run unsigned binaries, you can verify the release `SHA-256` checksums or build CryptsApp directly from source using Cargo and Node.js.
