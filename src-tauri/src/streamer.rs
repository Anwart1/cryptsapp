use crate::crypto::{derive_key, get_decrypted_file_size, CHUNK_SIZE};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const TAG_SIZE: usize = 16;
const ENC_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;
const MAGIC_V2: &[u8; 8] = b"CRYPTSV2";
const HEADER_V2_LEN: u64 = 36;
const HARDENED_HEADERS: &str = "Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\nPragma: no-cache\r\nX-Content-Type-Options: nosniff\r\n";

pub struct ActiveStream {
    pub token: String,
    pub enc_path: PathBuf,
    pub derived_key: [u8; 32],
    pub base_nonce: [u8; 12],
    pub is_v2: bool,
    pub legacy_plain: Option<Vec<u8>>,
    pub mime_type: String,
    pub total_size: u64,
}

pub type StreamState = Arc<Mutex<Option<ActiveStream>>>;
static STREAM_PORT: AtomicU16 = AtomicU16::new(0);

pub fn get_stream_port() -> u16 {
    STREAM_PORT.load(Ordering::Relaxed)
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

fn extract_query_token(request_line: &str) -> Option<&str> {
    let target = request_line.split_whitespace().nth(1)?;
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

pub fn detect_mime(file_name: &str) -> &'static str {
    let lower = file_name.to_lowercase();
    if lower.ends_with(".mp4") || lower.ends_with(".m4v") {
        "video/mp4"
    } else if lower.ends_with(".webm") {
        "video/webm"
    } else if lower.ends_with(".mkv") {
        "video/x-matroska"
    } else if lower.ends_with(".mov") {
        "video/quicktime"
    } else if lower.ends_with(".mp3") {
        "audio/mpeg"
    } else if lower.ends_with(".wav") {
        "audio/wav"
    } else if lower.ends_with(".ogg") {
        "audio/ogg"
    } else if lower.ends_with(".flac") {
        "audio/flac"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt")
        || lower.ends_with(".md")
        || lower.ends_with(".rs")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".js")
        || lower.ends_with(".json")
        || lower.ends_with(".py")
        || lower.ends_with(".c")
        || lower.ends_with(".cpp")
        || lower.ends_with(".sh")
        || lower.ends_with(".log")
        || lower.ends_with(".toml")
    {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn chunk_nonce(base_nonce: &[u8; 12], chunk_idx: u64) -> [u8; 12] {
    let mut n = *base_nonce;
    let idx_bytes = chunk_idx.to_le_bytes();
    for i in 0..8 {
        n[4 + i] ^= idx_bytes[i];
    }
    n
}

fn read_range_fast(
    enc_path: &PathBuf,
    key: &[u8; 32],
    base_nonce: &[u8; 12],
    start: u64,
    end: u64,
) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(enc_path).map_err(|e| e.to_string())?;
    let file_len = meta.len();
    let mut f = File::open(enc_path).map_err(|e| e.to_string())?;
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?;

    let start_chunk = start / (CHUNK_SIZE as u64);
    let end_chunk = end / (CHUNK_SIZE as u64);
    let mut result = Vec::with_capacity((end - start + 1) as usize);

    for chunk_idx in start_chunk..=end_chunk {
        let enc_offset = HEADER_V2_LEN + chunk_idx * (ENC_CHUNK_SIZE as u64);
        if enc_offset >= file_len {
            break;
        }
        let to_read = std::cmp::min(ENC_CHUNK_SIZE as u64, file_len - enc_offset) as usize;
        f.seek(SeekFrom::Start(enc_offset)).map_err(|e| e.to_string())?;
        let mut enc_buf = vec![0u8; to_read];
        f.read_exact(&mut enc_buf).map_err(|e| e.to_string())?;

        let n_bytes = chunk_nonce(base_nonce, chunk_idx);
        let plain_chunk = cipher
            .decrypt(Nonce::from_slice(&n_bytes), &enc_buf[..])
            .map_err(|_| "Stream chunk decrypt failed".to_string())?;

        let chunk_plain_start = chunk_idx * (CHUNK_SIZE as u64);
        let slice_start = if start > chunk_plain_start {
            (start - chunk_plain_start) as usize
        } else {
            0
        };
        let slice_end = std::cmp::min(
            plain_chunk.len(),
            (end - chunk_plain_start + 1) as usize,
        );
        if slice_start < slice_end {
            result.extend_from_slice(&plain_chunk[slice_start..slice_end]);
        }
    }

    Ok(result)
}

pub fn start_stream_server(state: StreamState) {
    tauri::async_runtime::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind stream server");
        let port = listener.local_addr().unwrap().port();
        STREAM_PORT.store(port, Ordering::Relaxed);

        while let Ok((mut socket, _)) = listener.accept().await {
            let state_ref = state.clone();
            tokio::spawn(async move {
                let (reader_half, mut writer) = socket.split();
                let mut reader = BufReader::new(reader_half);

                let mut request_line = String::new();
                if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                    return;
                }

                let is_head = request_line.starts_with("HEAD ");
                let mut range_header: Option<String> = None;

                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some(val) = trimmed
                        .strip_prefix("Range:")
                        .or_else(|| trimmed.strip_prefix("range:"))
                    {
                        range_header = Some(val.trim().to_string());
                    }
                }

                if request_line.starts_with("OPTIONS ") {
                    let hdr = format!(
                        "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: http://127.0.0.1:{}\r\nAccess-Control-Allow-Headers: Range\r\n{}\r\n",
                        port, HARDENED_HEADERS
                    );
                    let _ = writer.write_all(hdr.as_bytes()).await;
                    return;
                }

                let active = {
                    let guard = state_ref.lock().unwrap();
                    guard.as_ref().map(|s| {
                        (
                            s.token.clone(),
                            s.enc_path.clone(),
                            s.derived_key,
                            s.base_nonce,
                            s.is_v2,
                            s.legacy_plain.clone(),
                            s.mime_type.clone(),
                            s.total_size,
                        )
                    })
                };

                let Some((
                    token,
                    enc_path,
                    derived_key,
                    base_nonce,
                    is_v2,
                    legacy_plain,
                    mime_type,
                    total_size,
                )) = active
                else {
                    let hdr = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n{}\r\n",
                        HARDENED_HEADERS
                    );
                    let _ = writer.write_all(hdr.as_bytes()).await;
                    return;
                };

                let provided_token = extract_query_token(&request_line).unwrap_or("");
                if !constant_time_eq(provided_token, &token) {
                    let hdr = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n{}\r\n",
                        HARDENED_HEADERS
                    );
                    let _ = writer.write_all(hdr.as_bytes()).await;
                    return;
                }

                if is_head {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\n{}\r\n",
                        mime_type, total_size, HARDENED_HEADERS
                    );
                    let _ = writer.write_all(hdr.as_bytes()).await;
                    let _ = writer.flush().await;
                    return;
                }

                if total_size == 0 {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: 0\r\n{}\r\n",
                        mime_type, HARDENED_HEADERS
                    );
                    let _ = writer.write_all(hdr.as_bytes()).await;
                    return;
                }

                let (start, end, is_partial) = if let Some(r) = range_header {
                    let r = r.trim_start_matches("bytes=");
                    let parts: Vec<&str> = r.split('-').collect();
                    let s = parts.first().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                    let req_end = parts.get(1).and_then(|v| v.parse::<u64>().ok());
                    let max_end = std::cmp::min(total_size - 1, s + 2 * 1024 * 1024 - 1);
                    let e = req_end
                        .map(|re| std::cmp::min(re, total_size - 1))
                        .unwrap_or(max_end);
                    (s, e, true)
                } else {
                    (0, total_size - 1, false)
                };

                if start > end || start >= total_size {
                    let hdr = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n{}\r\n",
                        HARDENED_HEADERS
                    );
                    let _ = writer.write_all(hdr.as_bytes()).await;
                    return;
                }

                let chunk_data = if !is_v2 {
                    if let Some(plain) = legacy_plain {
                        plain[(start as usize)..=(end as usize)].to_vec()
                    } else {
                        return;
                    }
                } else {
                    match tokio::task::spawn_blocking(move || {
                        read_range_fast(&enc_path, &derived_key, &base_nonce, start, end)
                    })
                    .await
                    {
                        Ok(Ok(d)) => d,
                        _ => {
                            let hdr = format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n{}\r\n",
                                HARDENED_HEADERS
                            );
                            let _ = writer.write_all(hdr.as_bytes()).await;
                            return;
                        }
                    }
                };

                let len = chunk_data.len();
                let headers = if is_partial {
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\n{}\r\n",
                        mime_type, start, end, total_size, len, HARDENED_HEADERS
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\n{}\r\n",
                        mime_type, len, HARDENED_HEADERS
                    )
                };

                if writer.write_all(headers.as_bytes()).await.is_ok() {
                    let _ = writer.write_all(&chunk_data).await;
                    let _ = writer.flush().await;
                }
            });
        }
    });
}

pub fn prepare_stream(
    state: &StreamState,
    enc_path: PathBuf,
    orig_name: &str,
    password: &str,
) -> Result<(String, String, u64, Option<String>), String> {
    let total_size = get_decrypted_file_size(&enc_path, password)?;
    let mime = detect_mime(orig_name).to_string();
    let token = generate_token();
    let port = get_stream_port();

    let mut f = File::open(&enc_path).map_err(|e| e.to_string())?;
    let mut magic = [0u8; 8];
    let is_v2 = f.read_exact(&mut magic).is_ok() && &magic == MAGIC_V2;

    let (derived_key, base_nonce, legacy_plain) = if is_v2 {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        f.read_exact(&mut salt).map_err(|e| e.to_string())?;
        f.read_exact(&mut nonce).map_err(|e| e.to_string())?;
        let key = derive_key(password, &salt)?;
        (key, nonce, None)
    } else {
        let all = fs::read(&enc_path).map_err(|e| e.to_string())?;
        let plain = crate::crypto::decrypt_bytes(&all, password)?;
        ([0u8; 32], [0u8; 12], Some(plain))
    };

    let text_preview = if mime == "text/plain" && total_size <= 512 * 1024 {
        if is_v2 {
            read_range_fast(
                &enc_path,
                &derived_key,
                &base_nonce,
                0,
                total_size.saturating_sub(1),
            )
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        } else {
            legacy_plain
                .as_ref()
                .and_then(|b| String::from_utf8(b.clone()).ok())
        }
    } else {
        None
    };

    let mut guard = state.lock().unwrap();
    *guard = Some(ActiveStream {
        token: token.clone(),
        enc_path,
        derived_key,
        base_nonce,
        is_v2,
        legacy_plain,
        mime_type: mime.clone(),
        total_size,
    });

    let url = format!("http://127.0.0.1:{}/stream?token={}", port, token);
    Ok((url, mime, total_size, text_preview))
}
