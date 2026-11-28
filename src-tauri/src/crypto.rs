use argon2::Argon2;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const CHUNK_SIZE: usize = 64 * 1024; // 64 KB plaintext per chunk
const TAG_SIZE: usize = 16; // Poly1305 auth tag
const ENC_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;
const MAGIC_V2: &[u8; 8] = b"CRYPTSV2";
const HEADER_V2_LEN: u64 = 8 + 16 + 12; // magic(8) + salt(16) + base_nonce(12) = 36 bytes

pub fn derive_key(password: &str, salt: &[u8; 16]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Key derivation failed: {}", e))?;
    Ok(key)
}

fn chunk_nonce(base_nonce: &[u8; 12], chunk_idx: u64) -> [u8; 12] {
    let mut n = *base_nonce;
    let idx_bytes = chunk_idx.to_le_bytes();
    for i in 0..8 {
        n[4 + i] ^= idx_bytes[i];
    }
    n
}

pub fn encrypt_with_raw_key(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| format!("Cipher init failed: {}", e))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, data)
        .map_err(|_| "Encryption failed".to_string())?;

    let mut output = Vec::with_capacity(12 + ciphertext.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

pub fn decrypt_with_raw_key(encrypted_data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    if encrypted_data.len() < 12 {
        return Err("Invalid payload".to_string());
    }
    let nonce = Nonce::from_slice(&encrypted_data[0..12]);
    let ciphertext = &encrypted_data[12..];

    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| format!("Cipher init failed: {}", e))?;

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Wrong password or tampered data!".to_string())
}

pub fn encrypt_bytes(data: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = derive_key(password, &salt)?;
    let enc_payload = encrypt_with_raw_key(data, &key)?;

    let mut output = Vec::with_capacity(16 + enc_payload.len());
    output.extend_from_slice(&salt);
    output.extend_from_slice(&enc_payload);
    Ok(output)
}

pub fn decrypt_bytes(encrypted_data: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if encrypted_data.len() < 28 {
        return Err("Corrupted or invalid vault data".to_string());
    }
    let salt: [u8; 16] = encrypted_data[0..16].try_into().unwrap();
    let key = derive_key(password, &salt)?;
    decrypt_with_raw_key(&encrypted_data[16..], &key)
}

/// স্ট্রিমিং উপায়ে যেকোনো সাইজের ফাইল 64KB চাঙ্কে এনক্রিপ্ট করে ভল্টে সেভ করে (RAM ~1MB)
pub fn encrypt_file_to_vault(source_path: &str, vault_dir: &Path, password: &str) -> Result<String, String> {
    let path = Path::new(source_path);
    let file_name = path
        .file_name()
        .ok_or("Invalid file path")?
        .to_string_lossy();

    let in_file = File::open(path).map_err(|e| format!("Failed to open source file: {}", e))?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, in_file);

    let out_name = format!("{}.crypt", file_name);
    let out_path = vault_dir.join(&out_name);
    let out_file = File::create(&out_path).map_err(|e| format!("Failed to create vault file: {}", e))?;
    let mut writer = BufWriter::with_capacity(ENC_CHUNK_SIZE, out_file);

    let mut salt = [0u8; 16];
    let mut base_nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut base_nonce);

    let key = derive_key(password, &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| format!("Cipher init failed: {}", e))?;

    writer.write_all(MAGIC_V2).map_err(|e| e.to_string())?;
    writer.write_all(&salt).map_err(|e| e.to_string())?;
    writer.write_all(&base_nonce).map_err(|e| e.to_string())?;

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut chunk_idx: u64 = 0;

    loop {
        let mut bytes_read = 0;
        while bytes_read < CHUNK_SIZE {
            let n = reader.read(&mut buf[bytes_read..]).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            bytes_read += n;
        }
        if bytes_read == 0 {
            // খালি ফাইল (0 bytes) হলে অন্তত একটি এম্পটি চাঙ্ক লিখব
            if chunk_idx == 0 {
                let n_bytes = chunk_nonce(&base_nonce, 0);
                let ct = cipher
                    .encrypt(Nonce::from_slice(&n_bytes), &[][..])
                    .map_err(|_| "Encryption failed".to_string())?;
                writer.write_all(&ct).map_err(|e| e.to_string())?;
            }
            break;
        }

        let n_bytes = chunk_nonce(&base_nonce, chunk_idx);
        let ct = cipher
            .encrypt(Nonce::from_slice(&n_bytes), &buf[..bytes_read])
            .map_err(|_| "Chunk encryption failed".to_string())?;
        writer.write_all(&ct).map_err(|e| e.to_string())?;
        chunk_idx += 1;
    }

    writer.flush().map_err(|e| e.to_string())?;
    Ok(out_name)
}

/// স্ট্রিমিং উপায়ে ডিস্কে এক্সপোর্ট করে (V2 Chunked এবং V1 Legacy উভয়ই সাপোর্ট করে)
pub fn decrypt_vault_file_to_disk(enc_path: &Path, dest_path: &str, password: &str) -> Result<(), String> {
    let mut in_file = File::open(enc_path).map_err(|e| format!("Read error: {}", e))?;
    let mut magic = [0u8; 8];
    let n = in_file.read(&mut magic).map_err(|e| e.to_string())?;

    if n < 8 || &magic != MAGIC_V2 {
        // Legacy V1 ফাইল
        in_file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let mut all = Vec::new();
        in_file.read_to_end(&mut all).map_err(|e| e.to_string())?;
        let plain = decrypt_bytes(&all, password)?;
        fs::write(dest_path, plain).map_err(|e| format!("Write error: {}", e))?;
        return Ok(());
    }

    let mut salt = [0u8; 16];
    let mut base_nonce = [0u8; 12];
    in_file.read_exact(&mut salt).map_err(|e| e.to_string())?;
    in_file.read_exact(&mut base_nonce).map_err(|e| e.to_string())?;

    let key = derive_key(password, &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| format!("Cipher init failed: {}", e))?;

    let out_file = File::create(dest_path).map_err(|e| format!("Write error: {}", e))?;
    let mut writer = BufWriter::with_capacity(CHUNK_SIZE, out_file);
    let mut enc_buf = vec![0u8; ENC_CHUNK_SIZE];
    let mut chunk_idx: u64 = 0;

    loop {
        let mut bytes_read = 0;
        while bytes_read < ENC_CHUNK_SIZE {
            let r = in_file.read(&mut enc_buf[bytes_read..]).map_err(|e| e.to_string())?;
            if r == 0 {
                break;
            }
            bytes_read += r;
        }
        if bytes_read == 0 {
            break;
        }

        let n_bytes = chunk_nonce(&base_nonce, chunk_idx);
        let plain = cipher
            .decrypt(Nonce::from_slice(&n_bytes), &enc_buf[..bytes_read])
            .map_err(|_| "Wrong password or corrupted chunk!".to_string())?;
        writer.write_all(&plain).map_err(|e| e.to_string())?;
        chunk_idx += 1;
    }

    writer.flush().map_err(|e| e.to_string())?;
    Ok(())
}

/// ভিডিও/অডিও স্ট্রিমিংয়ের জন্য ডিক্রিপ্টেড ফাইলের মোট আসল সাইজ বের করে
pub fn get_decrypted_file_size(enc_path: &Path, password: &str) -> Result<u64, String> {
    let meta = fs::metadata(enc_path).map_err(|e| e.to_string())?;
    let file_len = meta.len();

    let mut f = File::open(enc_path).map_err(|e| e.to_string())?;
    let mut magic = [0u8; 8];
    if file_len >= HEADER_V2_LEN && f.read_exact(&mut magic).is_ok() && &magic == MAGIC_V2 {
        let mut salt = [0u8; 16];
        let mut base_nonce = [0u8; 12];
        f.read_exact(&mut salt).map_err(|e| e.to_string())?;
        f.read_exact(&mut base_nonce).map_err(|e| e.to_string())?;

        // পাসওয়ার্ড সঠিক কি না যাচাই করতে প্রথম চাঙ্ক টেস্ট করা
        let key = derive_key(password, &salt)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
        let payload_len = file_len - HEADER_V2_LEN;
        if payload_len < TAG_SIZE as u64 {
            return Err("Corrupted V2 file".into());
        }
        let first_chunk_len = std::cmp::min(payload_len, ENC_CHUNK_SIZE as u64) as usize;
        let mut first_buf = vec![0u8; first_chunk_len];
        f.read_exact(&mut first_buf).map_err(|e| e.to_string())?;
        let n0 = chunk_nonce(&base_nonce, 0);
        cipher
            .decrypt(Nonce::from_slice(&n0), &first_buf[..])
            .map_err(|_| "Wrong password or tampered file!".to_string())?;

        let full_chunks = payload_len / (ENC_CHUNK_SIZE as u64);
        let rem = payload_len % (ENC_CHUNK_SIZE as u64);
        let total_plain = if rem == 0 {
            full_chunks * (CHUNK_SIZE as u64)
        } else {
            full_chunks * (CHUNK_SIZE as u64) + (rem - TAG_SIZE as u64)
        };
        Ok(total_plain)
    } else {
        let all = fs::read(enc_path).map_err(|e| e.to_string())?;
        let plain = decrypt_bytes(&all, password)?;
        Ok(plain.len() as u64)
    }
}

/// যেকোনো বাইট রেঞ্জ (start..=end) সরাসরি RAM-এ ডিক্রিপ্ট করে দেয় (Video Seeking-এর জন্য)
#[allow(dead_code)]
#[allow(dead_code)]
pub fn read_decrypted_range(
    enc_path: &Path,
    password: &str,
    start: u64,
    end: u64,
) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(enc_path).map_err(|e| e.to_string())?;
    let file_len = meta.len();

    let mut f = File::open(enc_path).map_err(|e| e.to_string())?;
    let mut magic = [0u8; 8];
    if file_len < HEADER_V2_LEN || f.read_exact(&mut magic).is_err() || &magic != MAGIC_V2 {
        // Legacy V1 fallback
        let all = fs::read(enc_path).map_err(|e| e.to_string())?;
        let plain = decrypt_bytes(&all, password)?;
        let s = std::cmp::min(start as usize, plain.len());
        let e = std::cmp::min((end + 1) as usize, plain.len());
        return Ok(plain[s..e].to_vec());
    }

    let mut salt = [0u8; 16];
    let mut base_nonce = [0u8; 12];
    f.read_exact(&mut salt).map_err(|e| e.to_string())?;
    f.read_exact(&mut base_nonce).map_err(|e| e.to_string())?;

    let key = derive_key(password, &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;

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

        let n_bytes = chunk_nonce(&base_nonce, chunk_idx);
        let plain_chunk = cipher
            .decrypt(Nonce::from_slice(&n_bytes), &enc_buf[..])
            .map_err(|_| "Stream decryption failed".to_string())?;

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
