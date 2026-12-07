mod crypto;
mod p2p;
mod streamer;

use p2p::{ActiveSession, P2PPacket, PeerDevice, PeerMap, PendingSecrets, SessionInfo, SessionMap};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use streamer::StreamState;
use tauri::{Manager, State};
use x25519_dalek::{PublicKey, StaticSecret};

struct AppState {
    peers: PeerMap,
    sessions: SessionMap,
    pending: PendingSecrets,
    stream: StreamState,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct VaultFileInfo {
    pub encrypted_name: String,
    pub original_name: String,
    pub size_bytes: u64,
}

#[derive(Serialize)]
pub struct StreamSessionInfo {
    pub file_name: String,
    pub mime_type: String,
    pub stream_url: String,
    pub total_size: u64,
    pub text_preview: Option<String>,
}

fn get_vault_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let mut dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Failed to get app dir: {}", e))?;
    dir.push("vault");
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create vault dir: {}", e))?;
    Ok(dir)
}

#[tauri::command]
fn get_downloads_dir() -> String {
    #[cfg(target_os = "android")]
    {
        return "/sdcard/Download".to_string();
    }
    #[cfg(not(target_os = "android"))]
    {
        std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map(|h| PathBuf::from(h).join("Downloads").to_string_lossy().to_string())
            .unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().to_string())
    }
}
#[tauri::command]
fn vault_has_password(app: tauri::AppHandle) -> Result<bool, String> {
    let vault_dir = get_vault_dir(&app)?;
    Ok(vault_dir.join("vault.verify").exists())
}

#[tauri::command]
fn vault_setup_password(app: tauri::AppHandle, password: String) -> Result<(), String> {
    if password.len() < 4 {
        return Err("Password must be at least 4 characters long.".into());
    }
    let vault_dir = get_vault_dir(&app)?;
    let verify_path = vault_dir.join("vault.verify");
    if verify_path.exists() {
        return Err("Master password is already configured.".into());
    }
    let token = crypto::encrypt_bytes(b"CRYPTSAPP_VAULT_VERIFIED_V1", &password)?;
    fs::write(verify_path, token).map_err(|e| format!("Failed to save verifier: {}", e))?;
    Ok(())
}

#[tauri::command]
fn vault_verify_password(app: tauri::AppHandle, password: String) -> Result<bool, String> {
    let vault_dir = get_vault_dir(&app)?;
    let verify_path = vault_dir.join("vault.verify");
    let token = fs::read(verify_path).map_err(|_| "Vault not initialized.".to_string())?;
    match crypto::decrypt_bytes(&token, &password) {
        Ok(plain) => Ok(plain == b"CRYPTSAPP_VAULT_VERIFIED_V1"),
        Err(_) => Ok(false),
    }
}

#[tauri::command]
fn vault_reset(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    *state.stream.lock().unwrap() = None;
    let vault_dir = get_vault_dir(&app)?;
    if vault_dir.exists() {
        fs::remove_dir_all(&vault_dir)
            .map_err(|e| format!("Failed to wipe vault directory: {}", e))?;
    }
    fs::create_dir_all(&vault_dir)
        .map_err(|e| format!("Failed to recreate vault directory: {}", e))?;
    Ok(())
}

#[tauri::command]
fn encrypt_note(text: String, password: String) -> Result<String, String> {
    let encrypted = crypto::encrypt_bytes(text.as_bytes(), &password)?;
    Ok(encrypted.iter().map(|b| format!("{:02x}", b)).collect())
}

#[tauri::command]
fn decrypt_note(hex_data: String, password: String) -> Result<String, String> {
    let bytes: Result<Vec<u8>, _> = (0..hex_data.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_data[i..i + 2], 16))
        .collect();
    let bytes = bytes.map_err(|_| "Invalid hex data".to_string())?;
    let decrypted = crypto::decrypt_bytes(&bytes, &password)?;
    String::from_utf8(decrypted).map_err(|_| "Invalid UTF-8 text".to_string())
}

#[tauri::command]
fn vault_list_files(app: tauri::AppHandle) -> Result<Vec<VaultFileInfo>, String> {
    let vault_dir = get_vault_dir(&app)?;
    let mut list = Vec::new();
    if let Ok(entries) = fs::read_dir(&vault_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                    if fname.ends_with(".crypt") {
                        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        list.push(VaultFileInfo {
                            original_name: fname.trim_end_matches(".crypt").to_string(),
                            encrypted_name: fname.to_string(),
                            size_bytes,
                        });
                    }
                }
            }
        }
    }
    Ok(list)
}

#[tauri::command]
fn vault_delete_file(app: tauri::AppHandle, encrypted_name: String) -> Result<(), String> {
    let vault_dir = get_vault_dir(&app)?;
    let target = vault_dir.join(&encrypted_name);
    if target.exists() {
        fs::remove_file(&target).map_err(|e| format!("Failed to delete vault file: {}", e))?;
    }
    Ok(())
}

#[tauri::command]
async fn vault_add_file(
    app: tauri::AppHandle,
    source_path: String,
    password: String,
    delete_original: bool,
) -> Result<VaultFileInfo, String> {
    let vault_dir = get_vault_dir(&app)?;
    tokio::task::spawn_blocking(move || {
        let encrypted_name = crypto::encrypt_file_to_vault(&source_path, &vault_dir, &password)?;
        let meta = fs::metadata(vault_dir.join(&encrypted_name))
            .map_err(|e| format!("Metadata error: {}", e))?;

        if delete_original {
            let _ = fs::remove_file(&source_path);
        }

        Ok(VaultFileInfo {
            original_name: encrypted_name.trim_end_matches(".crypt").to_string(),
            encrypted_name,
            size_bytes: meta.len(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn vault_extract_file(
    app: tauri::AppHandle,
    encrypted_name: String,
    dest_path: String,
    password: String,
) -> Result<String, String> {
    let vault_dir = get_vault_dir(&app)?;
    let enc_path = vault_dir.join(&encrypted_name);
    tokio::task::spawn_blocking(move || {
        crypto::decrypt_vault_file_to_disk(&enc_path, &dest_path, &password)?;
        Ok("File decrypted and exported successfully!".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn vault_open_stream(
    app: tauri::AppHandle,
    encrypted_name: String,
    password: String,
    state: State<'_, AppState>,
) -> Result<StreamSessionInfo, String> {
    let vault_dir = get_vault_dir(&app)?;
    let enc_path = vault_dir.join(&encrypted_name);
    let orig_name = encrypted_name.trim_end_matches(".crypt").to_string();

    let (stream_url, mime_type, total_size, text_preview) =
        streamer::prepare_stream(&state.stream, enc_path, &orig_name, &password)?;

    Ok(StreamSessionInfo {
        file_name: orig_name,
        mime_type,
        stream_url,
        total_size,
        text_preview,
    })
}

#[tauri::command]
fn vault_close_stream(state: State<'_, AppState>) {
    *state.stream.lock().unwrap() = None;
}

#[tauri::command]
async fn p2p_request_handshake(
    ip: String,
    port: u16,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let peer_key = format!("{}:{}", ip, port);

    state.pending.lock().unwrap().insert(peer_key, secret);

    let packet = P2PPacket {
        sender_name: p2p::get_my_username(),
        sender_port: p2p::get_my_port(),
        kind: "handshake_req".to_string(),
        msg_id: None,
        reply_to: None,
        file_name: None,
        payload: public.as_bytes().to_vec(),
    };
    p2p::send_raw_packet(&ip, port, packet).await
}

#[tauri::command]
async fn p2p_respond_handshake(
    ip: String,
    port: u16,
    peer_name: String,
    peer_pub_hex: String,
    accept: bool,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let peer_key = format!("{}:{}", ip, port);

    if !accept {
        let packet = P2PPacket {
            sender_name: p2p::get_my_username(),
            sender_port: p2p::get_my_port(),
            kind: "handshake_rej".to_string(),
            msg_id: None,
            reply_to: None,
            file_name: None,
            payload: vec![],
        };
        return p2p::send_raw_packet(&ip, port, packet).await;
    }

    let bytes: Result<Vec<u8>, _> = (0..peer_pub_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&peer_pub_hex[i..i + 2], 16))
        .collect();
    let bytes = bytes.map_err(|_| "Invalid public key hex".to_string())?;
    let mut peer_pub_arr = [0u8; 32];
    if bytes.len() != 32 {
        return Err("Invalid public key length".into());
    }
    peer_pub_arr.copy_from_slice(&bytes);

    let my_secret = StaticSecret::random_from_rng(OsRng);
    let my_public = PublicKey::from(&my_secret);
    let shared = my_secret.diffie_hellman(&PublicKey::from(peer_pub_arr));

    state.sessions.lock().unwrap().insert(
        peer_key,
        ActiveSession {
            peer_name,
            peer_ip: ip.clone(),
            peer_port: port,
            shared_key: *shared.as_bytes(),
        },
    );

    let packet = P2PPacket {
        sender_name: p2p::get_my_username(),
        sender_port: p2p::get_my_port(),
        kind: "handshake_ack".to_string(),
        msg_id: None,
        reply_to: None,
        file_name: None,
        payload: my_public.as_bytes().to_vec(),
    };
    p2p::send_raw_packet(&ip, port, packet).await
}

#[tauri::command]
async fn p2p_disconnect(
    ip: String,
    port: u16,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let peer_key = format!("{}:{}", ip, port);
    state.sessions.lock().unwrap().remove(&peer_key);

    let packet = P2PPacket {
        sender_name: p2p::get_my_username(),
        sender_port: p2p::get_my_port(),
        kind: "disconnect".to_string(),
        msg_id: None,
        reply_to: None,
        file_name: None,
        payload: vec![],
    };
    let _ = p2p::send_raw_packet(&ip, port, packet).await;
    Ok(())
}

#[tauri::command]
async fn p2p_send_text(
    ip: String,
    port: u16,
    text: String,
    msg_id: Option<String>,
    reply_to: Option<String>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let peer_key = format!("{}:{}", ip, port);
    let s_key = state
        .sessions
        .lock()
        .unwrap()
        .get(&peer_key)
        .map(|s| s.shared_key)
        .ok_or("No active handshake! Please connect & accept first.")?;

    let enc_payload = crypto::encrypt_with_raw_key(text.as_bytes(), &s_key)?;
    let packet = P2PPacket {
        sender_name: p2p::get_my_username(),
        sender_port: p2p::get_my_port(),
        kind: "text".to_string(),
        msg_id,
        reply_to,
        file_name: None,
        payload: enc_payload,
    };
    p2p::send_raw_packet(&ip, port, packet).await
}

#[tauri::command]
async fn p2p_mark_messages_read(
    ip: String,
    port: u16,
    msg_ids: Vec<String>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if msg_ids.is_empty() {
        return Ok(());
    }
    let peer_key = format!("{}:{}", ip, port);
    let s_key = state
        .sessions
        .lock()
        .unwrap()
        .get(&peer_key)
        .map(|s| s.shared_key)
        .ok_or("No active handshake!")?;

    let joined = msg_ids.join(",");
    let enc_payload = crypto::encrypt_with_raw_key(joined.as_bytes(), &s_key)?;
    let packet = P2PPacket {
        sender_name: p2p::get_my_username(),
        sender_port: p2p::get_my_port(),
        kind: "read_ack".to_string(),
        msg_id: None,
        reply_to: None,
        file_name: None,
        payload: enc_payload,
    };
    p2p::send_raw_packet(&ip, port, packet).await
}

#[tauri::command]
async fn p2p_delete_message_for_everyone(
    ip: String,
    port: u16,
    target_msg_id: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let peer_key = format!("{}:{}", ip, port);
    let s_key = state
        .sessions
        .lock()
        .unwrap()
        .get(&peer_key)
        .map(|s| s.shared_key)
        .ok_or("No active handshake!")?;

    let enc_payload = crypto::encrypt_with_raw_key(target_msg_id.as_bytes(), &s_key)?;
    let packet = P2PPacket {
        sender_name: p2p::get_my_username(),
        sender_port: p2p::get_my_port(),
        kind: "delete_msg".to_string(),
        msg_id: Some(target_msg_id),
        reply_to: None,
        file_name: None,
        payload: enc_payload,
    };
    p2p::send_raw_packet(&ip, port, packet).await
}

#[tauri::command]
async fn p2p_send_file(
    ip: String,
    port: u16,
    source_path: String,
    msg_id: Option<String>,
    reply_to: Option<String>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let peer_key = format!("{}:{}", ip, port);
    let s_key = state
        .sessions
        .lock()
        .unwrap()
        .get(&peer_key)
        .map(|s| s.shared_key)
        .ok_or("No active handshake! Please connect & accept first.")?;

    let path = Path::new(&source_path);
    let fname = path
        .file_name()
        .ok_or("Invalid file")?
        .to_string_lossy()
        .to_string();
    let data = fs::read(path).map_err(|e| format!("Read error: {}", e))?;
    let enc_payload = crypto::encrypt_with_raw_key(&data, &s_key)?;

    let packet = P2PPacket {
        sender_name: p2p::get_my_username(),
        sender_port: p2p::get_my_port(),
        kind: "file".to_string(),
        msg_id,
        reply_to,
        file_name: Some(fname.clone()),
        payload: enc_payload,
    };
    p2p::send_raw_packet(&ip, port, packet).await?;
    Ok(fname)
}

#[tauri::command]
fn get_active_sessions(state: State<AppState>) -> Vec<SessionInfo> {
    state
        .sessions
        .lock()
        .map(|map| {
            map.iter()
                .map(|(k, s)| SessionInfo {
                    key: k.clone(),
                    peer_name: s.peer_name.clone(),
                    peer_ip: s.peer_ip.clone(),
                    peer_port: s.peer_port,
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tauri::command]
fn get_device_name() -> String {
    p2p::get_my_username()
}

#[tauri::command]
fn set_username(username: String) {
    p2p::set_my_username(username);
}

#[tauri::command]
fn get_my_p2p_port() -> u16 {
    p2p::get_my_port()
}

#[tauri::command]
fn get_nearby_peers(state: State<AppState>) -> Vec<PeerDevice> {
    state
        .peers
        .lock()
        .map(|map| map.values().cloned().collect())
        .unwrap_or_default()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let peers: PeerMap = Arc::new(Mutex::new(HashMap::new()));
    let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
    let pending: PendingSecrets = Arc::new(Mutex::new(HashMap::new()));
    let stream: StreamState = Arc::new(Mutex::new(None));

    let peers_eng = peers.clone();
    let sessions_eng = sessions.clone();
    let pending_eng = pending.clone();
    let stream_srv = stream.clone();
    let dev_name = p2p::get_my_username();

    let custom_origins: streamer::CustomCorsOrigins = std::sync::Arc::new(std::sync::Mutex::new(streamer::default_origins_vec()));
    let custom_origins_srv = custom_origins.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            p2p::start_p2p_engine(
                app.handle().clone(),
                dev_name,
                peers_eng,
                sessions_eng,
                pending_eng,
            );
            streamer::start_stream_server(stream_srv, custom_origins_srv);
            Ok(())
        })
        .manage(custom_origins)
        .manage(AppState {
            peers,
            sessions,
            pending,
            stream,
        })
        .invoke_handler(tauri::generate_handler![
            get_downloads_dir,
            vault_has_password,
            vault_setup_password,
            vault_verify_password,
            vault_reset,
            encrypt_note,
            decrypt_note,
            vault_list_files,
            vault_delete_file,
            vault_add_file,
            vault_extract_file,
            vault_open_stream,
            vault_close_stream,
            p2p_request_handshake,
            p2p_respond_handshake,
            p2p_disconnect,
            p2p_send_text,
            p2p_mark_messages_read,
            p2p_delete_message_for_everyone,
            p2p_send_file,
            get_active_sessions,
            get_device_name,
            set_username,
            get_my_p2p_port,
            get_nearby_peers,
            streamer::get_stream_allowed_origins,
            streamer::add_stream_allowed_origin,
            streamer::remove_stream_allowed_origin,
            streamer::reset_stream_allowed_origins,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
