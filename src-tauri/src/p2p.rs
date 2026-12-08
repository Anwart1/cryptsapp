use crate::crypto::{decrypt_with_raw_key, encrypt_with_raw_key};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PeerDevice {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    #[serde(skip)]
    pub last_seen: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct P2PPacket {
    pub sender_name: String,
    pub sender_port: u16,
    pub kind: String,
    pub msg_id: Option<String>,
    pub reply_to: Option<String>,
    pub file_name: Option<String>,
    pub payload: Vec<u8>,
}

#[derive(Serialize, Clone)]
pub struct IncomingEvent {
    pub event_type: String,
    pub sender_name: String,
    pub sender_ip: String,
    pub sender_port: u16,
    pub kind: String,
    pub msg_id: Option<String>,
    pub reply_to: Option<String>,
    pub text: String,
    pub saved_path: Option<String>,
}

pub struct ActiveSession {
    pub peer_name: String,
    pub peer_ip: String,
    pub peer_port: u16,
    pub shared_key: [u8; 32],
}

#[derive(Serialize, Clone)]
pub struct SessionInfo {
    pub key: String,
    pub peer_name: String,
    pub peer_ip: String,
    pub peer_port: u16,
}

pub type PeerMap = Arc<Mutex<HashMap<String, PeerDevice>>>;
pub type SessionMap = Arc<Mutex<HashMap<String, ActiveSession>>>;
pub type PendingSecrets = Arc<Mutex<HashMap<String, StaticSecret>>>;

pub static MY_PORT: AtomicU16 = AtomicU16::new(0);
static MY_USERNAME: RwLock<Option<String>> = RwLock::new(None);

pub fn get_my_port() -> u16 {
    MY_PORT.load(Ordering::Relaxed)
}

pub fn set_my_username(name: String) {
    if let Ok(mut guard) = MY_USERNAME.write() {
        *guard = Some(name);
    }
}

pub fn get_my_username() -> String {
    if let Ok(guard) = MY_USERNAME.read() {
        if let Some(ref name) = *guard {
            if !name.trim().is_empty() {
                return name.clone();
            }
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "CryptsApp".to_string())
}

pub fn compute_sas_code(local_pub: &[u8; 32], remote_pub: &[u8; 32]) -> String {
    let mut first = *local_pub;
    let mut second = *remote_pub;
    if first > second {
        std::mem::swap(&mut first, &mut second);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"CRYPTSAPP_SAS_V1");
    hasher.update(first);
    hasher.update(second);
    let digest = hasher.finalize();
    format!(
        "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn get_local_ip() -> String {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                return addr.ip().to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

pub fn start_p2p_engine(
    app: AppHandle,
    device_name: String,
    peers: PeerMap,
    sessions: SessionMap,
    pending: PendingSecrets,
) {
    set_my_username(device_name.clone());
    let app_clone = app.clone();
    let peers_clone = peers.clone();

    tauri::async_runtime::spawn(async move {
        let listener = TcpListener::bind("0.0.0.0:0")
            .await
            .expect("Failed to bind P2P TCP port");
        let port = listener.local_addr().unwrap().port();
        MY_PORT.store(port, Ordering::Relaxed);

        let local_ip = get_local_ip();
        start_mdns_discovery(device_name, local_ip.clone(), port, peers_clone.clone());
        start_local_udp_beacon(local_ip, port, peers_clone);

        while let Ok((mut socket, addr)) = listener.accept().await {
            let app_handle = app_clone.clone();
            let sessions_ref = sessions.clone();
            let pending_ref = pending.clone();

            tokio::spawn(async move {
                let eph_secret = EphemeralSecret::random_from_rng(OsRng);
                let eph_pub = PublicKey::from(&eph_secret);

                let mut peer_pub_bytes = [0u8; 32];
                if socket.read_exact(&mut peer_pub_bytes).await.is_err() {
                    return;
                }
                if socket.write_all(eph_pub.as_bytes()).await.is_err() {
                    return;
                }

                let transport_secret = eph_secret.diffie_hellman(&PublicKey::from(peer_pub_bytes));
                let transport_key = transport_secret.as_bytes();

                let mut len_buf = [0u8; 4];
                if socket.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let msg_len = u32::from_be_bytes(len_buf) as usize;
                if msg_len == 0 || msg_len > 64 * 1024 * 1024 {
                    return;
                }

                let mut enc_buf = vec![0u8; msg_len];
                if socket.read_exact(&mut enc_buf).await.is_err() {
                    return;
                }

                if let Ok(decrypted) = decrypt_with_raw_key(&enc_buf, transport_key) {
                    if let Ok(packet) = serde_json::from_slice::<P2PPacket>(&decrypted) {
                        let sender_ip = addr.ip().to_string();
                        let peer_key = format!("{}:{}", sender_ip, packet.sender_port);

                        match packet.kind.as_str() {
                            "handshake_req" => {
                                if packet.payload.len() == 32 {
                                    let mut pub_arr = [0u8; 32];
                                    pub_arr.copy_from_slice(&packet.payload);
                                    let hex_pub: String =
                                        pub_arr.iter().map(|b| format!("{:02x}", b)).collect();
                                    let sas = compute_sas_code(eph_pub.as_bytes(), &pub_arr);

                                    let _ = app_handle.emit(
                                        "p2p-event",
                                        IncomingEvent {
                                            event_type: "request".into(),
                                            sender_name: packet.sender_name,
                                            sender_ip,
                                            sender_port: packet.sender_port,
                                            kind: "handshake_req".into(),
                                            msg_id: Some(sas),
                                            reply_to: None,
                                            text: hex_pub,
                                            saved_path: None,
                                        },
                                    );
                                }
                            }
                            "handshake_ack" => {
                                if packet.payload.len() == 32 {
                                    let mut peer_sess_pub = [0u8; 32];
                                    peer_sess_pub.copy_from_slice(&packet.payload);

                                    let removed_secret = {
                                        let mut guard = pending_ref.lock().unwrap();
                                        guard.remove(&peer_key).or_else(|| {
                                            let suffix = format!(":{}", packet.sender_port);
                                            guard
                                                .keys()
                                                .find(|k| k.ends_with(&suffix))
                                                .cloned()
                                                .and_then(|k| guard.remove(&k))
                                        })
                                    };

                                    if let Some(my_secret) = removed_secret {
                                        let my_pub = PublicKey::from(&my_secret);
                                        let sas = compute_sas_code(
                                            my_pub.as_bytes(),
                                            &peer_sess_pub,
                                        );
                                        let shared = my_secret
                                            .diffie_hellman(&PublicKey::from(peer_sess_pub));
                                        sessions_ref.lock().unwrap().insert(
                                            peer_key,
                                            ActiveSession {
                                                peer_name: packet.sender_name.clone(),
                                                peer_ip: sender_ip.clone(),
                                                peer_port: packet.sender_port,
                                                shared_key: *shared.as_bytes(),
                                            },
                                        );

                                        let _ = app_handle.emit(
                                            "p2p-event",
                                            IncomingEvent {
                                                event_type: "accepted".into(),
                                                sender_name: packet.sender_name,
                                                sender_ip,
                                                sender_port: packet.sender_port,
                                                kind: "handshake_ack".into(),
                                                msg_id: Some(sas),
                                                reply_to: None,
                                                text: "E2EE Session Established".into(),
                                                saved_path: None,
                                            },
                                        );
                                    }
                                }
                            }
                            "handshake_rej" => {
                                pending_ref.lock().unwrap().remove(&peer_key);
                                let _ = app_handle.emit(
                                    "p2p-event",
                                    IncomingEvent {
                                        event_type: "rejected".into(),
                                        sender_name: packet.sender_name,
                                        sender_ip,
                                        sender_port: packet.sender_port,
                                        kind: "handshake_rej".into(),
                                        msg_id: None,
                                        reply_to: None,
                                        text: "Connection request declined".into(),
                                        saved_path: None,
                                    },
                                );
                            }
                            "disconnect" => {
                                sessions_ref.lock().unwrap().remove(&peer_key);
                                let _ = app_handle.emit(
                                    "p2p-event",
                                    IncomingEvent {
                                        event_type: "disconnected".into(),
                                        sender_name: packet.sender_name,
                                        sender_ip,
                                        sender_port: packet.sender_port,
                                        kind: "disconnect".into(),
                                        msg_id: None,
                                        reply_to: None,
                                        text: "Peer disconnected".into(),
                                        saved_path: None,
                                    },
                                );
                            }
                            "read_ack" => {
                                let session_key = sessions_ref
                                    .lock()
                                    .unwrap()
                                    .get(&peer_key)
                                    .map(|s| s.shared_key);

                                if let Some(s_key) = session_key {
                                    if let Ok(ids_bytes) =
                                        decrypt_with_raw_key(&packet.payload, &s_key)
                                    {
                                        let ids_str =
                                            String::from_utf8_lossy(&ids_bytes).to_string();
                                        let _ = app_handle.emit(
                                            "p2p-event",
                                            IncomingEvent {
                                                event_type: "read_ack".into(),
                                                sender_name: packet.sender_name,
                                                sender_ip,
                                                sender_port: packet.sender_port,
                                                kind: "read_ack".into(),
                                                msg_id: Some(ids_str),
                                                reply_to: None,
                                                text: String::new(),
                                                saved_path: None,
                                            },
                                        );
                                    }
                                }
                            }
                            "delete_msg" => {
                                let session_key = sessions_ref
                                    .lock()
                                    .unwrap()
                                    .get(&peer_key)
                                    .map(|s| s.shared_key);

                                if let Some(s_key) = session_key {
                                    if let Ok(target_id_bytes) =
                                        decrypt_with_raw_key(&packet.payload, &s_key)
                                    {
                                        let target_id =
                                            String::from_utf8_lossy(&target_id_bytes).to_string();
                                        let _ = app_handle.emit(
                                            "p2p-event",
                                            IncomingEvent {
                                                event_type: "delete_msg".into(),
                                                sender_name: packet.sender_name,
                                                sender_ip,
                                                sender_port: packet.sender_port,
                                                kind: "delete_msg".into(),
                                                msg_id: Some(target_id),
                                                reply_to: None,
                                                text: String::new(),
                                                saved_path: None,
                                            },
                                        );
                                    }
                                }
                            }
                            "text" | "file" => {
                                let session_key = sessions_ref
                                    .lock()
                                    .unwrap()
                                    .get(&peer_key)
                                    .map(|s| s.shared_key);

                                if let Some(s_key) = session_key {
                                    if let Ok(inner_plain) =
                                        decrypt_with_raw_key(&packet.payload, &s_key)
                                    {
                                        let mut saved_path = None;
                                        let display_text = if packet.kind == "file" {
                                            let fname = packet
                                                .file_name
                                                .unwrap_or_else(|| "received_file".into());
                                            let mut dl_dir = dirs_fallback();
                                            dl_dir.push("CryptsApp_Drops");
                                            let _ = fs::create_dir_all(&dl_dir);
                                            let full_path = dl_dir.join(&fname);
                                            if fs::write(&full_path, &inner_plain).is_ok() {
                                                saved_path =
                                                    Some(full_path.to_string_lossy().to_string());
                                            }
                                            fname
                                        } else {
                                            String::from_utf8_lossy(&inner_plain).to_string()
                                        };

                                        let _ = app_handle.emit(
                                            "p2p-event",
                                            IncomingEvent {
                                                event_type: "message".into(),
                                                sender_name: packet.sender_name,
                                                sender_ip,
                                                sender_port: packet.sender_port,
                                                kind: packet.kind,
                                                msg_id: packet.msg_id,
                                                reply_to: packet.reply_to,
                                                text: display_text,
                                                saved_path,
                                            },
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            });
        }
    });
}

fn dirs_fallback() -> PathBuf {
    #[cfg(target_os = "android")]
    {
        return PathBuf::from("/sdcard/Download");
    }
    #[cfg(not(target_os = "android"))]
    {
        std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map(|h| PathBuf::from(h).join("Downloads"))
            .unwrap_or_else(|_| std::env::temp_dir())
    }
}

pub async fn send_raw_packet(
    target_ip: &str,
    target_port: u16,
    packet: P2PPacket,
) -> Result<(), String> {
    let addr = format!("{}:{}", target_ip, target_port);
    let mut stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("Connection to {} failed: {}", addr, e))?;

    let secret = EphemeralSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);

    stream.write_all(public.as_bytes()).await.map_err(|e| e.to_string())?;

    let mut peer_pub_bytes = [0u8; 32];
    stream.read_exact(&mut peer_pub_bytes).await.map_err(|e| e.to_string())?;

    let shared_secret = secret.diffie_hellman(&PublicKey::from(peer_pub_bytes));
    let key = shared_secret.as_bytes();

    let raw_json = serde_json::to_vec(&packet).map_err(|e| e.to_string())?;
    let encrypted = encrypt_with_raw_key(&raw_json, key)?;

    let len_bytes = (encrypted.len() as u32).to_be_bytes();
    stream.write_all(&len_bytes).await.map_err(|e| e.to_string())?;
    stream.write_all(&encrypted).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    Ok(())
}

fn upsert_peer(peers: &PeerMap, name: String, ip: String, port: u16) {
    let unique_id = format!("port-{}", port);
    if let Ok(mut map) = peers.lock() {
        if let Some(existing) = map.get_mut(&unique_id) {
            existing.name = name;
            existing.last_seen = now_secs();
            if existing.ip != "127.0.0.1" && ip == "127.0.0.1" {
                existing.ip = ip;
            }
        } else {
            map.insert(
                unique_id.clone(),
                PeerDevice {
                    id: unique_id,
                    name,
                    ip,
                    port,
                    last_seen: now_secs(),
                },
            );
        }
    }
}

fn compute_subnet_broadcast(local_ip: &str) -> Option<String> {
    let parts: Vec<&str> = local_ip.split('.').collect();
    if parts.len() == 4 && local_ip != "127.0.0.1" {
        Some(format!("{}.{}.{}.255", parts[0], parts[1], parts[2]))
    } else {
        None
    }
}

fn start_local_udp_beacon(my_ip: String, my_port: u16, peers: PeerMap) {
    tauri::async_runtime::spawn(async move {
        let mut bound_socket = None;
        // Exclusive bind on 45890..45899 so Windows doesn't steal packets via SO_REUSEADDR
        for p in 45890..45899 {
            if let Ok(sock) = UdpSocket::bind(("0.0.0.0", p)).await {
                let _ = sock.set_broadcast(true);
                bound_socket = Some(sock);
                break;
            }
        }

        if let Some(sock) = bound_socket {
            let sock = Arc::new(sock);
            let recv_sock = sock.clone();
            let peers_recv = peers.clone();

            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((len, src_addr)) = recv_sock.recv_from(&mut buf).await {
                    let msg = String::from_utf8_lossy(&buf[..len]);
                    let parts: Vec<&str> = msg.split('|').collect();
                    if parts.len() == 4 && parts[0] == "CRYPTSAPP_BEACON" {
                        let peer_name = parts[1];
                        let adv_ip = parts[2];
                        if let Ok(peer_port) = parts[3].parse::<u16>() {
                            if peer_port == my_port {
                                continue;
                            }
                            let final_ip = if src_addr.ip().is_loopback() {
                                "127.0.0.1".to_string()
                            } else if adv_ip != "127.0.0.1" {
                                adv_ip.to_string()
                            } else {
                                src_addr.ip().to_string()
                            };

                            upsert_peer(&peers_recv, peer_name.to_string(), final_ip, peer_port);
                        }
                    }
                }
            });

            loop {
                let current_name = get_my_username().replace('|', "_");
                let payload = format!("CRYPTSAPP_BEACON|{}|{}|{}", current_name, my_ip, my_port);
                let subnet_bcast = compute_subnet_broadcast(&my_ip);
                for target_port in 45890..45899 {
                    let _ = sock.send_to(payload.as_bytes(), ("127.0.0.1", target_port)).await;
                    let _ = sock.send_to(payload.as_bytes(), ("255.255.255.255", target_port)).await;
                    if let Some(ref bcast) = subnet_bcast {
                        let _ = sock.send_to(payload.as_bytes(), (bcast.as_str(), target_port)).await;
                    }
                }
                if let Ok(mut map) = peers.lock() {
                    let cutoff = now_secs().saturating_sub(6);
                    map.retain(|_, p| p.last_seen >= cutoff);
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    });
}

fn start_mdns_discovery(device_name: String, my_ip: String, port: u16, peers: PeerMap) {
    std::thread::spawn(move || {
        let mdns = match ServiceDaemon::new() {
            Ok(d) => d,
            Err(_) => return,
        };

        let service_type = "_cryptsapp._tcp.local.";
        let instance_name = format!("{}-{}", device_name, port);
        let host_name = format!("{}.local.", instance_name);

        let mut properties = HashMap::new();
        properties.insert("device".to_string(), device_name.clone());
        properties.insert("ip".to_string(), my_ip);

        if let Ok(my_service) = ServiceInfo::new(
            service_type,
            &instance_name,
            &host_name,
            "0.0.0.0",
            port,
            Some(properties),
        ) {
            let _ = mdns.register(my_service);
        }

        if let Ok(receiver) = mdns.browse(service_type) {
            while let Ok(event) = receiver.recv() {
                if let ServiceEvent::ServiceResolved(info) = event {
                    let peer_port = info.get_port();
                    if peer_port == port {
                        continue;
                    }
                    let name = info
                        .get_property_val_str("device")
                        .unwrap_or("Unknown Peer")
                        .to_string();
                    if let Some(addr) = info.get_addresses().iter().find(|a| a.is_ipv4()) {
                        upsert_peer(&peers, name, addr.to_string(), peer_port);
                    }
                }
            }
        }
    });
}
