import { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getVersion } from "@tauri-apps/api/app";
import { listen } from "@tauri-apps/api/event";
import { open, save, ask } from "@tauri-apps/plugin-dialog";
import PdfRamViewer from "./PdfRamViewer";
import {
  Shield,
  Lock,
  Unlock,
  Send,
  Paperclip,
  Wifi,
  Search,
  KeyRound,
  CheckCheck,
  Laptop,
  Eye,
  EyeOff,
  FileLock2,
  Download,
  ArrowDownLeft,
  Plug,
  Handshake,
  PhoneOff,
  Check,
  X,
  Loader2,
  MessageSquareLock,
  Settings,
  Clock,
  Ghost,
  Terminal,
  Flame,
  Bot,
  Crown,
  User,
  AlertTriangle,
  Trash2,
  Reply,
  Forward,
  Ban,
} from "lucide-react";
import "./App.css";

interface ChatItem {
  id: string;
  sender: "me" | "peer" | "system";
  senderLabel?: string;
  kind: "text" | "file";
  text: string;
  replyTo?: string;
  forwarded?: boolean;
  deletedForEveryone?: boolean;
  encryptedHex?: string;
  encryptedFileName?: string;
  savedPath?: string;
  fileSize?: number;
  isDecrypted: boolean;
  isRead?: boolean;
  time: string;
}

interface PeerDevice {
  id: string;
  name: string;
  ip: string;
  port: number;
}

interface SessionInfo {
  key: string;
  peer_name: string;
  peer_ip: string;
  peer_port: number;
}

interface IncomingEvent {
  event_type: "request" | "accepted" | "rejected" | "disconnected" | "message" | "delete_msg" | "read_ack";
  sender_name: string;
  sender_ip: string;
  sender_port: number;
  kind: "text" | "file" | "delete_msg" | string;
  msg_id?: string | null;
  reply_to?: string | null;
  text: string;
  saved_path?: string;
}

interface PendingRequest {
  sender_name: string;
  sender_ip: string;
  sender_port: number;
  pub_hex: string;
}

interface StreamPreview {
  file_name: string;
  mime_type: string;
  stream_url: string;
  total_size: number;
  text_preview?: string | null;
}

type HandshakeState = "none" | "pending" | "connected";

const TIMEOUT_OPTIONS = [5, 10, 15, 30];

const AVATAR_OPTIONS = [
  { id: "shield", label: "Shield", Icon: Shield },
  { id: "ghost", label: "Ghost", Icon: Ghost },
  { id: "terminal", label: "Terminal", Icon: Terminal },
  { id: "flame", label: "Flame", Icon: Flame },
  { id: "bot", label: "Bot", Icon: Bot },
  { id: "crown", label: "Crown", Icon: Crown },
];

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<"vault" | "p2p">("vault");
  const [selectedPeer, setSelectedPeer] = useState<PeerDevice | null>(null);
  const [deviceKind, setDeviceKind] = useState<"phone" | "tablet" | "desktop">(() => {
    if (typeof window === "undefined") return "desktop";
    const w = window.innerWidth;
    if (w < 640) return "phone";
    if (w < 1024) return "tablet";
    return "desktop";
  });
  const [winMetrics, setWinMetrics] = useState(() => {
    if (typeof window === "undefined") {
      return { width: 1280, height: 800, ratio: 1.6, isCompactHeight: false };
    }
    const vv = window.visualViewport;
    const width = Math.round(vv?.width || window.innerWidth);
    const height = Math.round(vv?.height || window.innerHeight);
    return {
      width,
      height,
      ratio: Number((width / Math.max(height, 1)).toFixed(3)),
      isCompactHeight: height < 700,
    };
  });

  useEffect(() => {
    let rafId = 0;
    const updateMetrics = () => {
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(() => {
        const vv = window.visualViewport;
        const width = Math.round(vv?.width || window.innerWidth);
        const height = Math.round(vv?.height || window.innerHeight);
        const ratio = Number((width / Math.max(height, 1)).toFixed(3));
        const isCompactHeight = height < 700;
        setWinMetrics((prev) =>
          prev.width === width &&
          prev.height === height &&
          prev.ratio === ratio &&
          prev.isCompactHeight === isCompactHeight
            ? prev
            : { width, height, ratio, isCompactHeight }
        );
      });
    };

    updateMetrics();
    window.addEventListener("resize", updateMetrics);
    window.addEventListener("orientationchange", updateMetrics);
    window.visualViewport?.addEventListener("resize", updateMetrics);
    window.visualViewport?.addEventListener("scroll", updateMetrics);

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener("resize", updateMetrics);
      window.removeEventListener("orientationchange", updateMetrics);
      window.visualViewport?.removeEventListener("resize", updateMetrics);
      window.visualViewport?.removeEventListener("scroll", updateMetrics);
    };
  }, []);

  const isMobile = deviceKind === "phone";
  const [mobileP2PView, setMobileP2PView] = useState<"list" | "chat">("list");

  useEffect(() => {
    const detectDevice = () => {
      const w = window.innerWidth;
      if (w < 640) setDeviceKind("phone");
      else if (w < 1024) setDeviceKind("tablet");
      else setDeviceKind("desktop");
    };
    detectDevice();
    window.addEventListener("resize", detectDevice);
    window.addEventListener("orientationchange", detectDevice);
    return () => {
      window.removeEventListener("resize", detectDevice);
      window.removeEventListener("orientationchange", detectDevice);
    };
  }, []);
  const [peerStatuses, setPeerStatuses] = useState<Record<string, HandshakeState>>({});
  const [peerChats, setPeerChats] = useState<Record<string, ChatItem[]>>({});
  const [unreadCounts, setUnreadCounts] = useState<Record<string, number>>({});
  const [incomingReq, setIncomingReq] = useState<PendingRequest | null>(null);

  // Reply & Forward States
  const [replyTarget, setReplyTarget] = useState<ChatItem | null>(null);
  const [forwardTarget, setForwardTarget] = useState<ChatItem | null>(null);
  const [selectedForwardTargets, setSelectedForwardTargets] = useState<string[]>([]);
  const [activeSessions, setActiveSessions] = useState<SessionInfo[]>([]);

  // Zero-Disk Streaming Preview State
  const [securePreview, setSecurePreview] = useState<StreamPreview | null>(null);
  const [mediaError, setMediaError] = useState<boolean>(false);
  const [isEncryptingFile, setIsEncryptingFile] = useState<boolean>(false);

  // Settings & Profile States
  const [showSettings, setShowSettings] = useState<boolean>(false);
  const [confirmResetVault, setConfirmResetVault] = useState<boolean>(false);
  const [username, setUsername] = useState<string>(
    () => localStorage.getItem("cryptsapp_username") || ""
  );
  const [avatarId, setAvatarId] = useState<string>(
    () => localStorage.getItem("cryptsapp_avatar") || "shield"
  );
  const [autoCancelEnabled, setAutoCancelEnabled] = useState<boolean>(false);
  const [inactivityMinutes, setInactivityMinutes] = useState<number>(10);
  const [defaultStreamOrigins, setDefaultStreamOrigins] = useState<string[]>([]);
  const [customStreamOrigins, setCustomStreamOrigins] = useState<string[]>([]);
  const [newStreamOrigin, setNewStreamOrigin] = useState<string>("");
  const [streamOriginError, setStreamOriginError] = useState<string | null>(null);

  const lastActivityRef = useRef<Record<string, number>>({});
  const peerStatusesRef = useRef<Record<string, HandshakeState>>({});
  peerStatusesRef.current = peerStatuses;
  const activeTabRef = useRef<"vault" | "p2p">(activeTab);
  activeTabRef.current = activeTab;
  const selectedPeerKeyRef = useRef<string>("");
  selectedPeerKeyRef.current = selectedPeer ? `${selectedPeer.ip}:${selectedPeer.port}` : "";

  const [myPort, setMyPort] = useState<number>(0);
  const [appVersion, setAppVersion] = useState<string>("1.1.0");
  const [manualAddr, setManualAddr] = useState<string>("127.0.0.1:");
  const [peers, setPeers] = useState<PeerDevice[]>([]);

  // Vault Auth States
  const [hasVaultSetup, setHasVaultSetup] = useState<boolean | null>(null);
  const [isVaultUnlocked, setIsVaultUnlocked] = useState<boolean>(false);
  const [vaultPassword, setVaultPassword] = useState<string>("");
  const [setupPassInput, setSetupPassInput] = useState<string>("");
  const [setupConfirmInput, setSetupConfirmInput] = useState<string>("");
  const [unlockInput, setUnlockInput] = useState<string>("");
  const [authError, setAuthError] = useState<string>("");

  const [inputText, setInputText] = useState<string>("");

  const [vaultMessages, setVaultMessages] = useState<ChatItem[]>([
    {
      id: "1",
      sender: "system",
      kind: "text",
      text: "Vault Unlocked! Send secret notes or click 📎 to stream-encrypt any file with Argon2id + ChaCha20-Poly1305.",
      isDecrypted: true,
      time: "Active",
    },
  ]);

  const appendPeerMsg = (peerKey: string, msg: ChatItem) => {
    setPeerChats((prev) => ({
      ...prev,
      [peerKey]: [...(prev[peerKey] || []), msg],
    }));
  };

  const touchActivity = (peerKey: string) => {
    lastActivityRef.current[peerKey] = Date.now();
  };

  useEffect(() => {
    const savedName = localStorage.getItem("cryptsapp_username");
    if (savedName && savedName.trim()) {
      setUsername(savedName);
      invoke("set_username", { username: savedName }).catch(() => { });
    } else {
      invoke<string>("get_device_name").then((defaultName) => {
        setUsername(defaultName);
      });
    }

    invoke<boolean>("vault_has_password")
      .then((exists) => setHasVaultSetup(exists))
      .catch(() => setHasVaultSetup(false));
    getVersion()
      .then((v) => v && setAppVersion(v))
      .catch(() => {});
  }, []);

  const loadVaultFiles = () => {
    invoke<{ encrypted_name: string; original_name: string; size_bytes: number }[]>(
      "vault_list_files"
    )
      .then((files) => {
        const baseMsg: ChatItem = {
          id: "1",
          sender: "system",
          kind: "text",
          text: "Vault Unlocked! Send secret notes or click 📎 to stream-encrypt any file with Argon2id + ChaCha20-Poly1305.",
          isDecrypted: true,
          time: "Active",
        };
        const loadedItems: ChatItem[] = files.map((f, idx) => ({
          id: `saved-${idx}-${f.encrypted_name}`,
          sender: "me",
          kind: "file",
          text: f.original_name,
          encryptedFileName: f.encrypted_name,
          fileSize: f.size_bytes,
          isDecrypted: false,
          time: "Vault",
        }));
        setVaultMessages([baseMsg, ...loadedItems]);
      })
      .catch(() => { });
  };

  const handleDeleteVaultFile = async (msg: ChatItem) => {
    if (!msg.encryptedFileName) return;
    const confirmed = await ask(
      `Permanently delete "${msg.text}" from your encrypted Vault?`,
      {
        title: "Delete Vault File",
        kind: "warning",
        okLabel: "Delete",
        cancelLabel: "Cancel",
      }
    );
    if (!confirmed) return;

    try {
      await invoke("vault_delete_file", { encryptedName: msg.encryptedFileName });
      setVaultMessages((prev) => prev.filter((item) => item.id !== msg.id));
      if (replyTarget?.id === msg.id) setReplyTarget(null);
    } catch (err) {
      alert(`Failed to delete file: ${err}`);
    }
  };

  const handleSetupVaultPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError("");
    if (setupPassInput.length < 4) {
      setAuthError("Password must be at least 4 characters.");
      return;
    }
    if (setupPassInput !== setupConfirmInput) {
      setAuthError("Passwords do not match!");
      return;
    }
    try {
      await invoke("vault_setup_password", { password: setupPassInput });
      setVaultPassword(setupPassInput);
      setHasVaultSetup(true);
      setIsVaultUnlocked(true);
      setSetupPassInput("");
      setSetupConfirmInput("");
      loadVaultFiles();
    } catch (err) {
      setAuthError(String(err));
    }
  };

  const handleUnlockVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError("");
    if (!unlockInput) {
      setAuthError("Enter your Master Password.");
      return;
    }
    try {
      const ok: boolean = await invoke("vault_verify_password", { password: unlockInput });
      if (ok) {
        setVaultPassword(unlockInput);
        setIsVaultUnlocked(true);
        setUnlockInput("");
        loadVaultFiles();
      } else {
        setAuthError("Incorrect Master Password! Access denied.");
      }
    } catch (err) {
      setAuthError(String(err));
    }
  };

  const closeSecurePreview = () => {
    setSecurePreview(null);
    setMediaError(false);
    invoke("vault_close_stream").catch(() => { });
  };

  const handleLockVault = () => {
    setVaultPassword("");
    setIsVaultUnlocked(false);
    closeSecurePreview();
    setAuthError("");
  };

  const handleResetVault = async () => {
    try {
      await invoke("vault_reset");
      setVaultPassword("");
      setIsVaultUnlocked(false);
      setHasVaultSetup(false);
      setSecurePreview(null);
      setMediaError(false);
      setSetupPassInput("");
      setSetupConfirmInput("");
      setUnlockInput("");
      setAuthError("");
      setVaultMessages([]);
      setConfirmResetVault(false);
      setShowSettings(false);
      setActiveTab("vault");
    } catch (err) {
      alert(`Failed to reset vault: ${err}`);
    }
  };

  const handleUsernameChange = (newName: string) => {
    setUsername(newName);
    localStorage.setItem("cryptsapp_username", newName);
    if (newName.trim()) {
      invoke("set_username", { username: newName.trim() }).catch(() => { });
    }
  };

  const handleAvatarChange = (id: string) => {
    setAvatarId(id);
    localStorage.setItem("cryptsapp_avatar", id);
  };

  const refreshStreamOrigins = async () => {
    try {
      const [active, defaults] = await invoke<[string[], string[]]>(
        "get_stream_allowed_origins"
      );
      setCustomStreamOrigins(active);
      setDefaultStreamOrigins(defaults);
      setStreamOriginError(null);
    } catch (err) {
      setStreamOriginError(String(err));
    }
  };

  useEffect(() => {
    if (showSettings) {
      refreshStreamOrigins();
    }
  }, [showSettings]);

  const handleAddStreamOrigin = async (e: React.FormEvent) => {
    e.preventDefault();
    const candidate = newStreamOrigin.trim();
    if (!candidate) return;
    try {
      const updated = await invoke<string[]>("add_stream_allowed_origin", {
        origin: candidate,
      });
      setCustomStreamOrigins(updated);
      setNewStreamOrigin("");
      setStreamOriginError(null);
    } catch (err) {
      setStreamOriginError(String(err));
    }
  };

  const handleRemoveStreamOrigin = async (origin: string) => {
    try {
      const updated = await invoke<string[]>("remove_stream_allowed_origin", {
        origin,
      });
      setCustomStreamOrigins(updated);
      setStreamOriginError(null);
    } catch (err) {
      setStreamOriginError(String(err));
    }
  };

  const handleResetStreamOrigins = async () => {
    try {
      const updated = await invoke<string[]>("reset_stream_allowed_origins");
      setCustomStreamOrigins(updated);
      setStreamOriginError(null);
    } catch (err) {
      setStreamOriginError(String(err));
    }
  };

  useEffect(() => {
    if (!autoCancelEnabled) return;

    const timer = setInterval(() => {
      const now = Date.now();
      const timeoutMs = inactivityMinutes * 60 * 1000;
      const statuses = peerStatusesRef.current;

      Object.entries(statuses).forEach(([peerKey, status]) => {
        if (status === "connected") {
          const last = lastActivityRef.current[peerKey] || now;
          if (now - last >= timeoutMs) {
            const [ip, portStr] = peerKey.split(":");
            const port = parseInt(portStr, 10);
            if (ip && port) {
              invoke("p2p_disconnect", { ip, port }).catch(() => { });
              setPeerStatuses((prev) => ({ ...prev, [peerKey]: "none" }));
              delete lastActivityRef.current[peerKey];

              const timeStr = new Date().toLocaleTimeString([], {
                hour: "2-digit",
                minute: "2-digit",
              });
              appendPeerMsg(peerKey, {
                id: Date.now().toString() + peerKey,
                sender: "system",
                kind: "text",
                text: `⏱️ Session auto-disconnected due to ${inactivityMinutes} min of inactivity. Keys wiped.`,
                isDecrypted: true,
                time: timeStr,
              });
            }
          }
        }
      });
    }, 5000);

    return () => clearInterval(timer);
  }, [autoCancelEnabled, inactivityMinutes]);

  useEffect(() => {
    const interval = setInterval(() => {
      invoke<PeerDevice[]>("get_nearby_peers").then(setPeers).catch(() => { });
      invoke<number>("get_my_p2p_port").then((p) => p && setMyPort(p)).catch(() => {});
      invoke<SessionInfo[]>("get_active_sessions").then(setActiveSessions).catch(() => { });
    }, 2000);

    const unlisten = listen<IncomingEvent>("p2p-event", (event) => {
      const data = event.payload;
      const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      const peerKey = `${data.sender_ip}:${data.sender_port}`;

      if (data.event_type === "request") {
        setIncomingReq({
          sender_name: data.sender_name,
          sender_ip: data.sender_ip,
          sender_port: data.sender_port,
          pub_hex: data.text,
        });
      } else if (data.event_type === "accepted") {
        touchActivity(peerKey);
        setPeerStatuses((prev) => ({ ...prev, [peerKey]: "connected" }));
        appendPeerMsg(peerKey, {
          id: Date.now().toString(),
          sender: "system",
          kind: "text",
          text: `🔐 Handshake accepted by ${data.sender_name}! Independent X25519 E2EE tunnel is live.`,
          isDecrypted: true,
          time: now,
        });
      } else if (data.event_type === "rejected") {
        setPeerStatuses((prev) => ({ ...prev, [peerKey]: "none" }));
        alert(`${data.sender_name} declined your connection request.`);
      } else if (data.event_type === "disconnected") {
        setPeerStatuses((prev) => ({ ...prev, [peerKey]: "none" }));
        delete lastActivityRef.current[peerKey];
        appendPeerMsg(peerKey, {
          id: Date.now().toString(),
          sender: "system",
          kind: "text",
          text: `🔌 ${data.sender_name} disconnected this session.`,
          isDecrypted: true,
          time: now,
        });
      } else if (data.event_type === "read_ack" && data.msg_id) {
        const readIds = new Set(
          data.msg_id
            .split(",")
            .map((id) => id.trim())
            .filter((id) => id.length > 0)
        );
        if (readIds.size > 0) {
          setPeerChats((prev) => ({
            ...prev,
            [peerKey]: (prev[peerKey] || []).map((m) =>
              m.sender === "me" && m.id && readIds.has(m.id) ? { ...m, isRead: true } : m
            ),
          }));
        }
      } else if (data.event_type === "delete_msg" && data.msg_id) {
        const targetId = data.msg_id;
        setPeerChats((prev) => ({
          ...prev,
          [peerKey]: (prev[peerKey] || []).map((m) =>
            m.id === targetId
              ? { ...m, deletedForEveryone: true, text: "This message was deleted" }
              : m
          ),
        }));
      } else if (data.event_type === "message") {
        touchActivity(peerKey);
        const incomingId = data.msg_id || Date.now().toString();
        const isCurrentlyViewing =
          activeTabRef.current === "p2p" && selectedPeerKeyRef.current === peerKey;

        appendPeerMsg(peerKey, {
          id: incomingId,
          sender: "peer",
          senderLabel: `${data.sender_name}`,
          kind: data.kind === "file" ? "file" : "text",
          text: data.text,
          replyTo: data.reply_to || undefined,
          savedPath: data.saved_path,
          isDecrypted: true,
          isRead: isCurrentlyViewing,
          time: now,
        });

        if (isCurrentlyViewing) {
          invoke("p2p_mark_messages_read", {
            ip: data.sender_ip,
            port: data.sender_port,
            msgIds: [incomingId],
          }).catch(() => { });
        } else {
          setUnreadCounts((prev) => ({
            ...prev,
            [peerKey]: (prev[peerKey] || 0) + 1,
          }));
        }
      }
    });

    return () => {
      clearInterval(interval);
      unlisten.then((fn) => fn());
    };
  }, []);

  useEffect(() => {
    if (activeTab !== "p2p" || !selectedPeer) return;
    const pKey = `${selectedPeer.ip}:${selectedPeer.port}`;
    if ((peerStatuses[pKey] || "none") !== "connected") return;

    const msgs = peerChats[pKey] || [];
    const unreadIds = msgs
      .filter((m) => m.sender === "peer" && !m.isRead && !m.deletedForEveryone)
      .map((m) => m.id);

    if (unreadIds.length > 0) {
      setPeerChats((prev) => ({
        ...prev,
        [pKey]: (prev[pKey] || []).map((m) =>
          unreadIds.includes(m.id) ? { ...m, isRead: true } : m
        ),
      }));
      setUnreadCounts((prev) => ({ ...prev, [pKey]: 0 }));
      invoke("p2p_mark_messages_read", {
        ip: selectedPeer.ip,
        port: selectedPeer.port,
        msgIds: unreadIds,
      }).catch(() => { });
    }
  }, [activeTab, selectedPeer, peerChats, peerStatuses]);

  const handleDeleteMessageForMe = (msgId: string) => {
    if (activeTab === "vault") {
      setVaultMessages((prev) => prev.filter((m) => m.id !== msgId));
    } else if (currentPeerKey) {
      setPeerChats((prev) => ({
        ...prev,
        [currentPeerKey]: (prev[currentPeerKey] || []).filter((m) => m.id !== msgId),
      }));
    }
    if (replyTarget?.id === msgId) setReplyTarget(null);
  };

  const handleDeleteMessageForEveryone = async (msg: ChatItem) => {
    if (activeTab !== "p2p" || !selectedPeer || currentHandshakeStatus !== "connected") return;
    try {
      await invoke("p2p_delete_message_for_everyone", {
        ip: selectedPeer.ip,
        port: selectedPeer.port,
        targetMsgId: msg.id,
      });
      setPeerChats((prev) => ({
        ...prev,
        [currentPeerKey]: (prev[currentPeerKey] || []).map((m) =>
          m.id === msg.id
            ? { ...m, deletedForEveryone: true, text: "You deleted this message" }
            : m
        ),
      }));
    } catch (err) {
      alert(`Failed to delete for everyone: ${err}`);
    }
  };

  const toggleForwardSelection = (key: string) => {
    setSelectedForwardTargets((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const handleForwardToMultipleTargets = async () => {
    if (!forwardTarget || selectedForwardTargets.length === 0) return;
    const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const fwdText =
      forwardTarget.kind === "file"
        ? `[Forwarded File] ${forwardTarget.text}`
        : forwardTarget.text;

    try {
      for (const targetKey of selectedForwardTargets) {
        if (targetKey === "vault") {
          if (!isVaultUnlocked || !vaultPassword) continue;
          const hex: string = await invoke("encrypt_note", {
            text: fwdText,
            password: vaultPassword,
          });
          setVaultMessages((prev) => [
            ...prev,
            {
              id: `${Date.now()}-vault-${Math.random().toString(36).slice(2, 6)}`,
              sender: "me",
              kind: "text",
              text: fwdText,
              forwarded: true,
              encryptedHex: hex,
              isDecrypted: true,
              time: now,
            },
          ]);
        } else {
          const sess = activeSessions.find((s) => s.key === targetKey);
          if (!sess) continue;
          const msgId = `${Date.now()}-${sess.peer_port}-${Math.random().toString(36).slice(2, 6)}`;
          await invoke("p2p_send_text", {
            ip: sess.peer_ip,
            port: sess.peer_port,
            text: fwdText,
            msgId,
            replyTo: null,
          });
          touchActivity(sess.key);
          appendPeerMsg(sess.key, {
            id: msgId,
            sender: "me",
            kind: "text",
            text: fwdText,
            forwarded: true,
            isDecrypted: true,
            time: now,
          });
        }
      }
      setForwardTarget(null);
      setSelectedForwardTargets([]);
    } catch (err) {
      alert(`Forward failed: ${err}`);
    }
  };

  const handleDownloadP2PFile = async (msg: ChatItem) => {
    const dlDir = await invoke<string>("get_downloads_dir").catch(() => "");
    const defaultPath = dlDir ? `${dlDir}/${msg.text}` : msg.text;
    const dest = await save({ defaultPath });
    if (!dest) return;

    if (msg.savedPath) {
      alert(`File is already saved at:\n${msg.savedPath}\n\nChosen export target: ${dest}`);
    } else {
      alert(`Saved file to ${dest}`);
    }
  };

  const handleSelectPeer = (peer: PeerDevice) => {
    const peerKey = `${peer.ip}:${peer.port}`;
    setSelectedPeer(peer);
    setReplyTarget(null);
    setUnreadCounts((prev) => ({ ...prev, [peerKey]: 0 }));
    if (window.innerWidth < 768) setMobileP2PView("chat");
  };

  const handleManualConnect = () => {
    const [ip, portStr] = manualAddr.trim().split(":");
    const port = parseInt(portStr, 10);
    if (!ip || !port) {
      alert("Enter valid IP:Port (e.g. 127.0.0.1:45123)");
      return;
    }
    handleSelectPeer({
      id: `${ip}:${port}`,
      name: `Peer (${ip})`,
      ip,
      port,
    });
  };

  const handleRequestHandshake = async () => {
    if (!selectedPeer) return;
    const peerKey = `${selectedPeer.ip}:${selectedPeer.port}`;
    try {
      setPeerStatuses((prev) => ({ ...prev, [peerKey]: "pending" }));
      await invoke("p2p_request_handshake", {
        ip: selectedPeer.ip,
        port: selectedPeer.port,
      });
    } catch (err) {
      setPeerStatuses((prev) => ({ ...prev, [peerKey]: "none" }));
      alert(`Handshake request failed: ${err}`);
    }
  };

  const handleRespondHandshake = async (accept: boolean) => {
    if (!incomingReq) return;
    const req = incomingReq;
    const peerKey = `${req.sender_ip}:${req.sender_port}`;
    setIncomingReq(null);

    try {
      await invoke("p2p_respond_handshake", {
        ip: req.sender_ip,
        port: req.sender_port,
        peerName: req.sender_name,
        peerPubHex: req.pub_hex,
        accept,
      });

      if (accept) {
        touchActivity(peerKey);
        const peerObj = {
          id: peerKey,
          name: req.sender_name,
          ip: req.sender_ip,
          port: req.sender_port,
        };
        setSelectedPeer(peerObj);
        setPeerStatuses((prev) => ({ ...prev, [peerKey]: "connected" }));
        setUnreadCounts((prev) => ({ ...prev, [peerKey]: 0 }));
        setActiveTab("p2p");
        if (window.innerWidth < 768) setMobileP2PView("chat");
        const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        appendPeerMsg(peerKey, {
          id: Date.now().toString(),
          sender: "system",
          kind: "text",
          text: `🔐 Connected with ${req.sender_name} (${peerKey}). Dedicated E2EE chat active!`,
          isDecrypted: true,
          time: now,
        });
      }
    } catch (err) {
      alert(`Failed to respond: ${err}`);
    }
  };

  const handleDisconnect = async () => {
    if (!selectedPeer) return;
    const peerKey = `${selectedPeer.ip}:${selectedPeer.port}`;
    try {
      await invoke("p2p_disconnect", {
        ip: selectedPeer.ip,
        port: selectedPeer.port,
      });
      setPeerStatuses((prev) => ({ ...prev, [peerKey]: "none" }));
      delete lastActivityRef.current[peerKey];
      const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      appendPeerMsg(peerKey, {
        id: Date.now().toString(),
        sender: "system",
        kind: "text",
        text: `🔌 You disconnected from ${selectedPeer.name}. Session key wiped.`,
        isDecrypted: true,
        time: now,
      });
    } catch (err) {
      console.error(err);
    }
  };

  const currentPeerKey = selectedPeer ? `${selectedPeer.ip}:${selectedPeer.port}` : "";
  const currentHandshakeStatus: HandshakeState = currentPeerKey
    ? peerStatuses[currentPeerKey] || "none"
    : "none";

  const handleSendText = async () => {
    if (!inputText.trim()) return;
    const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const replySnippet = replyTarget ? replyTarget.text : undefined;
    const msgId = Date.now().toString();

    if (activeTab === "vault") {
      if (!isVaultUnlocked || !vaultPassword) return;
      try {
        const hex: string = await invoke("encrypt_note", {
          text: inputText,
          password: vaultPassword,
        });
        setVaultMessages((prev) => [
          ...prev,
          {
            id: msgId,
            sender: "me",
            kind: "text",
            text: inputText,
            replyTo: replySnippet,
            encryptedHex: hex,
            isDecrypted: true,
            time: now,
          },
        ]);
        setInputText("");
        setReplyTarget(null);
      } catch (err) {
        alert(`Encryption error: ${err}`);
      }
    } else {
      if (!selectedPeer || currentHandshakeStatus !== "connected") {
        alert("Complete the handshake first before sending messages!");
        return;
      }
      try {
        await invoke("p2p_send_text", {
          ip: selectedPeer.ip,
          port: selectedPeer.port,
          text: inputText,
          msgId,
          replyTo: replySnippet || null,
        });
        touchActivity(currentPeerKey);
        appendPeerMsg(currentPeerKey, {
          id: msgId,
          sender: "me",
          kind: "text",
          text: inputText,
          replyTo: replySnippet,
          isDecrypted: true,
          time: now,
        });
        setInputText("");
        setReplyTarget(null);
      } catch (err) {
        alert(`P2P Send failed: ${err}`);
      }
    }
  };

  const handleAttachFile = async () => {
    if (activeTab === "vault" && (!isVaultUnlocked || !vaultPassword)) return;
    if (activeTab === "p2p" && (!selectedPeer || currentHandshakeStatus !== "connected")) {
      alert("Complete the handshake first before dropping files!");
      return;
    }

    const selected = await open({ multiple: false });
    if (!selected || typeof selected !== "string") return;
    const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const replySnippet = replyTarget ? replyTarget.text : undefined;
    const msgId = Date.now().toString();

    if (activeTab === "vault") {
      const deleteOriginal = await ask(
        "Do you want to delete the original unencrypted file from disk after locking it into the Vault?",
        {
          title: "Move to Vault",
          kind: "warning",
          okLabel: "Delete Original",
          cancelLabel: "Keep Original",
        }
      );

      setIsEncryptingFile(true);
      try {
        const res: { encrypted_name: string; original_name: string; size_bytes: number } =
          await invoke("vault_add_file", {
            sourcePath: selected,
            password: vaultPassword,
            deleteOriginal,
          });
        setVaultMessages((prev) => [
          ...prev,
          {
            id: msgId,
            sender: "me",
            kind: "file",
            text: res.original_name,
            replyTo: replySnippet,
            encryptedFileName: res.encrypted_name,
            fileSize: res.size_bytes,
            isDecrypted: false,
            time: now,
          },
        ]);
        setReplyTarget(null);
      } catch (err) {
        alert(`Failed to encrypt file: ${err}`);
      } finally {
        setIsEncryptingFile(false);
      }
    } else if (selectedPeer) {
      try {
        const sentName: string = await invoke("p2p_send_file", {
          ip: selectedPeer.ip,
          port: selectedPeer.port,
          sourcePath: selected,
          msgId,
          replyTo: replySnippet || null,
        });
        touchActivity(currentPeerKey);
        appendPeerMsg(currentPeerKey, {
          id: msgId,
          sender: "me",
          kind: "file",
          text: sentName,
          replyTo: replySnippet,
          isDecrypted: true,
          time: now,
        });
        setReplyTarget(null);
      } catch (err) {
        alert(`P2P File Drop failed: ${err}`);
      }
    }
  };

  const handleSecureView = async (msg: ChatItem) => {
    if (!msg.encryptedFileName || !isVaultUnlocked || !vaultPassword) return;
    try {
      const preview: StreamPreview = await invoke("vault_open_stream", {
        encryptedName: msg.encryptedFileName,
        password: vaultPassword,
      });
      setMediaError(false);
      setSecurePreview(preview);
    } catch (err) {
      alert(`Secure View failed: ${err}`);
    }
  };

  const handleExportFile = async (msg: ChatItem) => {
    if (!msg.encryptedFileName || !isVaultUnlocked || !vaultPassword) return;
    const dlDir = await invoke<string>("get_downloads_dir").catch(() => "");
    const defaultPath = dlDir ? `${dlDir}/${msg.text}` : msg.text;
    const dest = await save({ defaultPath });
    if (!dest) return;

    try {
      const status: string = await invoke("vault_extract_file", {
        encryptedName: msg.encryptedFileName,
        destPath: dest,
        password: vaultPassword,
      });
      alert(status);
    } catch (err) {
      alert(`Decryption failed: ${err}`);
    }
  };

  const toggleReveal = (id: string) => {
    setVaultMessages((prev) =>
      prev.map((msg) => (msg.id === id ? { ...msg, isDecrypted: !msg.isDecrypted } : msg))
    );
  };

  const ActiveAvatar =
    AVATAR_OPTIONS.find((a) => a.id === avatarId)?.Icon || Shield;

  const currentPeerMessages: ChatItem[] = currentPeerKey
    ? peerChats[currentPeerKey] || [
      {
        id: "init-" + currentPeerKey,
        sender: "system",
        kind: "text",
        text: `Private E2EE channel with ${selectedPeer?.name} (${currentPeerKey}). Click "Request Handshake" to start.`,
        isDecrypted: true,
        time: "New",
      },
    ]
    : [
      {
        id: "no-peer",
        sender: "system",
        kind: "text",
        text: "Select a device from the left sidebar to open its dedicated encrypted chat window.",
        isDecrypted: true,
        time: "LAN",
      },
    ];

  const activeMessages = activeTab === "vault" ? vaultMessages : currentPeerMessages;
  const isInputReady =
    activeTab === "vault" ? isVaultUnlocked : currentHandshakeStatus === "connected";
  const activeSessionCount = Object.values(peerStatuses).filter((s) => s === "connected").length;

  return (
    <div
      style={{
        height: `${winMetrics.height}px`,
        ...(isMobile
          ? {
              paddingTop: "max(env(safe-area-inset-top, 0px), 22px)",
              paddingBottom: "max(env(safe-area-inset-bottom, 0px), 2px)",
              touchAction: "manipulation",
            }
          : {}),
      }}
      onWheel={(e) => { if (e.ctrlKey) e.preventDefault(); }}
      className={`box-border flex ${isMobile ? "flex-col h-dvh" : deviceKind === "tablet" ? "h-dvh" : "h-screen"} w-screen bg-[#0b141a] text-[#e9edef] select-none overflow-hidden overscroll-none font-sans relative`}
    >
      {/* Mobile WhatsApp-style Top Bar */}
      {isMobile && (
        <div className="h-13 bg-[#202c33] px-3.5 flex items-center justify-between border-b border-[#222d34] shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            {activeTab === "p2p" && mobileP2PView === "chat" && selectedPeer ? (
              <button
                type="button"
                onClick={() => setMobileP2PView("list")}
                className="text-xs font-semibold text-[#00a884] px-2.5 py-1 rounded-full bg-[#111b21] border border-[#2a3942]"
              >
                ← Peers
              </button>
            ) : (
              <div className="w-8 h-8 rounded-full bg-[#00a884] text-[#111b21] flex items-center justify-center shrink-0">
                <ActiveAvatar size={17} />
              </div>
            )}
            <div className="min-w-0">
              <h1 className="font-bold text-[16px] leading-tight truncate text-[#e9edef]">
                {activeTab === "p2p" && mobileP2PView === "chat" && selectedPeer
                  ? selectedPeer.name
                  : "CryptsApp"}
              </h1>
              <p className="text-[11px] text-[#8696a0] truncate">
                {activeTab === "vault"
                  ? isVaultUnlocked
                    ? "Vault Unlocked • E2EE"
                    : "Zero-Knowledge Vault"
                  : mobileP2PView === "chat" && selectedPeer
                    ? `${selectedPeer.ip}:${selectedPeer.port}`
                    : `${peers.length} LAN peers nearby`}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            {activeTab === "p2p" && mobileP2PView === "chat" && selectedPeer && (
              <>
                {currentHandshakeStatus === "none" && (
                  <button
                    type="button"
                    onClick={handleRequestHandshake}
                    className="px-2.5 py-1 rounded-full bg-[#00a884] text-[#111b21] text-[11px] font-semibold"
                  >
                    Connect
                  </button>
                )}
                {currentHandshakeStatus === "pending" && (
                  <span className="px-2 py-0.5 rounded-full bg-[#111b21] text-[#ffd279] text-[10px]">
                    Pending
                  </span>
                )}
                {currentHandshakeStatus === "connected" && (
                  <button
                    type="button"
                    onClick={handleDisconnect}
                    className="px-2.5 py-1 rounded-full bg-red-500/20 text-red-400 text-[11px] font-semibold"
                  >
                    Disconnect
                  </button>
                )}
              </>
            )}
            {activeTab === "vault" && isVaultUnlocked && (
              <button
                type="button"
                onClick={handleLockVault}
                className="px-2.5 py-1 rounded-full bg-[#111b21] text-[#00a884] text-[11px] font-semibold border border-[#00a884]/40 flex items-center gap-1"
              >
                <Lock size={12} /> Lock
              </button>
            )}
            <button
              type="button"
              onClick={() => setShowSettings(true)}
              aria-label="Settings"
              className="p-2 rounded-full text-[#aebac1] hover:bg-[#2a3942]"
            >
              <Settings size={18} />
            </button>
          </div>
        </div>
      )}

      {/* Main Content Wrapper (Desktop split view vs Mobile single-screen view) */}
      <div className={`flex flex-1 min-h-0 ${isMobile ? "flex-col w-full" : "w-full"}`}>
        {/* Forward Selector Modal (Multi-Select) */}
        {forwardTarget && (
          <div className="fixed inset-0 bg-black/75 backdrop-blur-xs z-50 flex items-center justify-center p-4">
            <div className="bg-[#202c33] border border-[#2a3942] rounded-xl max-w-sm w-full p-5 shadow-2xl space-y-4">
              <div className="flex items-center justify-between border-b border-[#2a3942] pb-3">
                <div className="flex items-center gap-2">
                  <Forward size={18} className="text-[#00a884]" />
                  <h3 className="font-semibold text-sm text-[#e9edef]">
                    Forward Message ({selectedForwardTargets.length} selected)
                  </h3>
                </div>
                <button
                  onClick={() => {
                    setForwardTarget(null);
                    setSelectedForwardTargets([]);
                  }}
                  className="p-1 rounded-lg text-[#8696a0] hover:text-[#e9edef] hover:bg-[#2a3942] cursor-pointer"
                >
                  <X size={16} />
                </button>
              </div>

              <div className="bg-[#111b21] p-2.5 rounded-lg border border-[#2a3942] text-xs text-[#aebac1] truncate">
                &ldquo;{forwardTarget.text}&rdquo;
              </div>

              {(isVaultUnlocked || activeSessions.length > 0) && (
                <div className="flex justify-end">
                  <button
                    onClick={() => {
                      const allKeys = [
                        ...(isVaultUnlocked ? ["vault"] : []),
                        ...activeSessions.map((s) => s.key),
                      ];
                      setSelectedForwardTargets(
                        selectedForwardTargets.length === allKeys.length ? [] : allKeys
                      );
                    }}
                    className="text-[11px] text-[#00a884] hover:underline cursor-pointer"
                  >
                    {selectedForwardTargets.length ===
                      (isVaultUnlocked ? 1 : 0) + activeSessions.length
                      ? "Deselect All"
                      : "Select All"}
                  </button>
                </div>
              )}

              <div className="space-y-2 max-h-56 overflow-y-auto">
                {isVaultUnlocked && (
                  <button
                    type="button"
                    onClick={() => toggleForwardSelection("vault")}
                    className={`w-full px-3.5 py-2.5 rounded-lg border flex items-center justify-between text-left transition cursor-pointer ${selectedForwardTargets.includes("vault")
                        ? "bg-[#005c4b]/50 border-[#00a884]"
                        : "bg-[#111b21] hover:bg-[#2a3942] border-[#2a3942]"
                      }`}
                  >
                    <span className="text-xs font-medium text-[#e9edef] flex items-center gap-2">
                      <Lock size={14} className="text-[#00a884]" /> Secret Vault (Encrypted Note)
                    </span>
                    <span
                      className={`w-4 h-4 rounded flex items-center justify-center border ${selectedForwardTargets.includes("vault")
                          ? "bg-[#00a884] border-[#00a884] text-[#111b21]"
                          : "border-[#8696a0]"
                        }`}
                    >
                      {selectedForwardTargets.includes("vault") && <Check size={12} />}
                    </span>
                  </button>
                )}

                {activeSessions.map((sess) => {
                  const isChecked = selectedForwardTargets.includes(sess.key);
                  return (
                    <button
                      type="button"
                      key={sess.key}
                      onClick={() => toggleForwardSelection(sess.key)}
                      className={`w-full px-3.5 py-2.5 rounded-lg border flex items-center justify-between text-left transition cursor-pointer ${isChecked
                          ? "bg-[#005c4b]/50 border-[#00a884]"
                          : "bg-[#111b21] hover:bg-[#2a3942] border-[#2a3942]"
                        }`}
                    >
                      <div className="min-w-0 pr-2">
                        <p className="text-xs font-medium text-[#e9edef] truncate">
                          {sess.peer_name}
                        </p>
                        <p className="text-[10px] text-[#8696a0] font-mono">{sess.key}</p>
                      </div>
                      <span
                        className={`w-4 h-4 rounded shrink-0 flex items-center justify-center border ${isChecked
                            ? "bg-[#00a884] border-[#00a884] text-[#111b21]"
                            : "border-[#8696a0]"
                          }`}
                      >
                        {isChecked && <Check size={12} />}
                      </span>
                    </button>
                  );
                })}

                {!isVaultUnlocked && activeSessions.length === 0 && (
                  <p className="text-xs text-[#8696a0] text-center py-4">
                    No unlocked vault or active P2P session available.
                  </p>
                )}
              </div>

              <button
                onClick={handleForwardToMultipleTargets}
                disabled={selectedForwardTargets.length === 0}
                className="w-full py-2.5 rounded-lg bg-[#00a884] hover:bg-[#008f6f] disabled:opacity-40 text-[#111b21] text-xs font-semibold flex items-center justify-center gap-1.5 transition cursor-pointer"
              >
                <Send size={14} /> Forward to{" "}
                {selectedForwardTargets.length > 0
                  ? `${selectedForwardTargets.length} Target${selectedForwardTargets.length > 1 ? "s" : ""}`
                  : "Selected"}
              </button>
            </div>
          </div>
        )}

        {/* Zero-Disk Chunked Stream Viewer Modal */}
        {securePreview && (
          <div className="fixed inset-0 bg-black/80 backdrop-blur-xs z-50 flex items-center justify-center p-4 sm:p-6">
            <div className="bg-[#202c33] border border-[#00a884]/40 rounded-2xl max-w-4xl w-full max-h-[90vh] flex flex-col shadow-2xl overflow-hidden">
              <div className="px-4 py-3 bg-[#111b21] border-b border-[#2a3942] flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <Eye size={18} className="text-[#00a884] shrink-0" />
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold text-[#e9edef] truncate">
                      {securePreview.file_name} ({formatSize(securePreview.total_size)})
                    </h3>
                    <p className="text-[11px] text-[#00a884] font-mono truncate">
                      🛡️ Chunked RAM-Only Stream • Zero bytes written to disk
                    </p>
                  </div>
                </div>
                <button
                  onClick={closeSecurePreview}
                  className="px-3 py-1.5 rounded-lg bg-[#2a3942] hover:bg-red-500/20 hover:text-red-400 text-xs font-medium flex items-center gap-1 transition cursor-pointer shrink-0"
                >
                  <X size={15} /> Close
                </button>
              </div>

              <div className="flex-1 overflow-auto p-4 sm:p-5 bg-[#0b141a] flex items-center justify-center select-text">
                {securePreview.mime_type.startsWith("image/") ? (
                  <img
                    src={securePreview.stream_url}
                    alt={securePreview.file_name}
                    className="max-h-[72vh] max-w-full rounded-lg shadow-lg object-contain"
                  />
                ) : securePreview.mime_type.startsWith("video/") ? (
                  mediaError ? (
                    <div className="text-center space-y-3 py-10 max-w-sm">
                      <FileLock2 size={40} className="text-[#ffd279] mx-auto" />
                      <p className="text-sm font-semibold text-[#e9edef]">
                        Unsupported Video Codec in System WebView
                      </p>
                      <p className="text-xs text-[#8696a0] leading-relaxed">
                        Your system media backend could not decode this video container/codec inline. Use <strong>Decrypt</strong> on the file card to export and play it in your native media player.
                      </p>
                    </div>
                  ) : (
                    <video
                      src={securePreview.stream_url}
                      controls
                      preload="metadata"
                      playsInline
                      onLoadedMetadata={(e) => {
                        if (e.currentTarget.videoWidth === 0) setMediaError(true);
                      }}
                      onError={() => setMediaError(true)}
                      className="max-h-[72vh] w-full max-w-2xl rounded-lg shadow-lg bg-black"
                    />
                  )
                ) : securePreview.mime_type.startsWith("audio/") ? (
                  <div className="w-full max-w-md bg-[#111b21] p-6 rounded-2xl border border-[#2a3942] space-y-4 text-center">
                    <FileLock2 size={40} className="text-[#00a884] mx-auto" />
                    <p className="text-sm font-medium text-[#e9edef] truncate">
                      {securePreview.file_name}
                    </p>
                    <audio src={securePreview.stream_url} controls autoPlay className="w-full" />
                  </div>
                ) : securePreview.mime_type === "application/pdf" ? (
                  <PdfRamViewer streamUrl={securePreview.stream_url} />
                ) : securePreview.text_preview !== null &&
                  securePreview.text_preview !== undefined ? (
                  <pre className="w-full h-full max-h-[72vh] overflow-auto bg-[#111b21] p-4 rounded-xl border border-[#2a3942] text-xs font-mono text-[#e9edef] whitespace-pre-wrap break-words leading-relaxed">
                    {securePreview.text_preview}
                  </pre>
                ) : (
                  <div className="text-center space-y-3 py-10 max-w-sm">
                    <FileLock2 size={40} className="text-[#00a884] mx-auto" />
                    <p className="text-sm font-semibold text-[#e9edef]">
                      {securePreview.file_name}
                    </p>
                    <p className="text-xs text-[#8696a0] leading-relaxed">
                      Size: <span className="font-mono text-[#e9edef]">{formatSize(securePreview.total_size)}</span>. This binary format cannot be rendered inline without external apps.
                    </p>
                    <p className="text-xs text-[#00a884]">
                      Click <strong>Decrypt</strong> on the file card to stream-export it to disk.
                    </p>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Settings Modal */}
        {showSettings && (
          <div className="fixed inset-0 bg-black/70 backdrop-blur-xs z-50 flex items-center justify-center p-4">
            <div className="bg-[#202c33] border border-[#2a3942] rounded-xl max-w-md w-full max-h-[90vh] overflow-y-auto p-5 shadow-2xl space-y-4">
              <div className="flex items-center justify-between border-b border-[#2a3942] pb-3">
                <div className="flex items-center gap-2.5">
                  <div className="w-9 h-9 rounded-lg bg-[#00a884]/20 text-[#00a884] flex items-center justify-center">
                    <Settings size={20} />
                  </div>
                  <div>
                    <h3 className="font-semibold text-base text-[#e9edef]">Settings &amp; Profile</h3>
                    <p className="text-xs text-[#8696a0]">Identity, timeout &amp; vault controls</p>
                  </div>
                </div>
                <button
                  onClick={() => {
                    setShowSettings(false);
                    setConfirmResetVault(false);
                  }}
                  className="p-1.5 rounded-lg text-[#8696a0] hover:text-[#e9edef] hover:bg-[#2a3942] transition"
                >
                  <X size={18} />
                </button>
              </div>

              <div className="bg-[#111b21] p-4 rounded-xl border border-[#2a3942] space-y-3.5">
                <div className="flex items-center gap-2 text-xs font-medium text-[#00a884]">
                  <User size={14} />
                  <span>Your P2P Identity</span>
                </div>

                <div>
                  <label className="text-xs text-[#8696a0] block mb-1.5">Display Username</label>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => handleUsernameChange(e.target.value)}
                    placeholder="Enter your username..."
                    maxLength={24}
                    className="w-full bg-[#202c33] text-sm text-[#e9edef] px-3 py-2 rounded-lg border border-[#2a3942] focus:border-[#00a884] focus:outline-none"
                  />
                </div>

                <div>
                  <label className="text-xs text-[#8696a0] block mb-1.5">Profile Icon</label>
                  <div className="grid grid-cols-6 gap-2">
                    {AVATAR_OPTIONS.map(({ id, label, Icon }) => {
                      const selected = avatarId === id;
                      return (
                        <button
                          key={id}
                          title={label}
                          onClick={() => handleAvatarChange(id)}
                          className={`h-10 rounded-lg flex items-center justify-center border transition cursor-pointer ${selected
                              ? "bg-[#00a884] text-[#111b21] border-[#00a884] shadow"
                              : "bg-[#202c33] text-[#aebac1] border-[#2a3942] hover:bg-[#2a3942]"
                            }`}
                        >
                          <Icon size={18} />
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="bg-[#111b21] p-4 rounded-xl border border-[#2a3942] space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <h4 className="text-sm font-medium text-[#e9edef]">
                      Auto Handshake Cancel During Inactivity
                    </h4>
                    <p className="text-xs text-[#8696a0] mt-0.5 leading-relaxed">
                      Automatically wipe session keys &amp; disconnect if both peers stay inactive.
                    </p>
                  </div>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={autoCancelEnabled}
                    onClick={() => setAutoCancelEnabled((v) => !v)}
                    className={`w-11 h-6 rounded-full transition-colors p-0.5 shrink-0 cursor-pointer ${autoCancelEnabled ? "bg-[#00a884]" : "bg-[#2a3942]"
                      }`}
                  >
                    <div
                      className={`w-5 h-5 rounded-full bg-[#e9edef] shadow transition-transform ${autoCancelEnabled ? "translate-x-5" : "translate-x-0"
                        }`}
                    />
                  </button>
                </div>

                <div
                  className={`pt-3 border-t border-[#222d34] transition-opacity ${autoCancelEnabled ? "opacity-100" : "opacity-40 pointer-events-none"
                    }`}
                >
                  <div className="flex items-center gap-1.5 text-xs text-[#aebac1] mb-2.5">
                    <Clock size={14} className={autoCancelEnabled ? "text-[#00a884]" : "text-[#8696a0]"} />
                    <span>Inactivity Timeout Duration</span>
                  </div>

                  <div className="grid grid-cols-4 gap-2">
                    {TIMEOUT_OPTIONS.map((mins) => {
                      const isPicked = inactivityMinutes === mins;
                      return (
                        <button
                          key={mins}
                          disabled={!autoCancelEnabled}
                          onClick={() => setInactivityMinutes(mins)}
                          className={`py-2 rounded-lg text-xs font-mono font-semibold border transition ${!autoCancelEnabled
                              ? "bg-[#182229] text-[#8696a0] border-[#222d34] cursor-not-allowed"
                              : isPicked
                                ? "bg-[#00a884] text-[#111b21] border-[#00a884] shadow"
                                : "bg-[#202c33] text-[#aebac1] border-[#2a3942] hover:bg-[#2a3942]"
                            }`}
                        >
                          {mins}min
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="bg-[#111b21] p-4 rounded-xl border border-[#2a3942] space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h4 className="text-sm font-medium text-[#e9edef]">
                      Loopback Stream Allowed Origins
                    </h4>
                    <p className="text-xs text-[#8696a0] mt-0.5 leading-relaxed">
                      Pre-filled with default Tauri origins. Remove any entry you do not want or add custom origins.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleResetStreamOrigins}
                    className="px-2.5 py-1 rounded-lg bg-[#202c33] hover:bg-[#2a3942] text-[#aebac1] border border-[#2a3942] text-[11px] font-medium shrink-0 transition cursor-pointer"
                  >
                    Reset Defaults
                  </button>
                </div>

                <form onSubmit={handleAddStreamOrigin} className="flex gap-2">
                  <input
                    type="text"
                    value={newStreamOrigin}
                    onChange={(e) => setNewStreamOrigin(e.target.value)}
                    placeholder="e.g. http://localhost:5173"
                    className="flex-1 min-w-0 bg-[#202c33] text-xs font-mono text-[#e9edef] placeholder-[#8696a0] px-3 py-2 rounded-lg border border-[#2a3942] focus:border-[#00a884] focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="px-3.5 py-2 rounded-lg bg-[#00a884] hover:bg-[#008f6f] text-[#111b21] text-xs font-semibold shrink-0 transition cursor-pointer"
                  >
                    Add
                  </button>
                </form>

                {streamOriginError && (
                  <p className="text-xs text-red-400">{streamOriginError}</p>
                )}

                <div className="space-y-1.5 pt-1 border-t border-[#222d34]">
                  <span className="text-[11px] text-[#8696a0] block">
                    Allowed Origins ({customStreamOrigins.length})
                  </span>
                  {customStreamOrigins.length === 0 ? (
                    <p className="text-xs text-[#8696a0] py-1">
                      No origins allowed right now. Click Reset Defaults or add one above.
                    </p>
                  ) : (
                    customStreamOrigins.map((origin) => {
                      const isDefault = defaultStreamOrigins.includes(origin);
                      return (
                        <div
                          key={origin}
                          className="flex items-center justify-between gap-2 bg-[#202c33] px-3 py-1.5 rounded-lg border border-[#2a3942] text-xs font-mono text-[#e9edef]"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="truncate">{origin}</span>
                            {isDefault && (
                              <span className="px-1.5 py-0.2 rounded bg-[#00a884]/15 text-[#00a884] border border-[#00a884]/30 text-[10px] font-sans shrink-0">
                                Default
                              </span>
                            )}
                          </div>
                          <button
                            type="button"
                            onClick={() => handleRemoveStreamOrigin(origin)}
                            className="text-red-400 hover:text-red-300 text-[11px] font-sans font-medium shrink-0 cursor-pointer"
                          >
                            Remove
                          </button>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              <div className="bg-red-950/25 p-4 rounded-xl border border-red-500/40 space-y-3">
                <div className="flex items-start gap-2.5">
                  <AlertTriangle size={18} className="text-red-400 shrink-0 mt-0.5" />
                  <div>
                    <h4 className="text-sm font-semibold text-red-400">Reset Vault Password</h4>
                    <p className="text-xs text-red-300/90 mt-1 leading-relaxed">
                      <strong>Warning:</strong> Resetting your Master Password will{" "}
                      <span className="underline font-semibold">
                        permanently delete all saved files and notes
                      </span>{" "}
                      in your Secret Vault. This action cannot be undone.
                    </p>
                  </div>
                </div>

                {!confirmResetVault ? (
                  <button
                    onClick={() => setConfirmResetVault(true)}
                    disabled={!hasVaultSetup}
                    className="w-full py-2 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-400 border border-red-500/40 text-xs font-semibold flex items-center justify-center gap-1.5 transition disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                  >
                    <Trash2 size={14} /> Reset Vault Password
                  </button>
                ) : (
                  <div className="grid grid-cols-2 gap-2 pt-1">
                    <button
                      onClick={() => setConfirmResetVault(false)}
                      className="py-2 rounded-lg bg-[#202c33] hover:bg-[#2a3942] text-[#e9edef] text-xs font-medium transition cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      onClick={handleResetVault}
                      className="py-2 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-semibold flex items-center justify-center gap-1.5 transition shadow cursor-pointer"
                    >
                      <Trash2 size={14} /> Confirm &amp; Wipe Vault
                    </button>
                  </div>
                )}
              </div>

              <div className="flex justify-end">
                <button
                  onClick={() => {
                    setShowSettings(false);
                    setConfirmResetVault(false);
                  }}
                  className="px-4 py-2 bg-[#00a884] hover:bg-[#008f6f] text-[#111b21] rounded-lg text-xs font-semibold transition cursor-pointer"
                >
                  Save &amp; Close
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Incoming Handshake Permission Modal */}
        {incomingReq && (
          <div className="fixed inset-0 bg-black/70 backdrop-blur-xs z-50 flex items-center justify-center p-4">
            <div className="bg-[#202c33] border border-[#00a884]/40 rounded-xl max-w-sm w-full p-5 shadow-2xl space-y-4">
              <div className="flex items-center gap-3">
                <div className="w-12 h-12 rounded-full bg-[#00a884]/20 text-[#00a884] flex items-center justify-center">
                  <Handshake size={26} />
                </div>
                <div>
                  <h3 className="font-semibold text-base text-[#e9edef]">
                    Handshake Request
                  </h3>
                  <p className="text-xs text-[#8696a0] font-mono">
                    {incomingReq.sender_name} ({incomingReq.sender_ip}:{incomingReq.sender_port})
                  </p>
                </div>
              </div>

              <p className="text-xs text-[#aebac1] leading-relaxed bg-[#111b21] p-3 rounded-lg border border-[#2a3942]">
                Wants to establish a dedicated <strong>X25519 End-to-End Encrypted</strong> session with you. Accept to allow private messages &amp; file drops.
              </p>

              <div className="grid grid-cols-2 gap-3 pt-1">
                <button
                  onClick={() => handleRespondHandshake(false)}
                  className="py-2 rounded-lg bg-[#2a3942] hover:bg-red-500/20 hover:text-red-400 text-sm font-medium flex items-center justify-center gap-1.5 transition"
                >
                  <X size={16} /> Decline
                </button>
                <button
                  onClick={() => handleRespondHandshake(true)}
                  className="py-2 rounded-lg bg-[#00a884] hover:bg-[#008f6f] text-[#111b21] text-sm font-semibold flex items-center justify-center gap-1.5 transition"
                >
                  <Check size={16} /> Accept
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Left Sidebar */}
        <div className={`${isMobile ? (activeTab === "p2p" && mobileP2PView === "list" ? "w-full flex-1" : "hidden") : deviceKind === "tablet" ? "w-[270px]" : "w-[340px]"} bg-[#111b21] border-r border-[#222d34] flex flex-col min-h-0`}>
          <div
            className={`${
              (isMobile || winMetrics.width < 768) && activeTab === "vault" && !isVaultUnlocked
                ? "hidden"
                : "flex"
            } ${winMetrics.isCompactHeight ? "h-12" : "h-14 sm:h-16"} bg-[#202c33] px-3 sm:px-4 items-center gap-2 sm:gap-3 shrink-0`}
          >
            <div className="flex items-center gap-3 min-w-0">
              <button
                onClick={() => setShowSettings(true)}
                title="Customize Profile"
                className="w-10 h-10 rounded-full bg-[#00a884] flex items-center justify-center text-[#111b21] font-bold shrink-0 hover:brightness-110 transition cursor-pointer"
              >
                <ActiveAvatar size={22} />
              </button>
              <div className="min-w-0">
                <h1 className="font-semibold text-base tracking-wide truncate">CryptsApp</h1>
                <div className="text-xs text-[#8696a0] flex items-center gap-1.5 font-mono truncate">
                  <span className="flex items-center gap-1 min-w-0 truncate">
                    <span className="w-2 h-2 rounded-full bg-[#00a884] inline-block shrink-0"></span>
                    <span className="truncate">{username || "Node"}</span>
                    {myPort ? `:${myPort}` : ""}
                  </span>
                  <span className="text-[10px] px-1.5 py-0.2 rounded bg-[#111b21] text-[#00a884] border border-[#00a884]/30 shrink-0">
                    v{appVersion}
                  </span>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {activeSessionCount > 0 && (
                <span
                  title="Active E2EE Sessions"
                  className="text-[11px] bg-[#00a884]/20 text-[#00a884] px-2 py-1 rounded-md border border-[#00a884]/40 font-mono"
                >
                  {activeSessionCount} Active
                </span>
              )}
              <button
                onClick={() => setShowSettings(true)}
                title="Settings"
                className="p-2 rounded-lg text-[#aebac1] hover:text-[#e9edef] hover:bg-[#2a3942] transition relative"
              >
                <Settings size={19} />
                {autoCancelEnabled && (
                  <span
                    title={`Auto-cancel active (${inactivityMinutes}m)`}
                    className="w-2 h-2 rounded-full bg-[#00a884] absolute top-1.5 right-1.5"
                  />
                )}
              </button>
            </div>
          </div>

          <div className={`${isMobile ? "hidden" : "grid"} grid-cols-2 p-2 gap-2 bg-[#111b21] border-b border-[#222d34]`}>
            <button
              onClick={() => setActiveTab("vault")}
              className={`flex items-center justify-center gap-2 py-2 rounded-lg text-sm font-medium transition ${activeTab === "vault"
                  ? "bg-[#00a884] text-[#111b21]"
                  : "bg-[#202c33] text-[#aebac1] hover:bg-[#2a3942]"
                }`}
            >
              <Lock size={16} /> Secret Vault
            </button>
            <button
              onClick={() => setActiveTab("p2p")}
              className={`flex items-center justify-center gap-2 py-2 rounded-lg text-sm font-medium transition ${activeTab === "p2p"
                  ? "bg-[#00a884] text-[#111b21]"
                  : "bg-[#202c33] text-[#aebac1] hover:bg-[#2a3942]"
                }`}
            >
              <Wifi size={16} /> P2P Radar ({peers.length})
            </button>
          </div>

          {activeTab === "p2p" && (
            <div className="p-2 border-b border-[#222d34] bg-[#111b21]">
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={manualAddr}
                  onChange={(e) => setManualAddr(e.target.value)}
                  placeholder="127.0.0.1:45123"
                  className="flex-1 bg-[#202c33] text-xs font-mono px-2.5 py-1.5 rounded text-[#e9edef] focus:outline-none"
                />
                <button
                  onClick={handleManualConnect}
                  className="px-2.5 py-1.5 bg-[#00a884] text-[#111b21] rounded text-xs font-semibold flex items-center gap-1 hover:bg-[#008f6f]"
                >
                  <Plug size={13} /> Open
                </button>
              </div>
            </div>
          )}

          <div className="p-2">
            <div className="bg-[#202c33] rounded-lg flex items-center px-3 py-1.5 gap-3">
              <Search size={16} className="text-[#8696a0]" />
              <input
                type="text"
                placeholder={activeTab === "vault" ? "Search vault..." : "Scanning LAN peers..."}
                className="bg-transparent text-sm w-full focus:outline-none text-[#e9edef] placeholder-[#8696a0]"
              />
            </div>
          </div>

          <div className="flex-1 overflow-y-auto">
            {activeTab === "vault" ? (
              <div className="flex items-center gap-3 px-4 py-3 bg-[#2a3942] cursor-pointer">
                <div className="w-12 h-12 rounded-full bg-[#005c4b] flex items-center justify-center text-[#00a884]">
                  <KeyRound size={22} />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex justify-between items-center">
                    <h3 className="font-medium text-sm truncate">
                      {username ? `${username}'s Vault` : "Personal Vault"}
                    </h3>
                    <span className="text-[11px] text-[#00a884]">ChaCha20</span>
                  </div>
                  <p className="text-xs text-[#8696a0] truncate mt-0.5">
                    {!hasVaultSetup
                      ? "⚙️ Setup Master Password"
                      : isVaultUnlocked
                        ? "🔓 Vault Unlocked"
                        : "🔒 Locked — Click to Unlock"}
                  </p>
                </div>
              </div>
            ) : peers.length > 0 ? (
              peers.map((peer) => {
                const pKey = `${peer.ip}:${peer.port}`;
                const isSelected = currentPeerKey === pKey;
                const status = peerStatuses[pKey] || "none";
                const unread = unreadCounts[pKey] || 0;

                return (
                  <div
                    key={pKey}
                    onClick={() => handleSelectPeer(peer)}
                    className={`flex items-center gap-3 px-4 py-3 cursor-pointer transition border-b border-[#222d34]/50 ${isSelected ? "bg-[#2a3942]" : "hover:bg-[#202c33]"
                      }`}
                  >
                    <div className="w-12 h-12 rounded-full bg-[#005c4b] flex items-center justify-center text-[#00a884] relative">
                      <Laptop size={22} />
                      {status === "connected" && (
                        <span
                          title="E2EE Connected"
                          className="w-3 h-3 rounded-full bg-[#00a884] border-2 border-[#111b21] absolute bottom-0 right-0"
                        />
                      )}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex justify-between items-center">
                        <h3 className="font-medium text-sm truncate">{peer.name}</h3>
                        {status === "connected" ? (
                          <span className="text-[10px] bg-[#00a884]/20 text-[#00a884] px-1.5 py-0.5 rounded font-mono">
                            Connected
                          </span>
                        ) : status === "pending" ? (
                          <span className="text-[10px] text-[#ffd279] font-mono">Pending...</span>
                        ) : null}
                      </div>
                      <div className="flex justify-between items-center mt-0.5">
                        <p className="text-xs text-[#8696a0] font-mono truncate">
                          {peer.ip}:{peer.port}
                        </p>
                        {unread > 0 && !isSelected && (
                          <span className="bg-[#00a884] text-[#111b21] text-[10px] font-bold px-1.5 py-0.2 rounded-full">
                            {unread}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })
            ) : (
              <div className="p-4 text-center space-y-3 mt-4">
                <div className="w-14 h-14 rounded-full bg-[#202c33] mx-auto flex items-center justify-center text-[#00a884] animate-pulse">
                  <Laptop size={26} />
                </div>
                <p className="text-sm font-medium text-[#e9edef]">Searching Local Network...</p>
                <p className="text-xs text-[#8696a0] leading-relaxed">
                  Auto-discovering unique peers on LAN, or enter peer&apos;s{" "}
                  <span className="text-[#00a884] font-mono">IP:Port</span> above.
                </p>
              </div>
            )}
          </div>
        </div>

        {/* Right Main Area */}
        <div className={`${isMobile ? (activeTab === "vault" || mobileP2PView === "chat" ? "flex-1 w-full" : "hidden") : "flex-1"} flex flex-col bg-[#0b141a] min-h-0`}>
          <div className={`${isMobile ? "hidden" : "flex"} h-16 bg-[#202c33] px-5 items-center justify-between border-b border-[#222d34]`}>
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-full bg-[#005c4b] flex items-center justify-center text-[#00a884]">
                {activeTab === "vault" ? (
                  isVaultUnlocked ? (
                    <Unlock size={20} />
                  ) : (
                    <Lock size={20} />
                  )
                ) : (
                  <MessageSquareLock size={20} />
                )}
              </div>
              <div>
                <h2 className="font-medium text-sm">
                  {activeTab === "vault"
                    ? `${username ? `${username}'s` : "Personal"} Encrypted Vault`
                    : selectedPeer
                      ? `${selectedPeer.name} (${selectedPeer.ip}:${selectedPeer.port})`
                      : "P2P Direct Drop — Select a Peer"}
                </h2>
                <p className="text-xs text-[#8696a0]">
                  {activeTab === "vault"
                    ? isVaultUnlocked
                      ? "🔓 Unlocked • Chunked 64KB AEAD Stream"
                      : "🔒 Locked • Zero-Knowledge Local Vault"
                    : currentHandshakeStatus === "connected"
                      ? `🟢 Dedicated E2EE Chat${autoCancelEnabled ? ` • Auto-timeout: ${inactivityMinutes}m` : ""
                      }`
                      : selectedPeer
                        ? "🔒 Handshake required for this chat"
                        : "Multi-peer E2EE • Each device gets an isolated session"}
                </p>
              </div>
            </div>

            {activeTab === "vault" ? (
              isVaultUnlocked && (
                <div className="flex items-center gap-2">
                  {isEncryptingFile && (
                    <span className="text-xs text-[#ffd279] flex items-center gap-1.5 font-mono">
                      <Loader2 size={14} className="animate-spin" /> Stream-Encrypting...
                    </span>
                  )}
                  <button
                    onClick={handleLockVault}
                    className="px-3.5 py-1.5 bg-[#111b21] hover:bg-[#2a3942] text-[#00a884] border border-[#00a884]/30 rounded-lg text-xs font-medium flex items-center gap-1.5 transition cursor-pointer"
                  >
                    <Lock size={14} /> Lock Vault
                  </button>
                </div>
              )
            ) : (
              selectedPeer && (
                <div>
                  {currentHandshakeStatus === "none" && (
                    <button
                      onClick={handleRequestHandshake}
                      className="px-3.5 py-1.5 bg-[#00a884] hover:bg-[#008f6f] text-[#111b21] rounded-lg text-xs font-semibold flex items-center gap-1.5 transition shadow"
                    >
                      <Handshake size={15} /> Request Handshake
                    </button>
                  )}
                  {currentHandshakeStatus === "pending" && (
                    <span className="px-3 py-1.5 bg-[#111b21] text-[#ffd279] border border-[#ffd279]/30 rounded-lg text-xs flex items-center gap-1.5">
                      <Loader2 size={14} className="animate-spin" /> Waiting for Approval...
                    </span>
                  )}
                  {currentHandshakeStatus === "connected" && (
                    <button
                      onClick={handleDisconnect}
                      className="px-3.5 py-1.5 bg-red-500/15 hover:bg-red-500/25 text-red-400 border border-red-500/30 rounded-lg text-xs font-medium flex items-center gap-1.5 transition"
                    >
                      <PhoneOff size={14} /> Disconnect
                    </button>
                  )}
                </div>
              )
            )}
          </div>

          {/* Vault Lock / First-Time Setup Gate OR Active Stream */}
          {activeTab === "vault" && !isVaultUnlocked ? (
            <div className="flex-1 flex items-center justify-center p-4 sm:p-6 bg-[radial-gradient(#1f2c33_1px,transparent_1px)] [background-size:20px_20px] overflow-y-auto">
              {hasVaultSetup === false ? (
                <form
                  onSubmit={handleSetupVaultPassword}
                  className={`bg-[#202c33] border border-[#2a3942] rounded-2xl max-w-sm w-full ${winMetrics.isCompactHeight ? "p-3.5 sm:p-5 space-y-2 sm:space-y-3" : "p-5 sm:p-6 space-y-4"} shadow-2xl`}
                >
                  <div className="w-12 h-12 sm:w-14 sm:h-14 rounded-full bg-[#00a884]/20 text-[#00a884] flex items-center justify-center mx-auto">
                    <KeyRound size={24} />
                  </div>
                  <div className="text-center">
                    <h3 className="text-base sm:text-lg font-semibold text-[#e9edef]">
                      Set Vault Master Password
                    </h3>
                    <p className="text-xs text-[#8696a0] mt-1">
                      Create a strong password to encrypt your local vault.
                    </p>
                  </div>

                  <div className="bg-[#182229] border border-[#ffd279]/20 rounded-lg p-3 flex items-start gap-2.5 text-left">
                    <AlertTriangle size={16} className="text-[#ffd279] shrink-0 mt-0.5" />
                    <p className="text-[11px] text-[#ffd279] leading-relaxed">
                      There is <strong>no Forgot Password or recovery option</strong>. If you lose this password, encrypted files cannot be recovered.
                    </p>
                  </div>

                  <div className="space-y-3">
                    <div>
                      <label className="text-xs text-[#8696a0] block mb-1">New Password</label>
                      <input
                        type="password"
                        value={setupPassInput}
                        onChange={(e) => setSetupPassInput(e.target.value)}
                        placeholder="Enter master password..."
                        className="w-full bg-[#111b21] text-sm text-[#e9edef] px-3.5 py-2.5 rounded-lg border border-[#2a3942] focus:border-[#00a884] focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="text-xs text-[#8696a0] block mb-1">Confirm Password</label>
                      <input
                        type="password"
                        value={setupConfirmInput}
                        onChange={(e) => setSetupConfirmInput(e.target.value)}
                        placeholder="Retype master password..."
                        className="w-full bg-[#111b21] text-sm text-[#e9edef] px-3.5 py-2.5 rounded-lg border border-[#2a3942] focus:border-[#00a884] focus:outline-none"
                      />
                    </div>
                  </div>

                  {authError && (
                    <p className="text-xs text-red-400 text-center font-medium">{authError}</p>
                  )}

                  <button
                    type="submit"
                    className="w-full py-2.5 bg-[#00a884] hover:bg-[#008f6f] text-[#111b21] rounded-lg text-sm font-semibold transition shadow cursor-pointer"
                  >
                    Create &amp; Unlock Vault
                  </button>
                </form>
              ) : (
                <form
                  onSubmit={handleUnlockVault}
                  className={`bg-[#202c33] border border-[#2a3942] rounded-2xl max-w-sm w-full ${winMetrics.isCompactHeight ? "p-3.5 sm:p-5 space-y-2 sm:space-y-3" : "p-5 sm:p-6 space-y-4"} shadow-2xl`}
                >
                  <div className="w-12 h-12 sm:w-14 sm:h-14 rounded-full bg-[#00a884]/20 text-[#00a884] flex items-center justify-center mx-auto">
                    <Lock size={24} />
                  </div>
                  <div className="text-center">
                    <h3 className="text-base sm:text-lg font-semibold text-[#e9edef]">Secret Vault Locked</h3>
                    <p className="text-xs text-[#8696a0] mt-1">
                      Enter your Master Password to access encrypted notes and files.
                    </p>
                  </div>

                  <div>
                    <input
                      type="password"
                      autoFocus
                      value={unlockInput}
                      onChange={(e) => setUnlockInput(e.target.value)}
                      placeholder="Enter Master Password..."
                      className="w-full bg-[#111b21] text-sm text-[#e9edef] px-3.5 py-2.5 rounded-lg border border-[#2a3942] focus:border-[#00a884] focus:outline-none"
                    />
                  </div>

                  {authError && (
                    <p className="text-xs text-red-400 text-center font-medium">{authError}</p>
                  )}

                  <button
                    type="submit"
                    className="w-full py-2.5 bg-[#00a884] hover:bg-[#008f6f] text-[#111b21] rounded-lg text-sm font-semibold transition shadow cursor-pointer flex items-center justify-center gap-2"
                  >
                    <Unlock size={16} /> Unlock Vault
                  </button>
                </form>
              )}
            </div>
          ) : (
            <div className={`flex-1 overflow-y-auto ${isMobile ? "p-3" : "p-6"} space-y-3 bg-[radial-gradient(#1f2c33_1px,transparent_1px)] [background-size:20px_20px]`}>
              {activeMessages.map((msg) =>
                msg.sender === "system" ? (
                  <div
                    key={msg.id}
                    className="mx-auto max-w-md bg-[#182229] text-[#ffd279] text-xs text-center px-4 py-2 rounded-lg shadow border border-[#ffd279]/10"
                  >
                    {msg.text}
                  </div>
                ) : (
                  <div
                    key={msg.id}
                    className={`group flex ${msg.sender === "me" ? "justify-end" : "justify-start"}`}
                  >
                    <div
                      className={`${isMobile ? "max-w-[88%]" : "max-w-[78%]"} rounded-lg px-3.5 py-2.5 shadow-md relative ${msg.sender === "me"
                          ? "bg-[#005c4b] text-[#e9edef] rounded-tr-none"
                          : "bg-[#202c33] text-[#e9edef] rounded-tl-none"
                        }`}
                    >
                      {/* Message Quick Actions (Reply, Forward, Delete for Me, Delete for Everyone) */}
                      {!msg.deletedForEveryone && (
                        <div className="flex flex-wrap items-center justify-end gap-1.5 mb-1.5 pb-1 border-b border-white/10 text-[10px] text-[#aebac1]">
                          <button
                            onClick={() => setReplyTarget(msg)}
                            title="Reply"
                            className="hover:text-[#00a884] flex items-center gap-0.5 cursor-pointer"
                          >
                            <Reply size={11} /> Reply
                          </button>
                          <span>•</span>
                          <button
                            onClick={() => { setSelectedForwardTargets([]); setForwardTarget(msg); }}
                            title="Forward"
                            className="hover:text-[#00a884] flex items-center gap-0.5 cursor-pointer"
                          >
                            <Forward size={11} /> Forward
                          </button>
                          <span>•</span>
                          <button
                            onClick={() => handleDeleteMessageForMe(msg.id)}
                            title="Delete for me"
                            className="hover:text-red-400 flex items-center gap-0.5 cursor-pointer"
                          >
                            <Trash2 size={11} /> Delete for me
                          </button>
                          {activeTab === "p2p" && msg.sender === "me" && (
                            <>
                              <span>•</span>
                              <button
                                onClick={() => handleDeleteMessageForEveryone(msg)}
                                title="Delete for everyone"
                                className="hover:text-red-400 flex items-center gap-0.5 cursor-pointer"
                              >
                                <Ban size={11} /> For everyone
                              </button>
                            </>
                          )}
                        </div>
                      )}

                      {msg.forwarded && !msg.deletedForEveryone && (
                        <p className="text-[10px] italic text-[#aebac1] mb-1 flex items-center gap-1">
                          <Forward size={10} /> Forwarded
                        </p>
                      )}

                      {msg.replyTo && !msg.deletedForEveryone && (
                        <div className="mb-1.5 px-2.5 py-1 rounded bg-black/25 border-l-2 border-[#00a884] text-[11px] text-[#aebac1] truncate">
                          ↩ {msg.replyTo}
                        </div>
                      )}

                      {msg.senderLabel && !msg.deletedForEveryone && (
                        <p className="text-[11px] text-[#00a884] font-semibold mb-1">
                          {msg.senderLabel}
                        </p>
                      )}

                      {msg.deletedForEveryone ? (
                        <p className="text-xs italic text-[#aebac1] flex items-center gap-1.5 py-0.5">
                          <Ban size={13} /> {msg.text}
                        </p>
                      ) : msg.kind === "file" ? (
                        <div className="flex flex-wrap items-center gap-3 bg-[#0b141a]/40 p-2.5 rounded-md border border-white/10">
                          <div className="w-10 h-10 rounded bg-[#00a884]/20 flex items-center justify-center text-[#00a884] shrink-0">
                            {msg.encryptedFileName ? (
                              <FileLock2 size={22} />
                            ) : (
                              <ArrowDownLeft size={22} />
                            )}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="text-sm font-medium truncate">{msg.text}</p>
                            <p className="text-[11px] text-[#8696a0] font-mono truncate">
                              {msg.encryptedFileName
                                ? `${msg.encryptedFileName} (${formatSize(msg.fileSize || 0)})`
                                : msg.savedPath
                                  ? `Saved: ${msg.savedPath}`
                                  : "Received via E2EE P2P"}
                            </p>
                          </div>
                          {msg.encryptedFileName ? (
                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                onClick={() => handleSecureView(msg)}
                                title="Stream in RAM only"
                                className="px-2.5 py-1.5 bg-[#202c33] hover:bg-[#2a3942] text-[#00a884] border border-[#00a884]/40 rounded text-xs font-semibold flex items-center gap-1 transition cursor-pointer"
                              >
                                <Eye size={14} /> View
                              </button>
                              <button
                                onClick={() => handleExportFile(msg)}
                                title="Decrypt and save file to disk"
                                className="px-2.5 py-1.5 bg-[#00a884] text-[#111b21] rounded text-xs font-semibold flex items-center gap-1 hover:bg-[#008f6f] transition cursor-pointer"
                              >
                                <Download size={14} /> Decrypt
                              </button>
                              <button
                                onClick={() => handleDeleteVaultFile(msg)}
                                title="Delete file from Vault"
                                className="p-1.5 bg-red-500/15 hover:bg-red-500/30 text-red-400 border border-red-500/30 rounded transition cursor-pointer"
                              >
                                <Trash2 size={14} />
                              </button>
                            </div>
                          ) : (
                            msg.sender === "peer" && (
                              <button
                                onClick={() => handleDownloadP2PFile(msg)}
                                title="Download file"
                                className="px-2.5 py-1.5 bg-[#00a884] text-[#111b21] rounded text-xs font-semibold flex items-center gap-1 hover:bg-[#008f6f] transition cursor-pointer shrink-0"
                              >
                                <Download size={14} /> Download
                              </button>
                            )
                          )}
                        </div>
                      ) : (
                        <>
                          <p className="text-sm break-all leading-relaxed">
                            {msg.isDecrypted ? msg.text : `🔒 ${msg.encryptedHex?.slice(0, 48)}...`}
                          </p>
                          {msg.encryptedHex && (
                            <div className="mt-1.5 pt-1 border-t border-white/10 flex items-center justify-between gap-4">
                              <span className="text-[10px] font-mono text-[#8696a0]">
                                Ciphertext: {msg.encryptedHex.length / 2} B
                              </span>
                              <button
                                onClick={() => toggleReveal(msg.id)}
                                className="text-[11px] text-[#53bdeb] hover:underline flex items-center gap-1"
                              >
                                {msg.isDecrypted ? <EyeOff size={12} /> : <Eye size={12} />}
                                {msg.isDecrypted ? "Mask" : "Reveal"}
                              </button>
                            </div>
                          )}
                        </>
                      )}

                      <div className="flex items-center justify-end gap-1 mt-1">
                        <span className="text-[10px] text-[#8696a0]">{msg.time}</span>
                        {msg.sender === "me" && (
                          <CheckCheck
                            size={14}
                            className={
                              activeTab === "vault" || msg.isRead
                                ? "text-[#53bdeb]"
                                : "text-[#8696a0]"
                            }
                          />
                        )}
                      </div>
                    </div>
                  </div>
                )
              )}
            </div>
          )}

          {/* Active Reply Preview Bar */}
          {replyTarget && (
            <div className="bg-[#182229] border-t border-[#2a3942] px-4 py-2 flex items-center justify-between gap-3">
              <div className="border-l-2 border-[#00a884] pl-2.5 min-w-0">
                <p className="text-[11px] text-[#00a884] font-semibold">
                  Replying to {replyTarget.senderLabel || (replyTarget.sender === "me" ? "You" : "Peer")}
                </p>
                <p className="text-xs text-[#aebac1] truncate">{replyTarget.text}</p>
              </div>
              <button
                onClick={() => setReplyTarget(null)}
                className="p-1 rounded hover:bg-[#2a3942] text-[#8696a0] hover:text-[#e9edef] cursor-pointer"
              >
                <X size={15} />
              </button>
            </div>
          )}

          {/* Input Bar */}
          {(!((isMobile || (typeof window !== "undefined" && window.innerWidth < 768)) && activeTab === "vault" && !isVaultUnlocked)) && (
          <div className="h-16 bg-[#202c33] px-3 sm:px-4 flex items-center gap-2 sm:gap-3 shrink-0">
            <button
              onClick={handleAttachFile}
              disabled={!isInputReady || isEncryptingFile}
              title={activeTab === "vault" ? "Encrypt File into Vault" : "Drop File via P2P"}
              className="p-2 text-[#8696a0] hover:text-[#e9edef] hover:bg-[#2a3942] rounded-full transition disabled:opacity-40 shrink-0"
            >
              <Paperclip size={20} />
            </button>

            <input
              type="text"
              disabled={!isInputReady}
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleSendText()}
              placeholder={
                activeTab === "vault"
                  ? isVaultUnlocked
                    ? "Type a secret note or password to encrypt..."
                    : "Unlock vault above to encrypt notes & files..."
                  : isInputReady
                    ? `Message ${selectedPeer?.name}...`
                    : "Complete handshake above to unlock this chat..."
              }
              className="flex-1 min-w-0 bg-[#2a3942] text-sm text-[#e9edef] placeholder-[#8696a0] px-3.5 py-2.5 rounded-lg focus:outline-none disabled:opacity-50"
            />

            <button
              onClick={handleSendText}
              disabled={!isInputReady}
              className="p-2.5 bg-[#00a884] hover:bg-[#008f6f] text-[#111b21] rounded-full transition shadow disabled:opacity-40 shrink-0"
            >
              <Send size={18} />
            </button>
          </div>
        )}
        </div>
      </div>

      {/* Mobile WhatsApp-style Bottom Navigation Bar */}
      {isMobile && (
        <nav className="h-12 bg-[#111b21] border-t border-[#222d34] grid grid-cols-3 items-center shrink-0">
          <button
            type="button"
            onClick={() => setActiveTab("vault")}
            className="flex flex-col items-center justify-center gap-0.5 py-1"
          >
            <span
              className={`px-4 py-0.5 rounded-full flex items-center justify-center transition ${activeTab === "vault" ? "bg-[#005c4b] text-[#00a884]" : "text-[#8696a0]"
                }`}
            >
              <Lock size={17} />
            </span>
            <span
              className={`text-[11px] font-medium ${activeTab === "vault" ? "text-[#e9edef] font-semibold" : "text-[#8696a0]"
                }`}
            >
              Vault
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setActiveTab("p2p");
              setMobileP2PView("list");
            }}
            className="flex flex-col items-center justify-center gap-0.5 py-1 relative"
          >
            <span
              className={`px-4 py-0.5 rounded-full flex items-center justify-center transition ${activeTab === "p2p" ? "bg-[#005c4b] text-[#00a884]" : "text-[#8696a0]"
                }`}
            >
              <Wifi size={17} />
            </span>
            <span
              className={`text-[11px] font-medium ${activeTab === "p2p" ? "text-[#e9edef] font-semibold" : "text-[#8696a0]"
                }`}
            >
              P2P ({peers.length})
            </span>
          </button>

          <button
            type="button"
            onClick={() => setShowSettings(true)}
            className="flex flex-col items-center justify-center gap-0.5 py-1"
          >
            <span className="px-4 py-0.5 rounded-full flex items-center justify-center text-[#8696a0]">
              <Settings size={17} />
            </span>
            <span className="text-[11px] font-medium text-[#8696a0]">Settings</span>
          </button>
        </nav>
      )}
    </div>
  );
}