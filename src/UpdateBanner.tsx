import { useEffect, useState } from "react";
import { getVersion } from "@tauri-apps/api/app";

const FALLBACK_VERSION = "1.1.0";
const REPO_API = "https://api.github.com/repos/Anwart1/cryptsapp/releases/latest";

function parseSemver(v: string): number[] {
  return v
    .trim()
    .replace(/^v/i, "")
    .split("-")[0]
    .split(".")
    .map((n) => parseInt(n, 10) || 0);
}

function isNewer(latest: string, current: string): boolean {
  const a = parseSemver(latest);
  const b = parseSemver(current);
  const len = Math.max(a.length, b.length, 3);
  for (let i = 0; i < len; i++) {
    const diff = (a[i] || 0) - (b[i] || 0);
    if (diff > 0) return true;
    if (diff < 0) return false;
  }
  return false;
}

export function UpdateBanner() {
  const [updateInfo, setUpdateInfo] = useState<{ version: string; url: string; notes: string } | null>(null);
  const [dismissed, setDismissed] = useState(false);

  useEffect(() => {
    const controller = new AbortController();

    (async () => {
      try {
        const currentVer = await getVersion().catch(() => FALLBACK_VERSION);
        const res = await fetch(REPO_API, {
          headers: { Accept: "application/vnd.github+json" },
          signal: controller.signal,
        });
        if (!res.ok) return;
        const data = await res.json();
        if (data && data.tag_name && isNewer(data.tag_name, currentVer)) {
          setUpdateInfo({
            version: data.tag_name,
            url: data.html_url || "https://github.com/Anwart1/cryptsapp/releases/latest",
            notes: (data.name || "").trim(),
          });
        } else {
          setUpdateInfo(null);
        }
      } catch {
      }
    })();

    return () => controller.abort();
  }, []);

  if (!updateInfo || dismissed) return null;

  return (
    <div
      style={{
        background: "linear-gradient(90deg, #065f46, #047857)",
        color: "#ecfdf5",
        padding: "10px 16px",
        fontSize: "13px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: "12px",
        borderBottom: "1px solid #10b981",
        zIndex: 9999,
      }}
    >
      <span>
        <strong>Update Available ({updateInfo.version}):</strong>{" "}
        {updateInfo.notes || "A newer release of CryptsApp is ready."}
      </span>
      <div style={{ display: "flex", alignItems: "center", gap: "8px", flexShrink: 0 }}>
        <a
          href={updateInfo.url}
          target="_blank"
          rel="noopener noreferrer"
          style={{
            background: "#10b981",
            color: "#022c22",
            fontWeight: 700,
            padding: "4px 10px",
            borderRadius: "6px",
            textDecoration: "none",
          }}
        >
          Download
        </a>
        <button
          onClick={() => setDismissed(true)}
          aria-label="Dismiss update notification"
          style={{
            background: "transparent",
            border: "1px solid rgba(236,253,245,0.4)",
            color: "#ecfdf5",
            borderRadius: "6px",
            padding: "3px 8px",
            cursor: "pointer",
          }}
        >
          ✕
        </button>
      </div>
    </div>
  );
}
