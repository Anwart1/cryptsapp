import { useEffect, useState } from "react";

const CURRENT_VERSION = "0.1.1";
const REPO_API = "https://api.github.com/repos/Anwart1/cryptsapp/releases/latest";

function isNewer(latest: string, current: string): boolean {
  const a = latest.replace(/^v/, "").split(".").map(Number);
  const b = current.replace(/^v/, "").split(".").map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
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
    fetch(REPO_API, {
      headers: { Accept: "application/vnd.github+json" },
      signal: controller.signal,
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data && data.tag_name && isNewer(data.tag_name, CURRENT_VERSION)) {
          setUpdateInfo({
            version: data.tag_name,
            url: data.html_url || "https://github.com/Anwart1/cryptsapp/releases/latest",
            notes: (data.name || "").trim(),
          });
        }
      })
      .catch(() => {});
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
