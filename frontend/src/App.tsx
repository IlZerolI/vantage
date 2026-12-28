import { useEffect, useState, useRef } from "react";
import Scene3D from "./components/Scene3D";
import { createScan, listScans, getScan, exportUrl } from "./api";
import type { Finding, ScanResult, ScanSummary } from "./types";

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const ALL_PHASES = [
  { key: "recon", label: "Recon and fingerprinting" },
  { key: "tls", label: "TLS audit" },
  { key: "webconfig", label: "Web configuration" },
  { key: "active", label: "Active web checks" },
  { key: "github", label: "GitHub exposure" },
];

export default function App() {
  const [domain, setDomain] = useState("");
  const [githubUser, setGithubUser] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState("");
  const [error, setError] = useState("");
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [past, setPast] = useState<ScanSummary[]>([]);
  const [deepPort, setDeepPort] = useState(false);
  const [authCookie, setAuthCookie] = useState("");
  const [authHeader, setAuthHeader] = useState("");
  const [phases, setPhases] = useState<string[]>(["recon", "tls", "webconfig", "active", "github"]);
  const pollRef = useRef<number | null>(null);

  async function refreshPast() {
    try {
      const list = await listScans();
      setPast(list);
    } catch (e) {
      // backend may be down; ignore
    }
  }

  useEffect(() => { refreshPast(); }, []);

  useEffect(() => {
    return () => {
      if (pollRef.current) window.clearInterval(pollRef.current);
    };
  }, []);

  function togglePhase(key: string) {
    setPhases((prev) => prev.includes(key) ? prev.filter((p) => p !== key) : [...prev, key]);
  }

  async function pollScan(id: number) {
    if (pollRef.current) window.clearInterval(pollRef.current);
    pollRef.current = window.setInterval(async () => {
      try {
        const r = await getScan(id);
        setProgress(r.phase || "");
        if (r.status === "done" || r.status === "error") {
          if (pollRef.current) window.clearInterval(pollRef.current);
          pollRef.current = null;
          setLoading(false);
          if (r.status === "error") {
            setError(r.error || r.phase || "Scan failed");
          } else {
            setScan(r);
            setSelected(null);
            await refreshPast();
          }
        }
      } catch (err: any) {
        // keep polling
      }
    }, 1500);
  }

  async function handleScan(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    const clean = domain.trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "").trim();
    if (clean !== domain) setDomain(clean);
    if (!confirmed) { setError("You must confirm you own this domain."); return; }
    setLoading(true);
    setProgress("Queued");
    setScan(null);
    try {
      const r = await createScan(clean || domain, confirmed, githubUser, {
        deep_port_scan: deepPort,
        phases,
        github_user: githubUser || undefined,
        auth_cookie: authCookie || undefined,
        auth_header: authHeader || undefined,
      });
      pollScan(r.id);
    } catch (err: any) {
      setError(err?.message || "Scan failed");
      setLoading(false);
    }
  }

  async function openPast(id: number) {
    try {
      const r = await getScan(id);
      setScan(r);
      setSelected(null);
    } catch (err: any) {
      setError(err?.message || "Could not load scan");
    }
  }

  const findings = scan?.findings || [];
  const sortedFindings = [...findings].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
  const fixFirst = sortedFindings.filter((f) => f.severity === "critical" || f.severity === "high").slice(0, 5);

  // Group findings by phase.
  const grouped: Record<string, Finding[]> = {};
  for (const f of sortedFindings) {
    const ph = f.phase || "Other";
    if (!grouped[ph]) grouped[ph] = [];
    grouped[ph].push(f);
  }

  function downloadExport(format: "md" | "json" | "html") {
    if (!scan?.id) return;
    window.open(exportUrl(scan.id, format), "_blank");
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <h1>Vantage</h1>
        <p className="muted">Scan a domain you own. See what the internet can already see.</p>

        <form className="panel" onSubmit={handleScan}>
          <h3>New scan</h3>
          <div className="row">
            <input
              type="text"
              placeholder="example.com"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              aria-label="Domain to scan"
              style={{ flex: 1 }}
            />
          </div>
          <div className="row" style={{ marginTop: 8 }}>
            <input
              type="text"
              placeholder="GitHub username (optional)"
              value={githubUser}
              onChange={(e) => setGithubUser(e.target.value)}
              aria-label="GitHub username"
              style={{ flex: 1 }}
            />
          </div>
          <label style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8, fontSize: 13 }}>
            <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
            I own this domain or have permission to test it.
          </label>

          <div className="row" style={{ marginTop: 8 }}>
            <input
              type="text"
              placeholder="Cookie header (optional, own session)"
              value={authCookie}
              onChange={(e) => setAuthCookie(e.target.value)}
              aria-label="Cookie header"
              style={{ flex: 1 }}
            />
          </div>
          <div className="row" style={{ marginTop: 8 }}>
            <input
              type="text"
              placeholder="Authorization header (optional)"
              value={authHeader}
              onChange={(e) => setAuthHeader(e.target.value)}
              aria-label="Authorization header"
              style={{ flex: 1 }}
            />
          </div>

          <div style={{ marginTop: 10 }}>
            <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>Phases</div>
            {ALL_PHASES.map((p) => (
              <label key={p.key} style={{ display: "flex", gap: 6, alignItems: "center", fontSize: 12 }}>
                <input
                  type="checkbox"
                  checked={phases.includes(p.key)}
                  onChange={() => togglePhase(p.key)}
                />
                {p.label}
              </label>
            ))}
          </div>
          <label style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8, fontSize: 13 }}>
            <input type="checkbox" checked={deepPort} onChange={(e) => setDeepPort(e.target.checked)} />
            Deep port scan (all 65535 ports, slow)
          </label>

          <div className="row" style={{ marginTop: 10 }}>
            <button type="submit" className="primary" disabled={loading}>
              {loading ? "Scanning..." : "Scan"}
            </button>
          </div>
          {loading && <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>Phase: {progress}</p>}
          {error && <p style={{ color: "#ff5c5c", marginTop: 8, fontSize: 13 }}>{error}</p>}
        </form>

        {scan && (
          <div className="panel">
            <h3>What to fix first</h3>
            {fixFirst.length === 0 && <p className="muted">No critical or high findings.</p>}
            {fixFirst.map((f) => (
              <div key={f.id} className={`finding ${f.severity}`} onClick={() => setSelected(f)} style={{ cursor: "pointer" }}>
                <div className={`sev ${f.severity}`}>{f.severity}</div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{f.title}</div>
              </div>
            ))}
          </div>
        )}

        <div className="panel">
          <h3>Findings by phase</h3>
          {sortedFindings.length === 0 && <p className="muted">No findings yet.</p>}
          {Object.keys(grouped).map((ph) => (
            <div key={ph} style={{ marginBottom: 10 }}>
              <div style={{ fontWeight: 600, fontSize: 12, color: "#5fd4e0", marginBottom: 4 }}>{ph}</div>
              {grouped[ph].map((f) => (
                <div key={f.id} className={`finding ${f.severity}`} onClick={() => setSelected(f)} style={{ cursor: "pointer" }}>
                  <div className={`sev ${f.severity}`}>{f.severity} - {f.category}</div>
                  <div style={{ fontSize: 13 }}>{f.title}</div>
                </div>
              ))}
            </div>
          ))}
        </div>

        {scan && (
          <div className="panel">
            <h3>Export</h3>
            <div className="row">
              <button onClick={() => downloadExport("md")}>Markdown</button>
              <button onClick={() => downloadExport("json")}>JSON</button>
              <button onClick={() => downloadExport("html")}>HTML</button>
            </div>
          </div>
        )}

        <div className="panel">
          <h3>Past scans</h3>
  
          {past.length === 0 && <p className="muted">No past scans.</p>}
          {past.map((p) => (
            <div key={p.id} style={{ padding: "6px 0", borderBottom: "1px solid #232832", cursor: "pointer" }} onClick={() => openPast(p.id)}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{p.domain}</div>
              <div className="muted" style={{ fontSize: 11 }}>
                {p.finding_count} findings - {new Date(p.created_at).toLocaleString()}
              </div>
            </div>
          ))}
        </div>
      </aside>

      <main className="main">
        <div className="canvas-wrap">
          <Scene3D findings={findings} selectedId={selected?.id ?? null} onSelect={setSelected} loading={loading} progress={progress} phaseKeys={phases} domain={scan?.domain} />
        </div>
        {selected && (
          <div style={{ position: "absolute", right: 16, top: 16, width: 320, background: "#161a20", border: "1px solid #232832", borderRadius: 8, padding: 16, maxHeight: "80vh", overflowY: "auto" }}>
            <div className={`sev ${selected.severity}`}>{selected.severity}</div>
            <h3 style={{ marginTop: 4 }}>{selected.title}</h3>
            <p style={{ fontSize: 13, color: "#8b949e" }}>{selected.category}{selected.owasp ? " - " + selected.owasp : ""}</p>
            <p style={{ fontSize: 13, marginTop: 8 }}>{selected.detail}</p>
            {selected.url && <p style={{ fontSize: 11, color: "#8b949e", marginTop: 4 }}>URL: {selected.url}</p>}
            {selected.parameter && <p style={{ fontSize: 11, color: "#8b949e" }}>Parameter: {selected.parameter}</p>}
            {selected.evidence && <p style={{ fontSize: 11, color: "#8b949e" }}>Evidence: {selected.evidence}</p>}
            <h4 style={{ marginTop: 12 }}>Fix</h4>
            <p style={{ fontSize: 13 }}>{selected.fix}</p>
            <button style={{ marginTop: 12 }} onClick={() => setSelected(null)}>Close</button>
          </div>
        )}
        {scan && (
          <div style={{ position: "absolute", left: 16, bottom: 16, background: "#161a20", border: "1px solid #232832", borderRadius: 8, padding: "8px 12px", fontSize: 12 }}>
            {scan.domain} - {findings.length} findings
          </div>
        )}
      </main>
    </div>
  );
}
