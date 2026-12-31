import { useEffect, useState, useRef } from "react";
import Scene3D from "./components/Scene3D";
import { createScan, listScans, getScan, exportUrl, deleteScan, getScanDiff, retryPhase } from "./api";
import type { Finding, ScanResult, ScanSummary } from "./types";

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_COLOR: Record<string, string> = { critical: "#ff5c5c", high: "#ff9a3c", medium: "#f0c040", low: "#7d8a96", info: "#5fd4e0" };
const ALL_PHASES = [
  { key: "dns", label: "DNS and subdomains" },
  { key: "recon", label: "Recon and fingerprinting" },
  { key: "tls", label: "TLS audit" },
  { key: "webconfig", label: "Web configuration" },
  { key: "active", label: "Active web checks" },
  { key: "deep", label: "Deep checks" },
  { key: "takeover", label: "Subdomain takeover" },
  { key: "github", label: "GitHub exposure" },
];
const PHASE_DESC: Record<string, string> = {
  "DNS and subdomains": "resolves DNS records and checks email security",
  "Crawling": "crawls a few pages on the same domain",
  "Recon and fingerprinting": "fingerprints tech, reads robots and sitemap",
  "Port scan": "probes common ports and grabs banners",
  "TLS audit": "checks the certificate and TLS settings",
  "Web configuration": "checks headers, cookies, CORS, files",
  "Active web checks": "probes forms for injection points",
  "Deep checks": "probes admin paths, methods, headers and GraphQL",
  "Subdomain takeover": "checks dangling CNAMEs to cloud targets",
  "GitHub exposure": "looks for leaked secrets in public repos",
  "Storing results": "saves the scan",
  "Queued": "waiting to start",
};

export default function App() {
  const [domain, setDomain] = useState("");
  const [githubUser, setGithubUser] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState("");
  const [error, setError] = useState("");
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [prevScan, setPrevScan] = useState<ScanResult | null>(null);
  const [diff, setDiff] = useState<any>(null);
  const [past, setPast] = useState<ScanSummary[]>([]);
  const [deepPort, setDeepPort] = useState(false);
  const [authCookie, setAuthCookie] = useState("");
  const [authHeader, setAuthHeader] = useState("");
  const [phases, setPhases] = useState<string[]>(["recon", "tls", "webconfig", "active", "deep", "takeover", "github"]);
  const [sevFilter, setSevFilter] = useState<Set<string>>(new Set());
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<"severity" | "phase">("severity");
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [confirmDelete, setConfirmDelete] = useState<number | null>(null);
  const [retryPhaseKey, setRetryPhaseKey] = useState<string>("deep");
  const [retrying, setRetrying] = useState(false);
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

  async function handleRescan(s: ScanResult) {
    if (!s?.domain) return;
    setError("");
    setDomain(s.domain);
    setGithubUser(s.options?.github_user || githubUser);
    setDeepPort(!!s.options?.deep_port_scan);
    setPhases(Array.isArray(s.options?.phases) ? s.options.phases : phases);
    setConfirmed(true);
    setLoading(true);
    setProgress("Queued");
    setScan(null);
    setDiff(null);
    try {
      const r = await createScan(s.domain, true, s.options?.github_user || githubUser, {
        deep_port_scan: !!s.options?.deep_port_scan,
        phases: Array.isArray(s.options?.phases) ? s.options.phases : phases,
        github_user: s.options?.github_user || githubUser || undefined,
      });
      pollScan(r.id);
    } catch (err: any) {
      setError(err?.message || "Rescan failed");
      setLoading(false);
    }
  }


  async function handleRetryPhase() {
    if (!scan?.id) return;
    setRetrying(true);
    setError("");
    try {
      await retryPhase(scan.id, retryPhaseKey);
      const r = await getScan(scan.id);
      setScan(r);
      await refreshPast();
    } catch (err: any) {
      setError(err?.message || "Retry failed");
    } finally {
      setRetrying(false);
    }
  }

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
            await loadDiffFor(r);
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
      await loadDiffFor(r);
    } catch (err: any) {
      setError(err?.message || "Could not load scan");
    }
  }

  async function removePast(id: number) {
    try {
      await deleteScan(id);
      setConfirmDelete(null);
      await refreshPast();
      if (scan?.id === id) { setScan(null); setSelected(null); }
    } catch (err: any) {
      setError(err?.message || "Could not delete scan");
    }
  }

  async function loadDiffFor(r: ScanResult) {
    setPrevScan(null);
    setDiff(null);
    if (!r?.id) return;
    try {
      const list = await listScans();
      const same = list.filter((p: ScanSummary) => p.domain === r.domain && p.id !== r.id);
      // previous = most recent older scan
      const older = same
        .filter((p: ScanSummary) => new Date(p.created_at).getTime() < new Date(r.created_at).getTime())
        .sort((a: ScanSummary, b: ScanSummary) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())[0];
      if (!older) return;
      const prev = await getScan(older.id);
      setPrevScan(prev);
      const d = await getScanDiff(r.id, older.id);
      setDiff(d);
    } catch {
      // ignore diff errors
    }
  }

  const findings = scan?.findings || [];
  const sortedFindings = [...findings].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
  const fixFirst = sortedFindings.filter((f) => f.severity === "critical" || f.severity === "high").slice(0, 5);

  const grouped: Record<string, Finding[]> = {};
  for (const f of sortedFindings) {
    const ph = f.phase || "Other";
    if (!grouped[ph]) grouped[ph] = [];
    grouped[ph].push(f);
  }

  // severity counts
  const sevCounts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1;

  // filtered findings
  const filtered = sortedFindings.filter((f) => {
    if (sevFilter.size > 0 && !sevFilter.has(f.severity)) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      if (!f.title.toLowerCase().includes(q) && !(f.detail || "").toLowerCase().includes(q) && !(f.category || "").toLowerCase().includes(q)) return false;
    }
    return true;
  });

  const filteredGrouped: Record<string, Finding[]> = {};
  for (const f of filtered) {
    const ph = f.phase || "Other";
    if (!filteredGrouped[ph]) filteredGrouped[ph] = [];
    filteredGrouped[ph].push(f);
  }

  function toggleSev(s: string) {
    setSevFilter((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s); else next.add(s);
      return next;
    });
  }

  function toggleCollapse(ph: string) {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(ph)) next.delete(ph); else next.add(ph);
      return next;
    });
  }

  function downloadExport(format: "md" | "json" | "html") {
    if (!scan?.id) return;
    window.open(exportUrl(scan.id, format), "_blank");
  }

  return (
    <div className="app">
      <header className="header">
        <div className="header-row">
          <h1>Vantage</h1>
          <span className="tagline">non-destructive web security scanner</span>
        </div>
        <p className="consent-line">
          Only scan domains you own. Private and internal addresses are rejected.
        </p>
      </header>

      <main className="main">
        <section className="panel form-panel">
          <form onSubmit={handleScan}>
            <label className="field">
              <span>Target domain</span>
              <input
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="example.com"
                disabled={loading}
                autoFocus
              />
            </label>
            {loading && <div className="current-target">Scanning {domain}...</div>}
            <label className="field">
              <span>GitHub user (optional)</span>
              <input value={githubUser} onChange={(e) => setGithubUser(e.target.value)} placeholder="octocat" disabled={loading} />
            </label>
            <details className="advanced">
              <summary>Advanced options</summary>
              <label className="field">
                <span>Auth cookie (optional, not stored)</span>
                <input value={authCookie} onChange={(e) => setAuthCookie(e.target.value)} placeholder="session=..." disabled={loading} />
              </label>
              <label className="field">
                <span>Auth header (optional, not stored)</span>
                <input value={authHeader} onChange={(e) => setAuthHeader(e.target.value)} placeholder="Bearer ..." disabled={loading} />
              </label>
              <label className="checkbox">
                <input type="checkbox" checked={deepPort} onChange={(e) => setDeepPort(e.target.checked)} disabled={loading} />
                <span>Deep port scan (all 65535)</span>
              </label>
              <div className="phase-toggles">
                {ALL_PHASES.map((p) => (
                  <label key={p.key} className="checkbox">
                    <input type="checkbox" checked={phases.includes(p.key)} onChange={() => togglePhase(p.key)} disabled={loading} />
                    <span>{p.label}</span>
                  </label>
                ))}
              </div>
            </details>
            <label className="checkbox consent">
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} disabled={loading} />
              <span>I confirm I own this domain and have permission to scan it.</span>
            </label>
            {error && <div className="error">{error}</div>}
            <button type="submit" className="primary" disabled={loading}>
              {loading ? "Scanning..." : "Start scan"}
            </button>
          </form>
        </section>

        {loading && (
          <section className="panel progress-panel">
            <h2>Progress</h2>
            <div className="progress-current">{progress}</div>
            <ul className="phase-list">
              {ALL_PHASES.filter((p) => phases.includes(p.key)).map((p) => {
                const active = progress.toLowerCase().includes(p.label.toLowerCase().split(" ")[0]);
                return (
                  <li key={p.key} className={active ? "active" : ""}>
                    <span className="phase-name">{p.label}</span>
                    <span className="phase-desc">{PHASE_DESC[progress] || "waiting"}</span>
                  </li>
                );
              })}
            </ul>
            <div className="phase-desc-line">
              {PHASE_DESC[progress] ? PHASE_DESC[progress] : "working"}
            </div>
          </section>
        )}

        {scan && (
          <>
            <section className="panel map-panel">
              <Scene3D findings={findings} selectedId={selected?.id || null} onSelect={setSelected} loading={loading} progress={progress} phaseKeys={phases} domain={scan.domain} />
              <div className="map-legend">
                {Object.entries(SEV_COLOR).map(([k, v]) => (
                  <span key={k}><i style={{ background: v }} /> {k} {sevCounts[k]}</span>
                ))}
              </div>
            </section>

            <section className="panel summary-panel">
              <h2 className="summary-title">Scan summary</h2>
              <div className="summary-row">
                <div><b>Target:</b> {scan.domain}</div>
                <div><b>Scanned:</b> {new Date(scan.created_at).toLocaleString()}</div>
                <div><b>Findings:</b> {findings.length}</div>
                {scan.duration_seconds != null && <div><b>Duration:</b> {scan.duration_seconds}s</div>}
              </div>
              {scan.phase_timings && Object.keys(scan.phase_timings).length > 0 && (
                <div className="phase-timings">
                  {Object.entries(scan.phase_timings).map(([k, v]) => (
                    <span key={k} className="phase-timing">{k}: {v}s</span>
                  ))}
                </div>
              )}
              <div className="summary-sev">
                {["critical","high","medium","low","info"].map((s) => (
                  <span key={s} className="summary-sev-item">
                    <i style={{ background: SEV_COLOR[s] }} />
                    {s} {sevCounts[s]}
                  </span>
                ))}
              </div>
              <div className="rescan-row">
                <button className="copy-fix" onClick={() => handleRescan(scan)}>Rescan</button>
                <select value={retryPhaseKey} onChange={(e) => setRetryPhaseKey(e.target.value)} disabled={retrying}>
                  {ALL_PHASES.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}
                </select>
                <button className="copy-fix" onClick={handleRetryPhase} disabled={retrying}>{retrying ? "Retrying..." : "Retry phase"}</button>
                {prevScan && <span className="past-date">Compared with scan #{prevScan.id}</span>}
              </div>
            </section>

            <section className="panel findings-panel">
              <div className="findings-header">
                <h2>Findings ({findings.length})</h2>
                <div className="controls">
                  <input className="search" placeholder="Search findings" value={search} onChange={(e) => setSearch(e.target.value)} />
                  <select value={sortBy} onChange={(e) => setSortBy(e.target.value as any)}>
                    <option value="severity">Sort: severity</option>
                    <option value="phase">Sort: phase</option>
                  </select>
                </div>
              </div>

              <div className="chips">
                {["critical", "high", "medium", "low", "info"].map((s) => (
                  <button
                    key={s}
                    className={`chip ${sevFilter.has(s) ? "on" : ""}`}
                    onClick={() => toggleSev(s)}
                    style={{ borderColor: SEV_COLOR[s] }}
                  >
                    {s} {sevCounts[s]}
                  </button>
                ))}
                {sevFilter.size > 0 && (
                  <button className="chip clear" onClick={() => setSevFilter(new Set())}>clear</button>
                )}
              </div>

              {fixFirst.length > 0 && (
                <div className="fixfirst">
                  <h3>Fix first</h3>
                  <ul>
                    {fixFirst.map((f) => (
                      <li key={f.id}>
                        <span className="sev" style={{ color: SEV_COLOR[f.severity] }}>{f.severity}</span> {f.title}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="groups">
                {Object.entries(filteredGrouped).map(([ph, fs]) => (
                  <div key={ph} className="group">
                    <button className="group-header" onClick={() => toggleCollapse(ph)}>
                      <span>{collapsed.has(ph) ? "▸" : "▾"} {ph}</span>
                      <span className="group-count">{fs.length}</span>
                    </button>
                    {!collapsed.has(ph) && (
                      <ul className="finding-list">
                        {fs.map((f) => (
                          <li
                            key={f.id}
                            className={`finding ${selected?.id === f.id ? "selected" : ""}`}
                            onClick={() => setSelected(f)}
                            tabIndex={0}
                            onKeyDown={(e) => { if (e.key === "Enter") setSelected(f); }}
                          >
                            <span className="sev-dot" style={{ background: SEV_COLOR[f.severity] }} />
                            <div className="finding-body">
                              <div className="finding-title">{f.title}</div>
                              <div className="finding-meta">{f.category} · {f.severity}</div>
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
                {filtered.length === 0 && <div className="empty">No findings match.</div>}
              </div>

              {selected && (
                <div className="detail">
                  <h3>{selected.title}</h3>
                  <div className="detail-row"><b>Severity:</b> {selected.severity}</div>
                  <div className="detail-row"><b>Phase:</b> {selected.phase}</div>
                  <div className="detail-row"><b>Category:</b> {selected.category}</div>
                  {selected.url && <div className="detail-row"><b>URL:</b> {selected.url}</div>}
                  {selected.parameter && <div className="detail-row"><b>Parameter:</b> {selected.parameter}</div>}
                  {selected.evidence && <div className="detail-row"><b>Evidence:</b> {selected.evidence}</div>}
                  <div className="detail-row"><b>Detail:</b> {selected.detail}</div>
                  <div className="detail-row"><b>Risk:</b> {selected.risk || "Review this finding."}</div>
                  <div className="detail-row"><b>Fix:</b> {selected.fix}</div>
                  {selected.confidence !== undefined && selected.confidence !== null && <div className="detail-row"><b>Confidence:</b> {selected.confidence}</div>}
                  <div className="detail-row">
                    <button className="copy-fix" onClick={() => { try { navigator.clipboard.writeText(selected.fix); } catch {} }}>Copy fix</button>
                  </div>
                </div>
              )}

              {diff && (
                <div className="diff-panel">
                  <h3>Changes since scan #{diff.base_id}</h3>
                  <div className="diff-counts">
                    <span className="diff-new">New: {diff.counts.new}</span>
                    <span className="diff-fixed">Fixed: {diff.counts.fixed}</span>
                    <span className="diff-unchanged">Unchanged: {diff.counts.unchanged}</span>
                  </div>
                  {diff.new?.length > 0 && (
                    <div className="diff-group">
                      <h4>New findings</h4>
                      <ul className="finding-list">
                        {diff.new.map((f: Finding) => (
                          <li key={f.id} className="finding" onClick={() => setSelected(f)}>
                            <span className="sev-dot" style={{ background: SEV_COLOR[f.severity] }} />
                            <div className="finding-body">
                              <div className="finding-title">{f.title}</div>
                              <div className="finding-meta">{f.category} · {f.severity}</div>
                            </div>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {diff.fixed?.length > 0 && (
                    <div className="diff-group">
                      <h4>Fixed since last scan</h4>
                      <ul className="finding-list">
                        {diff.fixed.map((f: Finding) => (
                          <li key={f.id} className="finding">
                            <span className="sev-dot" style={{ background: SEV_COLOR[f.severity], opacity: 0.4 }} />
                            <div className="finding-body">
                              <div className="finding-title">{f.title}</div>
                              <div className="finding-meta">{f.category} · {f.severity}</div>
                            </div>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}

              <div className="export-row">
                <button onClick={() => downloadExport("md")}>Export MD</button>
                <button onClick={() => downloadExport("json")}>Export JSON</button>
                <button onClick={() => downloadExport("html")}>Export HTML</button>
              </div>
            </section>
          </>
        )}

        {!scan && !loading && (
          <section className="panel empty-state">
            <h2>No scan yet</h2>
            <p>Enter a domain you own and start a scan to see findings here.</p>
          </section>
        )}

        <section className="panel past-panel">
          <h2>Past scans</h2>
          {past.length === 0 && <div className="empty">No past scans yet.</div>}
          <ul className="past-list">
            {past.map((p) => (
              <li key={p.id}>
                <button className="past-item" onClick={() => openPast(p.id)}>
                  <span className="past-target">{p.domain}</span>
                  <span className="past-date">{new Date(p.created_at).toLocaleString()}</span>
                  <span className="past-count">{p.finding_count} findings</span>
                  <span className="past-dots">
                    {["critical","high","medium","low"].map((sev) => (
                      <i key={sev} style={{ background: SEV_COLOR[sev], opacity: (p as any)[sev] ? 1 : 0.2 }} title={`${sev}: ${(p as any)[sev] || 0}`} />
                    ))}
                  </span>
                </button>
                {confirmDelete === p.id ? (
                  <div className="confirm">
                    <span>Delete?</span>
                    <button onClick={() => removePast(p.id)}>Yes</button>
                    <button onClick={() => setConfirmDelete(null)}>No</button>
                  </div>
                ) : (
                  <button className="del" onClick={() => setConfirmDelete(p.id)} aria-label="Delete scan">x</button>
                )}
              </li>
            ))}
          </ul>
        </section>
      </main>

      <style>{`
        .app { max-width: 1280px; margin: 0 auto; padding: 24px 16px; font-family: system-ui, -apple-system, sans-serif; color: #e6e6e6; background: #0f1115; min-height: 100vh; line-height: 1.5; }
        .header { margin-bottom: 16px; }
        .header-row { display: flex; align-items: baseline; gap: 12px; }
        .header h1 { margin: 0; color: #5fd4e0; font-size: 28px; font-weight: 700; }
        .tagline { color: #8a93a0; font-size: 14px; }
        .consent-line { color: #a0a8b4; font-size: 13px; margin: 6px 0 0; }
        .main { display: grid; grid-template-columns: 320px 1fr; gap: 16px; }
        .panel { background: #171a20; border: 1px solid #232832; border-radius: 10px; padding: 20px; }
        .form-panel { grid-row: 1 / 3; }
        .field { display: flex; flex-direction: column; gap: 4px; margin-bottom: 10px; }
        .field span { font-size: 12px; color: #a0a8b4; }
        .field input { background: #0f1115; border: 1px solid #2a303a; color: #e6e6e6; padding: 8px; border-radius: 4px; }
        .field input:focus { outline: 2px solid #5fd4e0; outline-offset: 1px; }
        .checkbox { display: flex; gap: 8px; align-items: center; margin: 6px 0; font-size: 13px; }
        .advanced { margin: 8px 0; }
        .advanced summary { cursor: pointer; color: #a0a8b4; }
        .primary { background: #5fd4e0; color: #0f1115; border: none; padding: 12px 16px; border-radius: 6px; font-weight: 600; cursor: pointer; width: 100%; font-size: 15px; }
        .primary:focus { outline: 2px solid #fff; outline-offset: 2px; }
        .primary:disabled { opacity: 0.5; cursor: not-allowed; }
        .error { color: #ff5c5c; font-size: 13px; margin: 8px 0; }
        .current-target { color: #5fd4e0; font-size: 13px; margin: 4px 0; }
        .progress-current { font-size: 16px; color: #5fd4e0; margin-bottom: 8px; }
        .phase-list { list-style: none; padding: 0; margin: 0; }
        .phase-list li { padding: 6px 0; border-bottom: 1px solid #232832; display: flex; flex-direction: column; }
        .phase-list li.active { color: #5fd4e0; }
        .phase-name { font-size: 13px; }
        .phase-desc { font-size: 11px; color: #8a93a0; }
        .phase-desc-line { font-size: 12px; color: #a0a8b4; margin-top: 8px; }
        .map-panel { grid-column: 2; }
        .map-legend { display: flex; gap: 16px; flex-wrap: wrap; margin-top: 10px; font-size: 12px; color: #a0a8b4; }
        .map-legend i { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 4px; vertical-align: middle; }
        .summary-panel { grid-column: 2; }
        .summary-row { display: flex; gap: 16px; flex-wrap: wrap; font-size: 13px; }
        .findings-panel { grid-column: 2; }
        .findings-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
        .controls { display: flex; gap: 8px; }
        .controls input, .controls select { background: #0f1115; border: 1px solid #2a303a; color: #e6e6e6; padding: 6px; border-radius: 4px; }
        .chips { display: flex; gap: 6px; flex-wrap: wrap; margin: 10px 0; }
        .chip { background: transparent; border: 1px solid #2a303a; color: #e6e6e6; padding: 4px 10px; border-radius: 12px; cursor: pointer; font-size: 12px; }
        .chip.on { background: #1f2a32; }
        .chip.clear { border-color: #555; }
        .chip:focus { outline: 2px solid #5fd4e0; }
        .fixfirst { background: #1a1f28; border: 1px solid #232832; border-radius: 6px; padding: 10px; margin: 10px 0; }
        .fixfirst h3 { margin: 0 0 6px; font-size: 13px; color: #5fd4e0; }
        .fixfirst ul { margin: 0; padding-left: 18px; font-size: 12px; }
        .groups { margin-top: 10px; }
        .group { margin-bottom: 8px; border: 1px solid #232832; border-radius: 6px; }
        .group-header { width: 100%; background: #1a1f28; border: none; color: #e6e6e6; padding: 8px 10px; display: flex; justify-content: space-between; cursor: pointer; border-radius: 6px 6px 0 0; }
        .group-header:focus { outline: 2px solid #5fd4e0; }
        .group-count { color: #8a93a0; }
        .finding-list { list-style: none; padding: 0; margin: 0; }
        .finding { display: flex; gap: 10px; padding: 10px 12px; cursor: pointer; border-top: 1px solid #232832; align-items: center; }
        .finding:focus { outline: 2px solid #5fd4e0; outline-offset: -2px; }
        .finding.selected { background: #1f2a32; }
        .sev-dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }
        .finding-body { flex: 1; }
        .finding-title { font-size: 13px; }
        .finding-meta { font-size: 11px; color: #8a93a0; }
        .detail { background: #1a1f28; border: 1px solid #232832; border-radius: 8px; padding: 16px; margin-top: 12px; font-size: 14px; }
        .detail h3 { margin: 0 0 8px; color: #5fd4e0; }
        .detail-row { margin: 4px 0; }
        .export-row { display: flex; gap: 8px; margin-top: 10px; }
        .export-row button { background: #1a1f28; border: 1px solid #2a303a; color: #e6e6e6; padding: 6px 10px; border-radius: 4px; cursor: pointer; }
        .export-row button:focus { outline: 2px solid #5fd4e0; }
        .summary-title { margin: 0 0 8px; color: #5fd4e0; font-size: 16px; }
        .summary-sev { display: flex; gap: 12px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: #a0a8b4; }
        .summary-sev-item { display: inline-flex; align-items: center; gap: 4px; }
        .summary-sev-item i { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
        .copy-fix { background: #1a1f28; border: 1px solid #2a303a; color: #e6e6e6; padding: 4px 10px; border-radius: 4px; cursor: pointer; font-size: 12px; }
        .copy-fix:focus { outline: 2px solid #5fd4e0; }
        .past-panel { grid-column: 1 / -1; }
        .past-list { list-style: none; padding: 0; margin: 0; }
        .past-list li { display: flex; align-items: center; gap: 8px; padding: 8px 0; border-bottom: 1px solid #232832; }
        .past-item { flex: 1; background: transparent; border: none; color: #e6e6e6; text-align: left; cursor: pointer; display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
        .past-item:focus { outline: 2px solid #5fd4e0; }
        .past-target { font-weight: 600; }
        .past-date { font-size: 11px; color: #8a93a0; }
        .past-count { font-size: 12px; }
        .past-dots i { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin: 0 2px; }
        .del { background: transparent; border: 1px solid #2a303a; color: #e6e6e6; padding: 4px 8px; border-radius: 4px; cursor: pointer; }
        .del:focus { outline: 2px solid #5fd4e0; }
        .confirm { display: flex; gap: 6px; align-items: center; font-size: 12px; }
        .confirm button { background: #1a1f28; border: 1px solid #2a303a; color: #e6e6e6; padding: 4px 8px; border-radius: 4px; cursor: pointer; }
        .empty { color: #8a93a0; font-size: 13px; padding: 8px 0; }
        .empty-state { grid-column: 2; text-align: center; padding: 40px 20px; }
        .empty-state h2 { color: #5fd4e0; margin: 0 0 8px; }
        .empty-state p { color: #8a93a0; margin: 0; }

        .rescan-row { display: flex; align-items: center; gap: 12px; margin-top: 8px; flex-wrap: wrap; }
        .phase-timings { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 6px; font-size: 11px; color: #8a93a0; }
        .phase-timing { background: #1a1f28; border: 1px solid #232832; padding: 2px 6px; border-radius: 4px; }
        .diff-panel { background: #1a1f28; border: 1px solid #232832; border-radius: 8px; padding: 14px; margin: 12px 0; }
        .diff-panel h3 { margin: 0 0 8px; color: #5fd4e0; font-size: 15px; }
        .diff-counts { display: flex; gap: 16px; font-size: 12px; margin-bottom: 8px; flex-wrap: wrap; }
        .diff-new { color: #ff5c5c; }
        .diff-fixed { color: #5fd4e0; }
        .diff-unchanged { color: #8a93a0; }
        .diff-group { margin-top: 8px; }
        .diff-group h4 { margin: 0 0 4px; font-size: 13px; color: #a0a8b4; }
        @media (max-width: 768px) {
          .main { grid-template-columns: 1fr !important; }
          .form-panel, .map-panel, .findings-panel, .past-panel, .summary-panel, .empty-state { grid-column: 1 !important; }
        }
        @media (max-width: 390px) {
          .app { padding: 12px 10px; }
          .header-row { flex-direction: column; gap: 2px; }
          .controls { flex-direction: column; width: 100%; }
          .controls input, .controls select { width: 100%; }
          .findings-header { flex-direction: column; align-items: stretch; }
          .past-item { flex-direction: column; align-items: flex-start; gap: 2px; }
          .detail { font-size: 13px; padding: 12px; }
          .summary-row { flex-direction: column; gap: 4px; }
        }
      `}</style>
    </div>
  );
}
