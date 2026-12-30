const BASE = "";

async function parseError(res: Response): Promise<string> {
  const text = await res.text();
  let msg = text;
  try {
    const data = JSON.parse(text);
    if (data && typeof data.detail === "string") msg = data.detail;
    else msg = JSON.stringify(data);
  } catch {
    // keep raw text
  }
  return `${res.status}: ${msg}`.trim();
}

export async function createScan(domain: string, confirmed: boolean, githubUser?: string, options?: any) {
  const body: any = { domain, confirmed, github_user: githubUser || null, options: options || null };
  const res = await fetch(`${BASE}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseError(res));
  return res.json();
}

export async function listScans() {
  const res = await fetch(`${BASE}/api/scans`);
  if (!res.ok) throw new Error(await parseError(res));
  return res.json();
}

export async function getScan(id: number) {
  const res = await fetch(`${BASE}/api/scans/${id}`);
  if (!res.ok) throw new Error(await parseError(res));
  return res.json();
}

export async function deleteScan(id: number) {
  const res = await fetch(`${BASE}/api/scans/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await parseError(res));
  return res.json();
}

export function exportUrl(id: number, format: "md" | "json" | "html") {
  return `${BASE}/api/scans/${id}/export?format=${format}`;
}

export async function getScanDiff(targetId: number, baseId: number) {
  const res = await fetch(`/api/scans/${targetId}/diff/${baseId}`);
  if (!res.ok) throw new Error(await parseError(res));
  return res.json();
}

export async function retryPhase(scanId: number, phaseKey: string) {
  const res = await fetch(`/api/scans/${scanId}/retry-phase/${phaseKey}`, { method: "POST" });
  if (!res.ok) throw new Error(await parseError(res));
  return res.json();
}
