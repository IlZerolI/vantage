export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  detail: string;
  fix: string;
  evidence?: string;
  phase?: string;
  owasp?: string;
  url?: string;
  parameter?: string;
  risk?: string;
  confidence?: number;
  error?: boolean;
}

export interface ScanOptions {
  deep_port_scan: boolean;
  phases: string[];
  github_user?: string;
}

export interface ScanResult {
  id?: number;
  domain: string;
  created_at: string;
  status: string;
  phase?: string;
  error?: string;
  findings: Finding[];
  dns: Record<string, any>;
  subdomains: string[];
  tls: Record<string, any>;
  headers: Record<string, any>;
  ports: { port: number; name: string; open: boolean; banner?: string }[];
  github: Record<string, any>;
  recon: Record<string, any>;
  webconfig: Record<string, any>;
  active: Record<string, any>;
  crawled: Record<string, any>;
  report: Record<string, any>;
  options?: Record<string, any> | null;
  duration_seconds?: number | null;
  phase_timings?: Record<string, number>;
  skipped_phases?: string[];
}

export interface ScanSummary {
  id: number;
  domain: string;
  created_at: string;
  status: string;
  phase?: string;
  finding_count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}
