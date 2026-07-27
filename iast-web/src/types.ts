export interface StatOverview {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  open: number;
  projects: number;
  by_type: { vuln_type: string; count: number }[];
  by_status: { status: string; count: number }[];
  by_severity: { severity: string; count: number }[];
}

export interface Vuln {
  id: number;
  project_id: number;
  agent_id: number;
  vuln_type: string;
  severity: string;
  source: string;
  propagation_path: string;
  sink_method: string;
  tainted_data: string;
  request_url: string;
  request_method: string;
  status: string;
  dedup_hash: string;
  first_seen: string;
  last_seen: string;
  count: number;
  operator: string;
  operated_at: string | null;
  created_at: string;
  updated_at: string;
}
