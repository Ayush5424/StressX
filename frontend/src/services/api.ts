import {
  AnalyzeProjectResponse,
  AuditConfig,
  SurfaceResponse,
  AuditActivity,
  Finding,
  ReportSummary,
  ReportDossier,
  GlobalStats,
  ReplayAttackResponse
} from '../types/audit';

const API_BASE = '';
const USER_ID_KEY = 'stressx_user_id';
const API_KEY_STORAGE = 'stressx_api_key';

function generateSecureWorkspaceId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(12);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `usr_${hex}`;
  }
  return `usr_${Date.now().toString(36)}_${Math.floor(Math.random() * 1e9).toString(36)}`;
}

export function getOrCreateUserId(): string {
  let uid = localStorage.getItem(USER_ID_KEY);
  if (!uid || !/^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}$/.test(uid)) {
    uid = generateSecureWorkspaceId();
    localStorage.setItem(USER_ID_KEY, uid);
  }
  return uid;
}

export function setCustomUserId(newId: string): void {
  const clean = (newId || '').trim();
  if (clean && /^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}$/.test(clean) && !clean.includes('..')) {
    localStorage.setItem(USER_ID_KEY, clean);
  }
}

async function authFetch(url: string, init: RequestInit = {}): Promise<Response> {
  const uid = getOrCreateUserId();
  const headers = new Headers(init.headers || {});
  if (!headers.has('X-User-ID')) {
    headers.set('X-User-ID', uid);
  }
  const apiKey = localStorage.getItem(API_KEY_STORAGE);
  if (apiKey && !headers.has('X-API-Key')) {
    headers.set('X-API-Key', apiKey);
  }
  return fetch(url, { ...init, headers });
}

export async function fetchGlobalStats(): Promise<GlobalStats> {
  const res = await authFetch(`${API_BASE}/api/stats`);
  if (!res.ok) throw new Error('Failed to load global statistics');
  return res.json();
}

export async function fetchReportsList(): Promise<ReportSummary[]> {
  const res = await authFetch(`${API_BASE}/api/reports`);
  if (!res.ok) throw new Error('Failed to load reports');
  return res.json();
}

export async function fetchReportDetails(auditId: string): Promise<ReportDossier> {
  const res = await authFetch(`${API_BASE}/api/reports/${encodeURIComponent(auditId)}`);
  if (!res.ok) throw new Error(`Failed to load report dossier for ${auditId}`);
  return res.json();
}

export async function analyzeProject(projectPath: string): Promise<AnalyzeProjectResponse> {
  const res = await authFetch(`${API_BASE}/api/projects/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ project_path: projectPath })
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Target analysis failed');
  }
  return res.json();
}

export async function createAudit(
  projectPath?: string,
  selectedSteps?: number,
  name?: string,
  auditName?: string,
  targetUrl?: string
): Promise<AuditConfig> {
  const res = await authFetch(`${API_BASE}/api/audits`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      project_path: projectPath,
      target_url: targetUrl,
      selected_steps: selectedSteps,
      name: name,
      audit_name: auditName || name
    })
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Audit configuration failed');
  }
  return res.json();
}

export async function startAudit(auditId: string): Promise<AuditConfig> {
  const res = await authFetch(`${API_BASE}/api/audits/${encodeURIComponent(auditId)}/start`, {
    method: 'POST'
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to start audit');
  }
  return res.json();
}

export async function stopAudit(auditId: string): Promise<{ status: string; audit_id: string; message: string }> {
  const res = await authFetch(`${API_BASE}/api/audits/${encodeURIComponent(auditId)}/stop`, {
    method: 'POST'
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to stop audit');
  }
  return res.json();
}

export async function rerunAudit(
  auditId: string,
  options?: { selected_steps?: number; audit_name?: string }
): Promise<AuditConfig> {
  const res = await authFetch(`${API_BASE}/api/audits/${encodeURIComponent(auditId)}/rerun`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(options || {})
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to re-run audit');
  }
  return res.json();
}

export async function replayAttack(
  auditId: string,
  payload: { step?: number; tool?: string; arguments?: Record<string, any> }
): Promise<ReplayAttackResponse> {
  const res = await authFetch(`${API_BASE}/api/audits/${encodeURIComponent(auditId)}/replay-attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to re-run attack');
  }
  return res.json();
}

export async function fetchAuditConfig(auditId: string): Promise<AuditConfig> {
  const res = await authFetch(`${API_BASE}/api/audits/${encodeURIComponent(auditId)}`);
  if (!res.ok) throw new Error('Audit not found');
  return res.json();
}

export async function fetchAuditSurface(auditId: string): Promise<SurfaceResponse> {
  const res = await authFetch(`${API_BASE}/api/audits/${encodeURIComponent(auditId)}/surface`);
  if (!res.ok) throw new Error('Failed to load attack surface');
  return res.json();
}

export async function fetchAuditActivity(auditId: string): Promise<AuditActivity> {
  const res = await authFetch(`${API_BASE}/api/audits/${encodeURIComponent(auditId)}/activity`);
  if (!res.ok) throw new Error('Failed to load audit activity');
  return res.json();
}

export async function fetchAuditFindings(auditId: string): Promise<{ audit_id: string; total: number; findings: Finding[] }> {
  const res = await authFetch(`${API_BASE}/api/audits/${encodeURIComponent(auditId)}/findings`);
  if (!res.ok) throw new Error('Failed to load findings');
  return res.json();
}
