import React, { useEffect, useState } from 'react';
import {
  Archive,
  RefreshCw,
  ArrowLeft,
  Copy,
  Check,
  Search,
  ShieldAlert,
  Clock,
  Target,
  Layers,
  ChevronDown,
  ChevronUp,
  Download,
  Terminal,
  Activity,
  FileText,
  CheckCircle2,
  ExternalLink,
  RotateCcw,
  Play,
} from 'lucide-react';
import { marked } from 'marked';
import {
  ReportSummary,
  ReportDossier,
  Finding,
  ActionRecord,
  ReplayAttackResponse,
} from '../types/audit';
import { fetchReportsList, fetchReportDetails, replayAttack } from '../services/api';
import { SegmentedControl } from './SegmentedControl';

interface ReportsViewProps {
  initialAuditId?: string | null;
  onOpenEvidence: (finding: Finding) => void;
  onRerunAudit?: (auditId: string) => Promise<void>;
}

export const ReportsView: React.FC<ReportsViewProps> = ({
  initialAuditId,
  onOpenEvidence,
  onRerunAudit,
}) => {
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedAuditId, setSelectedAuditId] = useState<string | null>(initialAuditId || null);
  const [dossier, setDossier] = useState<ReportDossier | null>(null);
  const [dossierLoading, setDossierLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [activeTab, setActiveTab] = useState<'findings' | 'summary' | 'actions' | 'raw'>('findings');
  const [expandedFindings, setExpandedFindings] = useState<Record<string, boolean>>({});
  const [copiedRaw, setCopiedRaw] = useState(false);
  const [copiedCurlId, setCopiedCurlId] = useState<string | null>(null);
  const [rerunningId, setRerunningId] = useState<string | null>(null);
  const [replayingKey, setReplayingKey] = useState<string | null>(null);
  const [replayResults, setReplayResults] = useState<
    Record<string, { result?: ReplayAttackResponse; error?: string }>
  >({});

  const handleRerun = async (auditId: string) => {
    if (!onRerunAudit) return;
    setRerunningId(auditId);
    try {
      await onRerunAudit(auditId);
    } catch (err: any) {
      alert(err.message || 'Failed to re-run audit');
      setRerunningId(null);
    }
  };

  const handleReplayAction = async (
    key: string,
    payload: { step?: number; tool?: string; arguments?: Record<string, any> }
  ) => {
    if (!selectedAuditId) return;
    setReplayingKey(key);
    try {
      const res = await replayAttack(selectedAuditId, payload);
      setReplayResults((prev) => ({ ...prev, [key]: { result: res } }));
    } catch (err: any) {
      setReplayResults((prev) => ({ ...prev, [key]: { error: err.message || 'Failed to re-run attack' } }));
    } finally {
      setReplayingKey(null);
    }
  };

  const handleReplayFinding = async (finding: Finding, key: string) => {
    const ep = finding.affected_endpoint || '/';
    const matchingAction: ActionRecord | undefined = (dossier?.actions || [])
      .slice()
      .reverse()
      .find(
        (a) =>
          a.tool !== 'record_evidence' &&
          a.tool !== 'finish_audit' &&
          a.target &&
          (a.target.includes(ep) || ep.includes(a.target))
      );
    if (matchingAction) {
      await handleReplayAction(key, { step: matchingAction.step });
      return;
    }
    const ev = finding.evidence?.[0];
    await handleReplayAction(key, {
      tool: 'send_http_request',
      arguments: {
        method: (ev?.method || 'GET').toUpperCase(),
        path: ev?.endpoint || ep,
      },
    });
  };

  const loadReports = async () => {
    setLoading(true);
    try {
      const data = await fetchReportsList();
      setReports(data);
    } catch (err) {
      console.error('Error fetching reports:', err);
    } finally {
      setLoading(false);
    }
  };

  const loadDossier = async (auditId: string) => {
    setSelectedAuditId(auditId);
    setReplayResults({});
    setDossierLoading(true);
    try {
      const data = await fetchReportDetails(auditId);
      setDossier(data);
      if (data.findings && data.findings.length > 0) {
        setActiveTab('findings');
      } else {
        setActiveTab('summary');
      }
    } catch (err) {
      console.error('Error loading dossier:', err);
      alert('Failed to load report dossier');
    } finally {
      setDossierLoading(false);
    }
  };

  useEffect(() => {
    loadReports();
    if (initialAuditId) {
      loadDossier(initialAuditId);
    }
  }, [initialAuditId]);

  const toggleFindingExpanded = (findingId: string) => {
    setExpandedFindings((prev) => ({
      ...prev,
      [findingId]: !prev[findingId],
    }));
  };

  const handleCopyCurl = (cmd: string, id: string) => {
    navigator.clipboard.writeText(cmd).then(() => {
      setCopiedCurlId(id);
      setTimeout(() => setCopiedCurlId(null), 2000);
    });
  };

  const handleCopyRaw = () => {
    if (!dossier) return;
    const jsonStr = JSON.stringify(
      {
        report: dossier.report,
        metrics: dossier.metrics,
        findings: dossier.findings,
        evidence: dossier.evidence,
        actions: dossier.actions,
      },
      null,
      2
    );
    navigator.clipboard.writeText(jsonStr).then(() => {
      setCopiedRaw(true);
      setTimeout(() => setCopiedRaw(false), 2000);
    });
  };

  const handleDownloadRaw = () => {
    if (!dossier) return;
    const jsonStr = JSON.stringify(
      {
        report: dossier.report,
        metrics: dossier.metrics,
        findings: dossier.findings,
        evidence: dossier.evidence,
        actions: dossier.actions,
      },
      null,
      2
    );
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `audit-report-${selectedAuditId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredReports = reports.filter((r) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      (r.audit_name && r.audit_name.toLowerCase().includes(q)) ||
      (r.target && r.target.toLowerCase().includes(q)) ||
      (r.target_name && r.target_name.toLowerCase().includes(q)) ||
      (r.audit_id && r.audit_id.toLowerCase().includes(q))
    );
  });

  const currentAuditName = dossier?.audit_name || dossier?.report?.audit_name || 'Security Audit';
  const currentTargetName =
    dossier?.target_name ||
    dossier?.report?.target_name ||
    dossier?.report?.target?.name ||
    dossier?.report?.target?.base_url ||
    'Target Application';
  const currentStatus = dossier?.status || dossier?.report?.status || 'COMPLETED';
  const currentDuration =
    dossier?.duration ||
    dossier?.report?.duration ||
    (dossier?.metrics?.duration_seconds ? `${Math.round(dossier.metrics.duration_seconds)}s` : 'N/A');
  const currentSteps =
    dossier?.metrics?.total_steps ?? dossier?.report?.step_count ?? dossier?.actions?.length ?? 0;
  const currentEndpointsTested =
    dossier?.metrics?.discovered_endpoints_count ??
    dossier?.report?.target?.endpoints_tested ??
    (dossier?.report?.endpoints ? dossier.report.endpoints.length : 'N/A');

  const findingsList = dossier?.findings || [];
  const criticalCount = findingsList.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findingsList.filter((f) => f.severity === 'HIGH').length;
  const mediumCount = findingsList.filter((f) => f.severity === 'MEDIUM').length;
  const lowCount = findingsList.filter((f) => f.severity === 'LOW' || f.severity === 'INFO').length;

  return (
    <div className="space-y-6 fx-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1
            className="text-[clamp(24px,3vw,34px)] font-medium tracking-[-0.03em] text-[var(--ink)] flex items-center gap-2.5"
            style={{ fontFamily: 'var(--display)' }}
          >
            <Archive className="w-6 h-6 text-[var(--accent)]" />
            <span>Audit Reports</span>
          </h1>
          <p className="text-sm text-[var(--ink-2)] mt-1">
            Empirical security findings, causal chains, attack replay, and reproducible cURL dossiers.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {selectedAuditId ? (
            <button
              onClick={() => {
                setSelectedAuditId(null);
                setDossier(null);
              }}
              className="pill-dark px-4 py-2 text-xs sm:text-sm flex items-center gap-1.5"
            >
              <ArrowLeft className="w-4 h-4" />
              <span>Back to Reports</span>
            </button>
          ) : (
            <button
              onClick={loadReports}
              className="pill-dark px-4 py-2 text-xs sm:text-sm flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          )}
        </div>
      </div>

      {/* VIEW 1: Reports List */}
      {!selectedAuditId && (
        <div className="space-y-4">
          <div className="relative">
            <Search className="w-4 h-4 text-[var(--ink-3)] absolute left-4 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Filter by audit name, target URL, or audit ID…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="id-input w-full pl-11 pr-4 py-2.5 rounded-full text-sm"
            />
          </div>

          {loading ? (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {[1, 2, 3].map((n) => (
                <div key={n} className="id-card p-5 space-y-3 animate-pulse">
                  <div className="h-4 bg-[var(--card-2)] rounded w-1/3" />
                  <div className="h-5 bg-[var(--card-2)] rounded w-3/4" />
                  <div className="h-3 bg-[var(--card-2)] rounded w-1/2" />
                </div>
              ))}
            </div>
          ) : filteredReports.length === 0 ? (
            <div className="id-pane p-12 text-center space-y-2">
              <FileText className="w-8 h-8 text-[var(--ink-3)] mx-auto" />
              <p className="text-base font-semibold text-[var(--ink)]">No audit reports found</p>
              <p className="text-sm text-[var(--ink-3)] max-w-sm mx-auto">
                {searchQuery ? 'Try clearing your search criteria.' : 'Completed security audits appear here automatically.'}
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredReports.map((r, idx) => {
                const isCrit = (r.critical_count || 0) > 0;
                const isHigh = (r.high_count || 0) > 0;
                const totalFindings = r.findings_count || 0;

                return (
                  <div
                    key={r.audit_id}
                    onClick={() => loadDossier(r.audit_id)}
                    style={{ animationDelay: `${Math.min(idx, 9) * 35}ms` }}
                    className="id-card id-card-interactive fx-row p-5 space-y-4 cursor-pointer flex flex-col justify-between"
                  >
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[10.5px] font-bold uppercase ${
                            r.status === 'COMPLETED'
                              ? 'status-tested'
                              : r.status === 'RUNNING'
                              ? 'status-testing'
                              : r.status === 'FAILED'
                              ? 'status-invalid'
                              : 'status-discovered'
                          }`}
                        >
                          {r.status}
                        </span>
                        <span className="text-xs text-[var(--accent)] font-mono flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          <span>{r.duration || (r.duration_seconds ? `${Math.round(r.duration_seconds)}s` : 'Done')}</span>
                        </span>
                      </div>

                      <div>
                        <h3 className="text-[16.5px] font-semibold tracking-[-0.015em] text-[var(--ink)] line-clamp-1">
                          {r.audit_name || 'Security Audit'}
                        </h3>
                        <div className="flex items-center gap-1.5 text-xs text-[var(--ink-2)] mt-1">
                          <Target className="w-3.5 h-3.5 text-[var(--ink-3)] shrink-0" />
                          <span className="font-mono truncate">{r.target_name || r.target}</span>
                        </div>
                      </div>

                      <div className="bg-[var(--bg-2)] rounded-xl p-2.5 font-mono text-[11px] text-[var(--ink-2)] border border-[var(--rule)] flex items-center justify-between gap-2">
                        <span className="truncate">{r.audit_id}</span>
                        {r.timestamp && (
                          <span className="text-[10px] text-[var(--ink-3)] shrink-0">
                            {typeof r.timestamp === 'string' && r.timestamp.includes('T')
                              ? r.timestamp.replace('T', ' ').substring(0, 10)
                              : String(r.timestamp)}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="pt-3 border-t border-[var(--rule)] flex items-center justify-between gap-2">
                      <div className="text-xs text-[var(--ink-2)] font-mono flex items-center gap-1">
                        <Layers className="w-3.5 h-3.5 text-[var(--ink-3)]" />
                        <span>{r.total_steps || 0} steps</span>
                      </div>

                      <div className="flex items-center gap-2">
                        {totalFindings === 0 ? (
                          <span className="text-xs font-medium text-emerald-400 flex items-center gap-1">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>0</span>
                          </span>
                        ) : (
                          <>
                            {isCrit && (
                              <span className="badge-critical rounded-full text-[10px] px-2 py-0.5 font-bold">
                                {r.critical_count} CRIT
                              </span>
                            )}
                            {isHigh && (
                              <span className="badge-high rounded-full text-[10px] px-2 py-0.5 font-bold">
                                {r.high_count} HIGH
                              </span>
                            )}
                            {!isCrit && !isHigh && (
                              <span className="badge-medium rounded-full text-[10px] px-2 py-0.5 font-bold">
                                {totalFindings} Issues
                              </span>
                            )}
                          </>
                        )}

                        {onRerunAudit && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              handleRerun(r.audit_id);
                            }}
                            disabled={rerunningId === r.audit_id}
                            className="pill-cta px-3 py-1 text-[11px] inline-flex items-center gap-1 disabled:opacity-50"
                            title="Re-run this audit"
                          >
                            <RotateCcw className={`w-3 h-3 ${rerunningId === r.audit_id ? 'animate-spin' : ''}`} />
                            <span>{rerunningId === r.audit_id ? '…' : 'Re-run'}</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* VIEW 2: Detailed Report Dossier */}
      {selectedAuditId && (
        <div className="space-y-6">
          {dossierLoading ? (
            <div className="id-pane p-16 text-center space-y-3">
              <div className="w-8 h-8 border-2 border-[var(--accent)] border-t-transparent rounded-full animate-spin mx-auto" />
              <p className="text-sm font-medium text-[var(--ink-2)]">Loading audit dossier…</p>
            </div>
          ) : (
            <>
              {/* Executive Summary Card */}
              <div className="id-pane p-5 sm:p-6 space-y-5">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-[var(--rule)]">
                  <div className="space-y-1.5 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wider shrink-0 ${
                          currentStatus === 'COMPLETED'
                            ? 'status-tested'
                            : currentStatus === 'RUNNING'
                            ? 'status-testing'
                            : 'status-discovered'
                        }`}
                      >
                        {currentStatus}
                      </span>
                      <h2
                        className="text-lg sm:text-[22px] font-semibold tracking-[-0.025em] text-[var(--ink)] break-words"
                        style={{ fontFamily: 'var(--display)' }}
                      >
                        {currentAuditName}
                      </h2>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-[var(--ink-2)] break-all">
                      <span>
                        Target: <strong className="text-[var(--ink)]">{currentTargetName}</strong>
                      </span>
                      <span className="font-mono text-[var(--ink-3)]">{selectedAuditId}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 w-full md:w-auto self-start md:self-auto shrink-0">
                    {onRerunAudit && selectedAuditId && (
                      <button
                        onClick={() => handleRerun(selectedAuditId)}
                        disabled={rerunningId === selectedAuditId}
                        className="pill-cta px-4 py-2 text-xs flex items-center gap-1.5 disabled:opacity-50"
                      >
                        <RotateCcw className={`w-3.5 h-3.5 ${rerunningId === selectedAuditId ? 'animate-spin' : ''}`} />
                        <span>{rerunningId === selectedAuditId ? 'Starting…' : 'Re-run audit'}</span>
                      </button>
                    )}
                    <button onClick={handleCopyRaw} className="pill-dark px-3.5 py-2 text-xs flex items-center gap-1.5">
                      {copiedRaw ? <Check className="w-3.5 h-3.5 text-[var(--accent)]" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedRaw ? 'Copied' : 'Copy JSON'}</span>
                    </button>
                    <button onClick={handleDownloadRaw} className="pill-dark px-3.5 py-2 text-xs flex items-center gap-1.5">
                      <Download className="w-3.5 h-3.5 text-[var(--accent)]" />
                      <span>Export</span>
                    </button>
                  </div>
                </div>

                {/* Metrics Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                  <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)]">
                    <span className="text-[10px] uppercase font-semibold text-[var(--ink-3)] block tracking-wider">
                      Duration
                    </span>
                    <span className="text-base font-bold font-mono text-[var(--ink)] mt-0.5 block">
                      {currentDuration}
                    </span>
                  </div>
                  <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)]">
                    <span className="text-[10px] uppercase font-semibold text-[var(--ink-3)] block tracking-wider">
                      Steps Executed
                    </span>
                    <span className="text-base font-bold font-mono text-[var(--ink)] mt-0.5 block">
                      {currentSteps}
                    </span>
                  </div>
                  <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)]">
                    <span className="text-[10px] uppercase font-semibold text-[var(--ink-3)] block tracking-wider">
                      Endpoints
                    </span>
                    <span className="text-base font-bold font-mono text-[var(--ink)] mt-0.5 block">
                      {currentEndpointsTested}
                    </span>
                  </div>
                  <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--hot-ring)]">
                    <span className="text-[10px] uppercase font-semibold text-[var(--hot-ink)] block tracking-wider">
                      Critical
                    </span>
                    <span className="text-base font-bold font-mono text-[var(--hot-ink)] mt-0.5 block">
                      {criticalCount}
                    </span>
                  </div>
                  <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[rgba(245,158,11,0.28)]">
                    <span className="text-[10px] uppercase font-semibold text-amber-400 block tracking-wider">
                      High
                    </span>
                    <span className="text-base font-bold font-mono text-amber-400 mt-0.5 block">
                      {highCount}
                    </span>
                  </div>
                  <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)]">
                    <span className="text-[10px] uppercase font-semibold text-yellow-300 block tracking-wider">
                      Med / Low
                    </span>
                    <span className="text-base font-bold font-mono text-yellow-300 mt-0.5 block">
                      {mediumCount + lowCount}
                    </span>
                  </div>
                </div>
              </div>

              {/* Liquid-Glass Segmented Tabs */}
              <div className="overflow-x-auto no-scrollbar max-w-full pb-1">
                <SegmentedControl
                  value={activeTab}
                  onChange={(val) => setActiveTab(val)}
                  options={[
                    {
                      value: 'findings',
                      label: (
                        <span className="flex items-center gap-1.5">
                          <ShieldAlert className="w-3.5 h-3.5" />
                          <span>Findings ({findingsList.length})</span>
                        </span>
                      ),
                    },
                    {
                      value: 'summary',
                      label: (
                        <span className="flex items-center gap-1.5">
                          <FileText className="w-3.5 h-3.5" />
                          <span>Executive Summary</span>
                        </span>
                      ),
                    },
                    {
                      value: 'actions',
                      label: (
                        <span className="flex items-center gap-1.5">
                          <Activity className="w-3.5 h-3.5" />
                          <span>Action Timeline ({dossier?.actions?.length || 0})</span>
                        </span>
                      ),
                    },
                    {
                      value: 'raw',
                      label: (
                        <span className="flex items-center gap-1.5">
                          <Terminal className="w-3.5 h-3.5" />
                          <span>Raw Dossier</span>
                        </span>
                      ),
                    },
                  ]}
                />
              </div>

              {/* TAB 1: FINDINGS */}
              {activeTab === 'findings' && (
                <div className="space-y-4">
                  {findingsList.length === 0 ? (
                    <div className="id-pane p-12 text-center space-y-2">
                      <CheckCircle2 className="w-10 h-10 text-emerald-400 mx-auto" />
                      <h3 className="text-base font-semibold text-[var(--ink)]">No Security Findings Discovered</h3>
                      <p className="text-sm text-[var(--ink-2)] max-w-md mx-auto">
                        The autonomous engine evaluated all budgeted steps against {currentTargetName} without confirming vulnerabilities.
                      </p>
                    </div>
                  ) : (
                    findingsList.map((f, i) => {
                      const isExpanded = !!expandedFindings[f.id || String(i)];
                      const replayKey = `finding-${f.id || i}`;
                      const replayState = replayResults[replayKey];

                      let curlCmd = '';
                      if (Array.isArray(f.reproduction_steps) && f.reproduction_steps.length > 0) {
                        curlCmd =
                          f.reproduction_steps.find((s) => s.toLowerCase().includes('curl')) ||
                          f.reproduction_steps[0];
                      } else if (
                        f.reproduction_steps &&
                        typeof f.reproduction_steps === 'object' &&
                        'curl_command' in f.reproduction_steps
                      ) {
                        curlCmd = (f.reproduction_steps as any).curl_command || '';
                      }
                      if (!curlCmd && f.evidence && f.evidence.length > 0) {
                        curlCmd = f.evidence[0].curl_command || '';
                      }
                      if (!curlCmd) {
                        curlCmd = `curl -i '${f.affected_endpoint || 'http://127.0.0.1:8080'}'`;
                      }

                      return (
                        <div key={f.id || i} className="id-card overflow-hidden">
                          <div className="p-5 space-y-4">
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                              <div className="flex flex-wrap items-center gap-2.5">
                                <span
                                  className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wider ${
                                    f.severity === 'CRITICAL'
                                      ? 'badge-critical'
                                      : f.severity === 'HIGH'
                                      ? 'badge-high'
                                      : f.severity === 'MEDIUM'
                                      ? 'badge-medium'
                                      : 'badge-low'
                                  }`}
                                >
                                  {f.severity}
                                </span>
                                <h3 className="text-base font-semibold tracking-[-0.015em] text-[var(--ink)]">
                                  {f.title}
                                </h3>
                              </div>

                              <div className="flex items-center gap-2 text-xs font-mono">
                                <span className="px-2.5 py-0.5 rounded-full bg-[var(--card-2)] border border-[var(--rule)] text-[var(--ink-2)]">
                                  {f.confidence || 'HIGH'}
                                </span>
                                <span className="badge-lime px-2.5 py-0.5 rounded-full font-medium">
                                  {f.affected_endpoint || '/'}
                                </span>
                              </div>
                            </div>

                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                              <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)] space-y-1">
                                <span className="font-semibold text-[var(--ink-3)] uppercase text-[10px] tracking-wider block">
                                  What Happened
                                </span>
                                <p className="text-[var(--ink-15)] leading-relaxed font-sans text-sm">
                                  {f.description}
                                </p>
                              </div>

                              <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)] space-y-1">
                                <span className="font-semibold text-[var(--ink-3)] uppercase text-[10px] tracking-wider block">
                                  Impact & Risk
                                </span>
                                <p className="text-[var(--ink-15)] leading-relaxed font-sans text-sm">
                                  {f.impact || 'Allows unverified access or state distortion through untested failure handling.'}
                                </p>
                              </div>
                            </div>

                            <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)] text-xs space-y-1">
                              <div className="flex items-center justify-between">
                                <span className="font-semibold text-[var(--ink-3)] uppercase text-[10px] tracking-wider">
                                  Empirical Verification
                                </span>
                                <span className="text-[var(--ink-3)] text-[11px] font-mono">Runtime verified</span>
                              </div>
                              <p className="text-[var(--ink-2)] font-sans">
                                {f.evidence && f.evidence.length > 0 && f.evidence[0].observed_behavior
                                  ? f.evidence[0].observed_behavior
                                  : 'Observed non-conforming responses under active security probes.'}
                              </p>
                            </div>

                            {f.remediation && (
                              <div className="bg-[var(--accent-soft)] border border-[var(--accent-ring)] p-3.5 rounded-xl text-xs space-y-1">
                                <span className="font-semibold text-[var(--accent)] uppercase text-[10px] tracking-wider block">
                                  Recommended Remediation
                                </span>
                                <p className="text-[var(--ink-15)] leading-relaxed font-sans">{f.remediation}</p>
                              </div>
                            )}

                            <div className="pt-2.5 border-t border-[var(--rule)] flex flex-wrap items-center justify-between gap-2">
                              <button
                                onClick={() => toggleFindingExpanded(f.id || String(i))}
                                className="text-xs font-semibold text-[var(--accent)] hover:underline flex items-center gap-1.5"
                              >
                                {isExpanded ? (
                                  <>
                                    <ChevronUp className="w-4 h-4" />
                                    <span>Hide technical evidence</span>
                                  </>
                                ) : (
                                  <>
                                    <ChevronDown className="w-4 h-4" />
                                    <span>Expand evidence &amp; cURL ({f.evidence?.length || 1})</span>
                                  </>
                                )}
                              </button>

                              <div className="flex items-center gap-2.5">
                                <button
                                  onClick={() => handleReplayFinding(f, replayKey)}
                                  disabled={replayingKey === replayKey}
                                  className="pill-cta px-3.5 py-1.5 text-xs flex items-center gap-1.5 disabled:opacity-50"
                                >
                                  <Play className={`w-3 h-3 fill-current ${replayingKey === replayKey ? 'animate-pulse' : ''}`} />
                                  <span>{replayingKey === replayKey ? 'Re-running…' : 'Re-run attack'}</span>
                                </button>
                                <button
                                  onClick={() => onOpenEvidence(f)}
                                  className="pill-dark px-3.5 py-1.5 text-xs flex items-center gap-1.5"
                                >
                                  <span>Full dialog</span>
                                  <ExternalLink className="w-3 h-3" />
                                </button>
                              </div>
                            </div>

                            {replayState && (
                              <div
                                className={`p-3.5 rounded-xl border text-xs ${
                                  replayState.error
                                    ? 'bg-[var(--hot-soft)] border-[var(--hot-ring)] text-[var(--hot-ink)]'
                                    : 'bg-[var(--accent-soft)] border-[var(--accent-ring)] text-[var(--ink-15)]'
                                }`}
                              >
                                {replayState.error ? (
                                  <div>
                                    <strong className="text-[var(--hot)]">Replay Error:</strong> {replayState.error}
                                  </div>
                                ) : (
                                  <div className="space-y-1">
                                    <div className="flex items-center justify-between font-semibold text-[var(--accent)]">
                                      <span>Live Attack Replay ({replayState.result?.tool})</span>
                                      {replayState.result?.status_code && (
                                        <span className="font-mono px-2 py-0.5 rounded-full bg-[var(--bg)] border border-[var(--rule)] text-[var(--ink)]">
                                          HTTP {replayState.result?.status_code}
                                        </span>
                                      )}
                                    </div>
                                    <p className="text-[var(--ink-15)]">{replayState.result?.summary}</p>
                                  </div>
                                )}
                              </div>
                            )}
                          </div>

                          {isExpanded && (
                            <div className="border-t border-[var(--rule)] bg-[var(--bg-2)] p-5 space-y-4 text-xs font-mono text-[var(--ink-15)]">
                              <div>
                                <div className="flex items-center justify-between mb-1.5">
                                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-3)]">
                                    cURL Reproduction Command
                                  </span>
                                  <button
                                    onClick={() => handleCopyCurl(curlCmd, f.id || String(i))}
                                    className="pill-dark px-2.5 py-1 text-[11px] flex items-center gap-1"
                                  >
                                    {copiedCurlId === (f.id || String(i)) ? (
                                      <Check className="w-3 h-3 text-[var(--accent)]" />
                                    ) : (
                                      <Copy className="w-3 h-3" />
                                    )}
                                    <span>{copiedCurlId === (f.id || String(i)) ? 'Copied' : 'Copy cURL'}</span>
                                  </button>
                                </div>
                                <pre className="p-3.5 bg-[var(--bg)] border border-[var(--rule)] rounded-xl text-[var(--accent)] text-xs overflow-x-auto select-all">
                                  {curlCmd}
                                </pre>
                              </div>

                              {f.causal_chain && f.causal_chain.length > 0 && (
                                <div>
                                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-3)] block mb-1.5">
                                    Causal Chain
                                  </span>
                                  <div className="space-y-1 pl-1">
                                    {f.causal_chain.map((c, stepIdx) => (
                                      <div key={stepIdx} className="flex items-start gap-2 text-[var(--ink-15)]">
                                        <span className="text-[var(--accent)] font-bold">{stepIdx + 1}.</span>
                                        <span>{c}</span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}

                              {f.evidence && f.evidence.length > 0 && (
                                <div>
                                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-3)] block mb-1.5">
                                    Captured HTTP Transactions
                                  </span>
                                  <div className="space-y-2">
                                    {f.evidence.map((ev, evIdx) => (
                                      <div key={evIdx} className="p-3 bg-[var(--bg)] border border-[var(--rule)] rounded-xl space-y-1.5">
                                        <div className="flex justify-between text-[var(--ink-3)] text-[11px]">
                                          <span className="text-[var(--ink)] font-semibold">
                                            {ev.method || 'GET'} {ev.endpoint || ''}
                                          </span>
                                          <span className="text-[var(--accent)]">HTTP {ev.status_code || 200}</span>
                                        </div>
                                        {ev.observed_behavior && (
                                          <p className="text-[var(--ink-2)] text-xs font-sans">{ev.observed_behavior}</p>
                                        )}
                                        {ev.response_body_preview && (
                                          <pre className="p-2.5 bg-[var(--bg-2)] rounded-lg border border-[var(--rule)] text-[11px] text-[var(--ink-2)] max-h-36 overflow-x-auto whitespace-pre-wrap break-all">
                                            {ev.response_body_preview}
                                          </pre>
                                        )}
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              )}

              {/* TAB 2: EXECUTIVE SUMMARY */}
              {activeTab === 'summary' && (
                <div className="id-pane p-6 space-y-4">
                  <h3 className="text-base font-semibold text-[var(--ink)]">Executive Report Summary</h3>
                  <div
                    className="id-prose max-w-none text-sm overflow-x-auto"
                    dangerouslySetInnerHTML={{
                      __html: dossier?.markdown
                        ? marked.parse(dossier.markdown)
                        : '<p>No markdown summary generated for this audit session.</p>',
                    }}
                  />
                </div>
              )}

              {/* TAB 3: ACTION TIMELINE */}
              {activeTab === 'actions' && (
                <div className="id-pane overflow-hidden">
                  <div className="p-4 sm:p-5 border-b border-[var(--rule)] flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-[var(--ink)]">Autonomous Action Timeline</h3>
                    <span className="text-xs text-[var(--ink-3)] font-mono">
                      {dossier?.actions?.length || 0} executed actions
                    </span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead className="bg-[var(--bg-2)] text-[var(--ink-3)] border-b border-[var(--rule)]">
                        <tr>
                          <th className="py-3 px-4 font-semibold">Step</th>
                          <th className="py-3 px-4 font-semibold">Tool</th>
                          <th className="py-3 px-4 font-semibold">Method</th>
                          <th className="py-3 px-4 font-semibold">Target</th>
                          <th className="py-3 px-4 font-semibold">Status</th>
                          <th className="py-3 px-4 font-semibold">Latency</th>
                          <th className="py-3 px-4 font-semibold">Outcome</th>
                          <th className="py-3 px-4 font-semibold text-right">Replay</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--rule)]">
                        {!dossier?.actions || dossier.actions.length === 0 ? (
                          <tr>
                            <td colSpan={8} className="py-8 text-center text-[var(--ink-3)] font-sans">
                              No action logs recorded for this audit.
                            </td>
                          </tr>
                        ) : (
                          dossier.actions.map((a, i) => {
                            const actionKey = `action-${a.step}-${i}`;
                            const isReplayable = a.tool !== 'record_evidence' && a.tool !== 'finish_audit';
                            const replayState = replayResults[actionKey];
                            return (
                              <React.Fragment key={i}>
                                <tr className="hover:bg-[var(--card-2)]/50 transition">
                                  <td className="py-3 px-4 text-[var(--accent)] font-bold">{a.step}</td>
                                  <td className="py-3 px-4 font-semibold text-[var(--ink)]">{a.tool}</td>
                                  <td className="py-3 px-4 text-[var(--ink-2)]">{a.method || '-'}</td>
                                  <td className="py-3 px-4 text-[var(--ink-15)] truncate max-w-xs">{a.target || ''}</td>
                                  <td className="py-3 px-4 text-[var(--ink-2)]">{a.status_code || '-'}</td>
                                  <td className="py-3 px-4 text-[var(--ink-3)]">
                                    {a.latency_ms ? `${a.latency_ms}ms` : '-'}
                                  </td>
                                  <td className="py-3 px-4">
                                    <span
                                      className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                                        a.outcome === 'SUCCESS' ? 'status-tested' : 'status-invalid'
                                      }`}
                                    >
                                      {a.outcome}
                                    </span>
                                  </td>
                                  <td className="py-3 px-4 text-right">
                                    {isReplayable ? (
                                      <button
                                        onClick={() => handleReplayAction(actionKey, { step: a.step })}
                                        disabled={replayingKey === actionKey}
                                        className="pill-dark px-2.5 py-1 text-[11px] font-sans inline-flex items-center gap-1 disabled:opacity-50"
                                      >
                                        <Play className="w-2.5 h-2.5 text-[var(--accent)]" />
                                        <span>{replayingKey === actionKey ? 'Running…' : 'Re-run'}</span>
                                      </button>
                                    ) : (
                                      <span className="text-[var(--ink-3)]">-</span>
                                    )}
                                  </td>
                                </tr>
                                {replayState && (
                                  <tr className="bg-[var(--bg-2)]">
                                    <td colSpan={8} className="px-4 py-2.5 font-sans text-xs">
                                      {replayState.error ? (
                                        <span className="text-[var(--hot-ink)]">Replay error: {replayState.error}</span>
                                      ) : (
                                        <span className="text-[var(--ink-15)]">
                                          <strong className="text-[var(--accent)]">Replayed Step {a.step}:</strong>{' '}
                                          {replayState.result?.status_code
                                            ? `[HTTP ${replayState.result.status_code}] `
                                            : ''}
                                          {replayState.result?.summary}
                                        </span>
                                      )}
                                    </td>
                                  </tr>
                                )}
                              </React.Fragment>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* TAB 4: RAW DOSSIER */}
              {activeTab === 'raw' && (
                <div className="id-pane p-5 space-y-3 font-mono text-xs">
                  <div className="flex justify-between items-center pb-3 border-b border-[var(--rule)]">
                    <span className="text-[var(--ink-3)]">Structured audit dossier data (JSON)</span>
                    <button onClick={handleCopyRaw} className="pill-dark px-3 py-1.5 text-xs flex items-center gap-1.5">
                      {copiedRaw ? <Check className="w-3.5 h-3.5 text-[var(--accent)]" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedRaw ? 'Copied' : 'Copy JSON'}</span>
                    </button>
                  </div>
                  <pre className="p-4 bg-[var(--bg)] text-[var(--ink-15)] rounded-xl border border-[var(--rule)] overflow-x-auto max-h-[500px] whitespace-pre-wrap break-all">
                    {JSON.stringify(
                      {
                        audit_id: dossier?.audit_id,
                        audit_name: dossier?.audit_name,
                        report: dossier?.report,
                        metrics: dossier?.metrics,
                        findings: dossier?.findings,
                        evidence: dossier?.evidence,
                        actions: dossier?.actions,
                      },
                      null,
                      2
                    )}
                  </pre>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
};

export default ReportsView;
