import React, { useEffect, useState } from 'react';
import {
  Activity,
  ShieldAlert,
  PlusCircle,
  ArrowRight,
  RefreshCw,
  Clock,
  RotateCcw,
  Search,
  Globe,
  CheckCircle2,
  Layers,
  ExternalLink,
} from 'lucide-react';
import { GlobalStats, ReportSummary, ReportDossier } from '../types/audit';
import { fetchGlobalStats, fetchReportsList, fetchReportDetails } from '../services/api';
import { RadarLogo } from './Header';
import { SegmentedControl } from './SegmentedControl';

interface DashboardViewProps {
  onStartNewAudit: () => void;
  onViewReport: (auditId: string) => void;
  onRerunAudit: (auditId: string) => Promise<void>;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  onStartNewAudit,
  onViewReport,
  onRerunAudit,
}) => {
  const [stats, setStats] = useState<GlobalStats>({
    active_audits: 0,
    total_audits: 0,
    total_findings: 0,
    critical_findings: 0,
    unique_projects_tested: 0,
  });
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [rerunningId, setRerunningId] = useState<string | null>(null);
  const [filterTab, setFilterTab] = useState<'all' | 'completed' | 'vulnerable'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDossier, setSelectedDossier] = useState<ReportDossier | null>(null);
  const [dossierLoading, setDossierLoading] = useState(false);

  const loadData = async () => {
    setLoading(true);
    try {
      const [statsData, reportsData] = await Promise.all([
        fetchGlobalStats().catch(() => ({
          active_audits: 0,
          total_audits: 0,
          total_findings: 0,
          critical_findings: 0,
          unique_projects_tested: 0,
        })),
        fetchReportsList().catch(() => []),
      ]);
      setStats(statsData);
      setReports(reportsData);
      if (reportsData.length > 0 && !selectedId) {
        handleSelectAudit(reportsData[0].audit_id);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectAudit = async (auditId: string) => {
    setSelectedId(auditId);
    setDossierLoading(true);
    try {
      const d = await fetchReportDetails(auditId);
      setSelectedDossier(d);
    } catch {
      setSelectedDossier(null);
    } finally {
      setDossierLoading(false);
    }
  };

  const handleRerun = async (auditId: string) => {
    setRerunningId(auditId);
    try {
      await onRerunAudit(auditId);
    } catch (err: any) {
      alert(err.message || 'Failed to re-run audit');
      setRerunningId(null);
    }
  };

  const formatTimeAgo = (val: string | number) => {
    if (!val) return 'recent';
    try {
      const dt = typeof val === 'number' ? new Date(val * 1000) : new Date(val);
      const diffMs = Date.now() - dt.getTime();
      const mins = Math.max(0, Math.floor(diffMs / 60000));
      if (mins < 60) return `${mins || 1}m`;
      const hrs = Math.floor(mins / 60);
      if (hrs < 24) return `${hrs}h`;
      const days = Math.floor(hrs / 24);
      return `${days}d`;
    } catch {
      return 'recent';
    }
  };

  const completedCount = reports.filter((r) => r.status === 'COMPLETED').length;
  const vulnerableCount = reports.filter((r) => (r.findings_count || 0) > 0).length;

  const filteredReports = reports.filter((r) => {
    if (filterTab === 'completed' && r.status !== 'COMPLETED') return false;
    if (filterTab === 'vulnerable' && (r.findings_count || 0) === 0) return false;
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      (r.audit_name && r.audit_name.toLowerCase().includes(q)) ||
      (r.target && r.target.toLowerCase().includes(q)) ||
      (r.target_name && r.target_name.toLowerCase().includes(q)) ||
      (r.audit_id && r.audit_id.toLowerCase().includes(q))
    );
  });

  const selectedSummary = reports.find((r) => r.audit_id === selectedId) || null;
  const previewFindings = selectedDossier?.findings || [];

  return (
    <div className="space-y-6">
      {/* Hero Header */}
      <section className="pt-1 pb-1">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="space-y-2.5">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[var(--card)] border border-[var(--rule)] text-[11.5px] text-[var(--ink-2)]">
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent)] live-beat" />
              <span>Autonomous attack-first engine</span>
              <span className="text-[var(--ink-3)]">·</span>
              <span className="font-mono text-[var(--accent)]">{stats.total_audits} audits</span>
            </div>
            <h1
              className="text-[clamp(28px,3.6vw,44px)] font-medium leading-[1.06] tracking-[-0.035em] text-[var(--ink)]"
              style={{ fontFamily: 'var(--display)' }}
            >
              Autonomous security &amp; resilience audits
            </h1>
            <p className="text-[15.5px] leading-[1.55] text-[var(--ink-2)] max-w-[58ch]">
              Hypothesis-driven probing against live endpoints and isolated sandboxes, confirming every finding with reproducible proof.
            </p>
          </div>

          <button
            onClick={onStartNewAudit}
            className="pill-cta px-5 py-2.5 text-[13.5px] inline-flex items-center justify-center gap-2 w-full sm:w-auto md:self-auto shrink-0"
          >
            <PlusCircle className="w-4 h-4 stroke-[2.3]" />
            <span>Configure new audit</span>
          </button>
        </div>
      </section>

      {/* Inline Filter & Telemetry Control Bar (non-sticky so feed glides directly under the Liquid Glass navbar) */}
      <div className="id-pane p-3 sm:px-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          {/* Segmented Pill Tabs + Search */}
          <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 flex-1 min-w-0">
            <div className="max-w-full overflow-x-auto no-scrollbar self-start">
              <SegmentedControl
                value={filterTab}
                onChange={(val) => setFilterTab(val)}
                className="shrink-0"
                options={[
                  {
                    value: 'all',
                    label: (
                      <>
                        All <span className="font-mono text-[11px] opacity-70 ml-1">{reports.length}</span>
                      </>
                    ),
                  },
                  {
                    value: 'completed',
                    label: (
                      <>
                        Completed <span className="font-mono text-[11px] opacity-70 ml-1">{completedCount}</span>
                      </>
                    ),
                  },
                  {
                    value: 'vulnerable',
                    label: (
                      <>
                        Vulnerable <span className="font-mono text-[11px] opacity-70 ml-1">{vulnerableCount}</span>
                      </>
                    ),
                  },
                ]}
              />
            </div>

            <div className="relative flex-1 min-w-0">
              <Search className="w-4 h-4 text-[var(--ink-3)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="audit name, target url, or audit id…"
                className="id-input w-full rounded-full pl-10 pr-4 py-2 text-[13.5px]"
              />
            </div>
          </div>

          {/* Compact Telemetry Pills */}
          <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 w-full lg:w-auto shrink-0">
            <div className="px-3 py-1.5 rounded-full bg-[var(--card)] border border-[var(--rule)] text-[12px] flex items-center justify-center sm:justify-start gap-1.5">
              <Activity className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" />
              <span className="text-[var(--ink-3)]">Active</span>
              <span className="font-mono font-semibold text-[var(--ink)]">{stats.active_audits}</span>
            </div>
            <div className="px-3 py-1.5 rounded-full bg-[var(--card)] border border-[var(--rule)] text-[12px] flex items-center justify-center sm:justify-start gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-[var(--hot-ink)] shrink-0" />
              <span className="text-[var(--ink-3)]">Findings</span>
              <span className="font-mono font-semibold text-[var(--ink)]">{stats.total_findings}</span>
            </div>
            <div className="px-3 py-1.5 rounded-full bg-[var(--card)] border border-[var(--rule)] text-[12px] flex items-center justify-center sm:justify-start gap-1.5">
              <span className="text-[var(--ink-3)]">Critical</span>
              <span className="font-mono font-semibold text-[var(--hot-ink)]">{stats.critical_findings}</span>
            </div>
            <button
              onClick={loadData}
              disabled={loading}
              className="pill-dark px-3 py-1.5 text-[12px] flex items-center justify-center gap-1.5"
              title="Refresh audits"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>
        </div>
      </div>

      {/* Main 2-Column Split Board */}
      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] gap-6 items-start">
        {/* Left Column: Audits Feed */}
        <div className="space-y-3">
          <div className="flex items-center justify-between px-1">
            <span className="font-mono text-[12.5px] text-[var(--ink-3)]">
              {filteredReports.length} {filteredReports.length === 1 ? 'audit' : 'audits'}
            </span>
            <span className="font-mono text-[12px] text-[var(--ink-3)]">
              {stats.unique_projects_tested} unique targets
            </span>
          </div>

          {loading ? (
            <div className="space-y-3">
              {[1, 2, 3].map((i) => (
                <div key={i} className="id-card p-5 space-y-3 animate-pulse">
                  <div className="flex items-center gap-3">
                    <div className="w-12 h-12 rounded-[10px] bg-[var(--card-2)]" />
                    <div className="space-y-2 flex-1">
                      <div className="h-3 bg-[var(--card-2)] rounded w-1/4" />
                      <div className="h-4 bg-[var(--card-2)] rounded w-2/3" />
                    </div>
                  </div>
                </div>
              ))}
            </div>
          ) : filteredReports.length === 0 ? (
            <div className="id-pane p-12 text-center space-y-3 fx-in">
              <div className="w-11 h-11 rounded-2xl id-plate flex items-center justify-center mx-auto">
                <RadarLogo size={22} />
              </div>
              <p className="text-base font-semibold text-[var(--ink)]">No audits match your filter</p>
              <p className="text-sm text-[var(--ink-2)] max-w-sm mx-auto">
                {searchQuery || filterTab !== 'all'
                  ? 'Clear your search or switch filter tabs to view all security evaluations.'
                  : 'Launch your first autonomous audit to test an API or project directory.'}
              </p>
              <button
                onClick={onStartNewAudit}
                className="pill-cta px-4 py-2 text-xs inline-flex items-center gap-1.5 mt-2"
              >
                <PlusCircle className="w-3.5 h-3.5" />
                <span>Start new audit</span>
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              {filteredReports.map((rep, idx) => {
                const isSelected = selectedId === rep.audit_id;
                const auditTitle = rep.audit_name || rep.target_name || rep.audit_id;
                const targetDisplay = rep.target || rep.target_name || 'Target Application';

                return (
                  <div
                    key={rep.audit_id}
                    aria-current={isSelected ? 'true' : undefined}
                    onClick={() => {
                      handleSelectAudit(rep.audit_id);
                      if (typeof window !== 'undefined' && window.innerWidth < 1024) {
                        onViewReport(rep.audit_id);
                      }
                    }}
                    style={{ animationDelay: `${Math.min(idx, 8) * 40}ms` }}
                    className="id-card id-card-interactive fx-row p-4 sm:p-5 cursor-pointer space-y-3.5"
                  >
                    <div className="flex items-start gap-3.5">
                      {/* 52x52 Plate */}
                      <div className="w-11 h-11 sm:w-[52px] sm:h-[52px] id-plate flex items-center justify-center shrink-0">
                        <Globe className="w-5 h-5 text-[var(--accent)]" />
                      </div>

                      <div className="flex-1 min-w-0">
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="text-[13px] font-medium text-[var(--ink-15)] truncate">
                              {rep.target_name || 'Live Target'}
                            </div>
                            <h2 className="text-[16.5px] sm:text-[17px] font-semibold leading-[1.3] tracking-[-0.015em] text-[var(--ink)] break-words">
                              {auditTitle}
                            </h2>
                          </div>
                          <span className="font-mono text-[12px] font-medium text-[var(--accent)] shrink-0 pt-0.5">
                            {formatTimeAgo(rep.timestamp)}
                          </span>
                        </div>

                        <div className="text-[12.5px] text-[var(--ink-2)] font-mono truncate mt-1">
                          {targetDisplay}
                        </div>
                      </div>
                    </div>

                    {/* Metadata Pills */}
                    <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
                      <span
                        className={`px-2.5 py-0.5 rounded-full font-medium ${
                          rep.status === 'COMPLETED'
                            ? 'status-tested'
                            : rep.status === 'RUNNING' || rep.status === 'SANDBOXING'
                            ? 'status-testing'
                            : rep.status === 'FAILED'
                            ? 'status-invalid'
                            : 'status-discovered'
                        }`}
                      >
                        {rep.status}
                      </span>
                      <span className="px-2.5 py-0.5 rounded-full bg-[var(--card-2)] border border-[var(--rule)] text-[var(--ink-15)] font-mono">
                        {rep.total_steps || 0} steps
                      </span>
                      {rep.duration && (
                        <span className="px-2.5 py-0.5 rounded-full bg-[var(--card-2)] border border-[var(--rule)] text-[var(--ink-2)] font-mono flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          {rep.duration}
                        </span>
                      )}
                      {rep.critical_count > 0 && (
                        <span className="badge-critical px-2.5 py-0.5 rounded-full font-semibold">
                          {rep.critical_count} Critical
                        </span>
                      )}
                      {rep.high_count > 0 && (
                        <span className="badge-high px-2.5 py-0.5 rounded-full font-semibold">
                          {rep.high_count} High
                        </span>
                      )}
                      {rep.findings_count === 0 ? (
                        <span className="px-2.5 py-0.5 rounded-full bg-[var(--card-2)] border border-[var(--rule)] text-[var(--ink-3)] flex items-center gap-1">
                          <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                          0 issues
                        </span>
                      ) : (
                        rep.critical_count === 0 &&
                        rep.high_count === 0 && (
                          <span className="badge-medium px-2.5 py-0.5 rounded-full font-semibold">
                            {rep.findings_count} findings
                          </span>
                        )
                      )}
                    </div>

                    {/* Footer Action Pills */}
                    <div className="pt-2 border-t border-[var(--rule)] flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-[var(--ink-3)] truncate max-w-[160px] sm:max-w-none">
                        {rep.audit_id}
                      </span>
                      <div className="flex items-center gap-2 shrink-0 ml-auto">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onViewReport(rep.audit_id);
                          }}
                          className="pill-dark px-3.5 py-1.5 text-[12px] inline-flex items-center gap-1.5"
                        >
                          <span>Report</span>
                          <ArrowRight className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleRerun(rep.audit_id);
                          }}
                          disabled={rerunningId === rep.audit_id}
                          className="pill-cta px-4 py-1.5 text-[12px] inline-flex items-center gap-1.5 disabled:opacity-50"
                        >
                          <RotateCcw className={`w-3 h-3 ${rerunningId === rep.audit_id ? 'animate-spin' : ''}`} />
                          <span>{rerunningId === rep.audit_id ? 'Starting…' : 'Re-run'}</span>
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Column: Sticky Split-Pane Preview */}
        <aside className="hidden lg:block sticky top-[86px]">
          <div className="id-pane overflow-hidden flex flex-col max-h-[calc(100vh-106px)]">
            {!selectedSummary ? (
              <div className="p-12 text-center space-y-3">
                <div className="w-12 h-12 rounded-full border border-[var(--rule)] flex items-center justify-center mx-auto">
                  <RadarLogo size={24} />
                </div>
                <h3 className="text-[18px] font-semibold tracking-[-0.02em] text-[var(--ink)]">
                  Pick an audit.
                </h3>
                <p className="text-[13.5px] text-[var(--ink-3)] max-w-xs mx-auto">
                  Inspect findings, empirical evidence, and one-click re-run controls.
                </p>
              </div>
            ) : (
              <>
                <div className="p-6 overflow-y-auto space-y-5 flex-1">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-start gap-3.5 min-w-0">
                      <div className="w-14 h-14 id-plate flex items-center justify-center shrink-0">
                        <Globe className="w-6 h-6 text-[var(--accent)]" />
                      </div>
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium text-[var(--ink-2)] truncate">
                          {selectedSummary.target_name || 'Target Application'}
                        </div>
                        <h3 className="text-[22px] font-semibold leading-[1.18] tracking-[-0.03em] text-[var(--ink)] break-words mt-0.5">
                          {selectedSummary.audit_name || selectedSummary.audit_id}
                        </h3>
                      </div>
                    </div>
                    <button
                      onClick={() => onViewReport(selectedSummary.audit_id)}
                      className="pill-dark w-9 h-9 flex items-center justify-center shrink-0"
                      title="Open full report"
                    >
                      <ExternalLink className="w-4 h-4" />
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-[12px] font-mono">
                    <span className="px-2.5 py-1 rounded-full bg-[var(--card-2)] border border-[var(--rule)] text-[var(--ink-15)]">
                      {selectedSummary.target}
                    </span>
                    <span className="px-2.5 py-1 rounded-full bg-[var(--card-2)] border border-[var(--rule)] text-[var(--ink-2)] flex items-center gap-1">
                      <Layers className="w-3 h-3" />
                      {selectedSummary.total_steps} steps
                    </span>
                    <span className="px-2.5 py-1 rounded-full bg-[var(--card-2)] border border-[var(--rule)] text-[var(--accent)]">
                      {selectedSummary.duration || 'Done'}
                    </span>
                  </div>

                  {/* Quick Severity Matrix */}
                  <div className="grid grid-cols-4 gap-2">
                    <div className="p-3 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)]">
                      <div className="text-[10px] uppercase tracking-wider text-[var(--ink-3)] font-semibold">Total</div>
                      <div className="text-lg font-bold font-mono text-[var(--ink)] mt-0.5">
                        {selectedSummary.findings_count}
                      </div>
                    </div>
                    <div className="p-3 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)]">
                      <div className="text-[10px] uppercase tracking-wider text-[var(--hot-ink)] font-semibold">Crit</div>
                      <div className="text-lg font-bold font-mono text-[var(--hot-ink)] mt-0.5">
                        {selectedSummary.critical_count}
                      </div>
                    </div>
                    <div className="p-3 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)]">
                      <div className="text-[10px] uppercase tracking-wider text-amber-400 font-semibold">High</div>
                      <div className="text-lg font-bold font-mono text-amber-400 mt-0.5">
                        {selectedSummary.high_count}
                      </div>
                    </div>
                    <div className="p-3 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)]">
                      <div className="text-[10px] uppercase tracking-wider text-yellow-300 font-semibold">Med</div>
                      <div className="text-lg font-bold font-mono text-yellow-300 mt-0.5">
                        {selectedSummary.medium_count || 0}
                      </div>
                    </div>
                  </div>

                  {/* Findings Preview */}
                  <div className="space-y-2.5">
                    <div className="text-[12px] font-semibold uppercase tracking-wider text-[var(--ink-3)]">
                      Verified Findings Preview
                    </div>
                    {dossierLoading ? (
                      <div className="space-y-2">
                        {[1, 2].map((n) => (
                          <div key={n} className="h-14 rounded-xl bg-[var(--bg-2)] animate-pulse" />
                        ))}
                      </div>
                    ) : previewFindings.length === 0 ? (
                      <div className="p-4 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)] text-[13px] text-[var(--ink-3)]">
                        No confirmed vulnerabilities recorded for this run.
                      </div>
                    ) : (
                      <div className="space-y-2">
                        {previewFindings.slice(0, 4).map((f, idx) => (
                          <div
                            key={f.id || idx}
                            className="p-3 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)] space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-[13px] font-medium text-[var(--ink)] truncate">
                                {f.title}
                              </span>
                              <span
                                className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase shrink-0 ${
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
                            </div>
                            {f.affected_endpoint && (
                              <div className="font-mono text-[11px] text-[var(--accent)] truncate">
                                {f.affected_endpoint}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                {/* Sticky Frosted Bottom CTA Bar (.p-cta) */}
                <div className="p-4 border-t border-[var(--lg-edge)] lg-panel flex items-center gap-2.5">
                  <button
                    onClick={() => onViewReport(selectedSummary.audit_id)}
                    className="pill-dark px-4 py-2.5 text-[13px] flex items-center justify-center gap-1.5"
                  >
                    <span>Open full report</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    onClick={() => handleRerun(selectedSummary.audit_id)}
                    disabled={rerunningId === selectedSummary.audit_id}
                    className="pill-cta flex-1 px-4 py-2.5 text-[13px] flex items-center justify-center gap-2 disabled:opacity-50"
                  >
                    <RotateCcw className={`w-3.5 h-3.5 ${rerunningId === selectedSummary.audit_id ? 'animate-spin' : ''}`} />
                    <span>{rerunningId === selectedSummary.audit_id ? 'Starting audit…' : 'Re-run audit'}</span>
                  </button>
                </div>
              </>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
};

export default DashboardView;
