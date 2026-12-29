import React, { useEffect, useState, useRef, useCallback } from 'react';
import {
  ShieldCheck,
  Square,
  Lightbulb,
  ExternalLink,
  Layers,
  AlertCircle,
  Loader2,
  RotateCcw,
} from 'lucide-react';
import {
  AuditConfig,
  AuditEvent,
  EndpointSurface,
  AuditActivity,
  Finding,
} from '../types/audit';
import {
  fetchAuditSurface,
  fetchAuditActivity,
  fetchAuditFindings,
  fetchAuditConfig,
  getOrCreateUserId,
  stopAudit,
} from '../services/api';
import { RadarLogo } from './Header';
import { SegmentedControl } from './SegmentedControl';

interface ActiveAuditViewProps {
  auditId: string;
  onOpenEvidence: (finding: Finding) => void;
  onRerunAudit?: (auditId: string) => Promise<void>;
}

export const ActiveAuditView: React.FC<ActiveAuditViewProps> = ({
  auditId,
  onOpenEvidence,
  onRerunAudit,
}) => {
  const [config, setConfig] = useState<AuditConfig | null>(null);
  const [status, setStatus] = useState<string>('INITIALIZING');
  const [currentStep, setCurrentStep] = useState<number>(0);
  const [maxSteps, setMaxSteps] = useState<number>(25);
  const [phase, setPhase] = useState<string>('INITIALIZING');
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [surface, setSurface] = useState<EndpointSurface[]>([]);
  const [surfaceFilter, setSurfaceFilter] = useState<string>('all');
  const [activity, setActivity] = useState<AuditActivity | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [stopping, setStopping] = useState<boolean>(false);
  const [rerunning, setRerunning] = useState<boolean>(false);
  const [sandboxStage, setSandboxStage] = useState<string>('Preparing isolated environment...');
  const [sandboxProgressPct, setSandboxProgressPct] = useState<number>(10);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const eventsContainerRef = useRef<HTMLDivElement>(null);
  const refreshingRef = useRef<boolean>(false);

  const refreshState = useCallback(async () => {
    if (refreshingRef.current) return;
    refreshingRef.current = true;
    try {
      const [surfData, actData, findData] = await Promise.all([
        fetchAuditSurface(auditId).catch(() => ({ endpoints: [] })),
        fetchAuditActivity(auditId).catch(() => null),
        fetchAuditFindings(auditId).catch(() => ({ findings: [] })),
      ]);
      setSurface(surfData.endpoints || []);
      if (actData) {
        setActivity(actData);
        if (actData.step) setCurrentStep(actData.step);
        if (actData.max_steps) setMaxSteps(actData.max_steps);
        if (actData.phase) setPhase(actData.phase);
      }
      setFindings(findData.findings || []);
    } catch (err) {
      console.error('Error refreshing audit state:', err);
    } finally {
      refreshingRef.current = false;
    }
  }, [auditId]);

  useEffect(() => {
    setConfig(null);
    setStatus('INITIALIZING');
    setCurrentStep(0);
    setPhase('INITIALIZING');
    setEvents([]);
    setSurface([]);
    setActivity(null);
    setFindings([]);
    setStopping(false);
    setRerunning(false);
    setErrorMessage(null);
    setSandboxProgressPct(10);

    fetchAuditConfig(auditId)
      .then((cfg: AuditConfig) => {
        if (cfg) {
          setConfig(cfg);
          setMaxSteps(cfg.selected_steps || cfg.max_steps || 25);
          setStatus(cfg.status);
          if (cfg.phase) setPhase(cfg.phase);
        }
      })
      .catch((err) => {
        console.error('Failed to load initial audit config:', err);
        setErrorMessage(err.message || 'Access denied or audit not found');
      });

    refreshState();

    const uid = getOrCreateUserId();
    const es = new EventSource(`/api/audits/${auditId}/events?user_id=${encodeURIComponent(uid)}`);

    es.onmessage = (e) => {
      try {
        const ev: AuditEvent = JSON.parse(e.data);
        setEvents((prev) => [...prev, ev]);

        if (ev.event_type === 'AUDIT_STARTED') {
          setStatus('INITIALIZING');
        } else if (ev.event_type === 'STATUS_CHANGED') {
          if (ev.data.status) setStatus(ev.data.status);
          if (ev.data.status === 'RUNNING') setPhase('RECON');
          if (ev.data.error) setErrorMessage(ev.data.error);
        } else if (ev.event_type === 'SANDBOX_PROGRESS') {
          if (ev.data.detail || ev.summary) {
            setSandboxStage(ev.data.detail || ev.summary);
          }
          if (ev.data.progress_pct !== undefined) {
            setSandboxProgressPct(ev.data.progress_pct);
          }
        } else if (ev.event_type === 'SANDBOX_STARTED') {
          setSandboxStage('Sandbox ready. Target active.');
          setSandboxProgressPct(100);
        } else if (ev.event_type === 'PHASE_CHANGED') {
          setPhase(ev.data.to_phase || phase);
        } else if (ev.event_type === 'STEP_COMPLETED') {
          setCurrentStep(ev.data.step || currentStep);
          if (ev.data.max_steps) setMaxSteps(ev.data.max_steps);
          refreshState();
        } else if (ev.event_type === 'ENDPOINT_DISCOVERED' || ev.event_type === 'FINDING_CONFIRMED') {
          refreshState();
        } else if (ev.event_type === 'AUDIT_COMPLETED') {
          setStatus('COMPLETED');
          refreshState();
        } else if (ev.event_type === 'AUDIT_STOPPED') {
          setStatus('STOPPED');
          setStopping(false);
          refreshState();
        } else if (ev.event_type === 'AUDIT_FAILED') {
          setStatus('FAILED');
          setErrorMessage(ev.data.error || ev.summary || 'Audit execution failed');
        }
      } catch (err) {
        console.error('Error parsing SSE event:', err);
      }
    };

    es.onerror = () => {};

    return () => {
      es.close();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [auditId]);

  useEffect(() => {
    if (eventsContainerRef.current) {
      eventsContainerRef.current.scrollTop = eventsContainerRef.current.scrollHeight;
    }
  }, [events.length]);

  const handleStop = async () => {
    if (!window.confirm('Stop this audit? Evidence collected so far will be saved.')) {
      return;
    }
    setStopping(true);
    try {
      await stopAudit(auditId);
    } catch (err: any) {
      alert('Error requesting audit stop: ' + (err.message || 'Unknown error'));
      setStopping(false);
    }
  };

  const progressPct = Math.min(100, Math.round((currentStep / Math.max(1, maxSteps)) * 100));
  const filteredSurface = surface.filter((ep) => (surfaceFilter === 'all' ? true : ep.status === surfaceFilter));

  const auditTitle = config?.audit_name || 'Autonomous Security Audit';
  const targetName = config?.target_name || config?.project_name || 'Target Application';
  const isSandboxing = status === 'INITIALIZING' || status === 'SANDBOXING';
  const isRunning = status === 'RUNNING' || isSandboxing;

  return (
    <div className="space-y-5 w-full max-w-full fx-in">
      {/* Top Cockpit Header */}
      <div className="id-pane p-5 sm:p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-start gap-3.5 min-w-0 flex-1">
          <div className="w-12 h-12 id-plate flex items-center justify-center shrink-0">
            <RadarLogo size={26} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--ink-3)] mb-1">
              <span className="font-semibold uppercase tracking-wider text-[var(--accent)]">Live Monitor</span>
              <span>·</span>
              <span className="font-mono text-[var(--ink-2)] break-all">{auditId}</span>
            </div>
            <h1
              className="text-lg sm:text-[22px] font-semibold tracking-[-0.025em] text-[var(--ink)] break-words"
              style={{ fontFamily: 'var(--display)' }}
            >
              {auditTitle}
            </h1>
            <p className="text-xs text-[var(--ink-2)] mt-1 break-all">
              Target: <strong className="text-[var(--ink)] font-medium">{targetName}</strong>
              {config?.target_url && (
                <span className="ml-2 font-mono text-[var(--ink-3)] break-all">({config.target_url})</span>
              )}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 self-start md:self-auto shrink-0">
          <div
            className={`px-3 py-1.5 rounded-full text-xs font-semibold flex items-center gap-2 ${
              status === 'RUNNING'
                ? 'status-testing'
                : isSandboxing
                ? 'badge-medium'
                : status === 'COMPLETED'
                ? 'status-tested'
                : status === 'FAILED'
                ? 'status-invalid'
                : 'status-discovered'
            }`}
          >
            {isRunning && <span className="w-2 h-2 rounded-full bg-[var(--live)] live-beat shrink-0" />}
            <span>{status}</span>
          </div>

          {status === 'RUNNING' && (
            <button
              onClick={handleStop}
              disabled={stopping}
              className="px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[var(--hot-soft)] hover:brightness-110 text-[var(--hot-ink)] border border-[var(--hot-ring)] flex items-center gap-1.5 transition disabled:opacity-50"
            >
              <Square className="w-3 h-3 fill-current" />
              <span>{stopping ? 'Stopping…' : 'Stop audit'}</span>
            </button>
          )}

          {onRerunAudit && (status === 'COMPLETED' || status === 'STOPPED' || status === 'FAILED') && (
            <button
              onClick={async () => {
                setRerunning(true);
                try {
                  await onRerunAudit(auditId);
                } catch (err: any) {
                  alert(err.message || 'Failed to re-run audit');
                  setRerunning(false);
                }
              }}
              disabled={rerunning}
              className="pill-cta px-4 py-1.5 text-xs flex items-center gap-1.5 disabled:opacity-50"
            >
              <RotateCcw className={`w-3.5 h-3.5 ${rerunning ? 'animate-spin' : ''}`} />
              <span>{rerunning ? 'Starting…' : 'Re-run audit'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Error Banner */}
      {errorMessage && (
        <div className="p-4 rounded-2xl bg-[var(--hot-soft)] border border-[var(--hot-ring)] text-[var(--hot-ink)] text-xs sm:text-sm flex items-start gap-3">
          <AlertCircle className="w-5 h-5 text-[var(--hot)] shrink-0 mt-0.5" />
          <div className="space-y-1 min-w-0 flex-1">
            <div className="font-semibold text-[var(--ink)]">Audit Execution Notice</div>
            <div className="text-xs break-words leading-relaxed">{errorMessage}</div>
          </div>
        </div>
      )}

      {/* Sandbox Progress */}
      {isSandboxing && (
        <div className="id-pane p-5 sm:p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Loader2 className="w-5 h-5 text-[var(--accent)] animate-spin" />
              <div>
                <h3 className="text-sm font-semibold text-[var(--ink)]">Preparing Target Environment</h3>
                <p className="text-xs text-[var(--ink-2)] mt-0.5">{sandboxStage}</p>
              </div>
            </div>
            <span className="text-xs font-bold font-mono text-[var(--accent)]">{sandboxProgressPct}%</span>
          </div>
          <div className="w-full bg-[var(--card-2)] h-2 rounded-full overflow-hidden">
            <div
              className="bg-[var(--accent)] h-full rounded-full transition-all duration-300"
              style={{ width: `${sandboxProgressPct}%` }}
            />
          </div>
        </div>
      )}

      {/* Progress & Phase Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="id-card p-5">
          <div className="text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider mb-1.5">
            Audit Progress
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-[var(--ink)]">
              {currentStep} / {maxSteps}
            </span>
            <span className="text-xs font-mono text-[var(--accent)]">({progressPct}%)</span>
          </div>
          <div className="w-full bg-[var(--card-2)] h-1.5 rounded-full mt-3 overflow-hidden">
            <div
              className="bg-[var(--accent)] h-full rounded-full transition-all duration-300"
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>

        <div className="id-card p-5">
          <div className="text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider mb-1.5">
            Current Phase
          </div>
          <div className="text-2xl font-bold text-[var(--ink)] tracking-[-0.02em] uppercase">{phase}</div>
          <p className="text-xs text-[var(--ink-3)] mt-1">Autonomous reasoning loop</p>
        </div>

        <div className="id-card p-5">
          <div className="text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider mb-1.5">
            Confirmed Findings
          </div>
          <div className="text-2xl font-bold text-[var(--hot-ink)] font-mono">{findings.length}</div>
          <p className="text-xs text-[var(--ink-3)] mt-1">Empirically verified vulnerabilities</p>
        </div>
      </div>

      {/* Cognitive Reasoning & Surface Split */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 w-full overflow-hidden">
        {/* Left: AI Reasoning */}
        <div className="id-pane flex flex-col min-w-0 w-full overflow-hidden h-[360px] sm:h-[440px] lg:h-[480px]">
          <div className="px-5 py-3.5 border-b border-[var(--rule)] flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Lightbulb className="w-4 h-4 text-[var(--accent)] shrink-0" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink)]">
                AI Cognitive Reasoning
              </h3>
            </div>
            <span className="font-mono text-xs text-[var(--accent)]">Step {currentStep}</span>
          </div>

          <div className="p-4 sm:p-5 flex-1 overflow-y-auto space-y-4 min-w-0">
            {activity?.current_hypothesis ? (
              <div className="p-4 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)] space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11px] font-bold text-[var(--accent)] uppercase tracking-wider">
                    Active Hypothesis
                  </span>
                  <span className="text-[11px] font-mono text-[var(--ink-3)]">
                    {activity.current_hypothesis.category}
                  </span>
                </div>
                <p className="text-xs sm:text-sm text-[var(--ink)] font-medium break-words">
                  {activity.current_hypothesis.description}
                </p>
                {activity.current_hypothesis.target_endpoint && (
                  <div className="text-xs text-[var(--ink-2)] font-mono break-all">
                    Target: {activity.current_hypothesis.target_endpoint}
                  </div>
                )}
              </div>
            ) : (
              <div className="p-4 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)] text-xs text-[var(--ink-3)] text-center">
                {isSandboxing ? 'Environment initializing…' : 'Formulating next security hypothesis…'}
              </div>
            )}

            {activity?.last_tool && (
              <div className="space-y-1.5">
                <div className="text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider">
                  Latest Probe Executed
                </div>
                <div className="p-3.5 bg-[var(--bg-2)] border border-[var(--rule)] rounded-xl text-xs space-y-1">
                  <div className="font-mono text-[var(--ink)]">
                    Tool: <strong className="text-[var(--accent)]">{activity.last_tool}</strong>
                  </div>
                  {activity.last_target && (
                    <div className="font-mono text-[var(--ink-2)] break-all">
                      Target: {activity.last_target}
                    </div>
                  )}
                  {activity.last_summary && (
                    <div className="text-[var(--ink-15)] mt-1 break-words">{activity.last_summary}</div>
                  )}
                </div>
              </div>
            )}

            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider">
                Live Event Stream
              </div>
              <div
                ref={eventsContainerRef}
                className="space-y-2 font-mono text-xs max-h-48 overflow-y-auto border border-[var(--rule)] rounded-xl p-2.5 bg-[var(--bg)]"
              >
                {events.slice(-25).map((ev, i) => (
                  <div
                    key={i}
                    className="p-2.5 rounded-lg bg-[var(--card)] border border-[var(--rule)] flex items-start gap-2.5"
                  >
                    <span className="text-[var(--ink-3)] text-[10px] shrink-0 mt-0.5">
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </span>
                    <span className="text-[var(--ink-15)] flex-1 break-words text-[11px] leading-relaxed">
                      {ev.summary || ev.event_type}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Right: Discovered Attack Surface */}
        <div className="id-pane flex flex-col min-w-0 w-full overflow-hidden h-[360px] sm:h-[440px] lg:h-[480px]">
          <div className="px-4 sm:px-5 py-3 border-b border-[var(--rule)] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-[var(--accent)] shrink-0" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink)]">
                Attack Surface ({surface.length})
              </h3>
            </div>

            <div className="max-w-full overflow-x-auto no-scrollbar">
              <SegmentedControl
                compact
                value={surfaceFilter as 'all' | 'testing' | 'tested' | 'discovered'}
                onChange={(val) => setSurfaceFilter(val)}
                options={[
                  { value: 'all', label: <span className="capitalize">all</span> },
                  { value: 'testing', label: <span className="capitalize">testing</span> },
                  { value: 'tested', label: <span className="capitalize">tested</span> },
                  { value: 'discovered', label: <span className="capitalize">discovered</span> },
                ]}
              />
            </div>
          </div>

          <div className="p-4 flex-1 overflow-y-auto space-y-2">
            {filteredSurface.length === 0 ? (
              <div className="p-8 text-center text-xs text-[var(--ink-3)]">
                {isSandboxing ? 'Target initializing…' : 'No endpoints matching filter.'}
              </div>
            ) : (
              filteredSurface.map((ep, idx) => (
                <div
                  key={idx}
                  className="px-3.5 py-2.5 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)] flex items-center justify-between text-xs font-mono gap-2"
                >
                  <span className="text-[var(--ink-15)] break-all flex-1">{ep.endpoint}</span>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-[10px] font-sans font-semibold uppercase shrink-0 ${
                      ep.status === 'testing'
                        ? 'status-testing'
                        : ep.status === 'tested'
                        ? 'status-tested'
                        : ep.status === 'invalid'
                        ? 'status-invalid'
                        : 'status-discovered'
                    }`}
                  >
                    {ep.status}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Verified Findings */}
      <div className="id-pane overflow-hidden">
        <div className="px-5 py-4 border-b border-[var(--rule)] flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-[var(--accent)] shrink-0" />
          <h3 className="text-xs sm:text-sm font-semibold text-[var(--ink)] uppercase tracking-wider">
            Empirically Verified Security Findings ({findings.length})
          </h3>
        </div>

        {findings.length === 0 ? (
          <div className="p-8 text-center text-xs text-[var(--ink-3)]">
            No security vulnerabilities confirmed yet.
          </div>
        ) : (
          <div className="divide-y divide-[var(--rule)]">
            {findings.map((f) => (
              <div
                key={f.id}
                className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-[var(--card-2)]/60 transition"
              >
                <div className="space-y-1 flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`text-[10.5px] px-2.5 py-0.5 rounded-full font-bold uppercase shrink-0 ${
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
                    <span className="font-semibold text-[var(--ink)] text-sm break-words">{f.title}</span>
                  </div>
                  <p className="text-xs text-[var(--ink-2)] line-clamp-2 break-words">{f.description}</p>
                  <div className="flex flex-wrap items-center gap-3 text-xs text-[var(--ink-3)] font-mono pt-0.5">
                    {f.affected_endpoint && <span className="text-[var(--accent)]">{f.affected_endpoint}</span>}
                    <span>{f.category}</span>
                  </div>
                </div>

                <button
                  onClick={() => onOpenEvidence(f)}
                  className="pill-dark w-full sm:w-auto px-3.5 py-1.5 text-xs flex items-center justify-center gap-1.5 shrink-0"
                >
                  <span>Evidence</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

export default ActiveAuditView;
