import React, { useState } from 'react';
import {
  Search,
  Sliders,
  Play,
  AlertCircle,
  AlertTriangle,
  Loader2,
  ArrowLeft,
  Globe,
  Folder,
} from 'lucide-react';
import { AnalyzeProjectResponse, AuditConfig } from '../types/audit';
import { analyzeProject, createAudit, startAudit } from '../services/api';

interface NewAuditViewProps {
  onAuditStarted: (auditConfig: AuditConfig) => void;
  onCancel: () => void;
}

export const NewAuditView: React.FC<NewAuditViewProps> = ({ onAuditStarted, onCancel }) => {
  const [targetMode, setTargetMode] = useState<'url' | 'directory'>('url');
  const [targetUrl, setTargetUrl] = useState('');
  const [auditName, setAuditName] = useState('');
  const [projectPath, setProjectPath] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [analysis, setAnalysis] = useState<AnalyzeProjectResponse | null>(null);
  const [selectedSteps, setSelectedSteps] = useState(20);
  const [launching, setLaunching] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleAnalyze = async () => {
    if (!projectPath.trim()) {
      setError('Please provide a valid target project directory path.');
      return;
    }
    setError(null);
    setAnalyzing(true);
    setAnalysis(null);

    try {
      const data = await analyzeProject(projectPath.trim());
      setAnalysis(data);
      const rec = data.complexity.recommended_steps || 20;
      setSelectedSteps(rec);
      if (!auditName.trim()) {
        const projTitle = data.project.name || 'Application';
        setAuditName(`${projTitle} Security Audit`);
      }
    } catch (err: any) {
      setError(err.message || 'Failed to inspect target project directory');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleLaunch = async () => {
    setError(null);
    setLaunching(true);

    try {
      let config: AuditConfig;
      if (targetMode === 'url') {
        if (!targetUrl.trim()) {
          setError('Please provide a valid running application URL.');
          setLaunching(false);
          return;
        }
        const finalName =
          auditName.trim() || `Live App (${targetUrl.replace(/^https?:\/\//, '')}) Security Audit`;
        config = await createAudit(
          undefined,
          selectedSteps,
          'Live Target Application',
          finalName,
          targetUrl.trim()
        );
      } else {
        if (!analysis) {
          setError('Please inspect the project directory first.');
          setLaunching(false);
          return;
        }
        const finalName = auditName.trim() || `${analysis.project.name || 'Target'} Security Audit`;
        config = await createAudit(
          analysis.project.path,
          selectedSteps,
          analysis.project.name,
          finalName
        );
      }

      await startAudit(config.audit_id);
      onAuditStarted(config);
    } catch (err: any) {
      setError(err.message || 'Failed to initialize audit');
      setLaunching(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6 fx-in">
      <div className="ambient-lime-glow space-y-2">
        <button
          onClick={onCancel}
          className="pill-dark px-3 py-1.5 text-xs inline-flex items-center gap-1.5 relative z-10"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Audits</span>
        </button>
        <h1
          className="text-[clamp(26px,3.2vw,38px)] font-medium leading-[1.08] tracking-[-0.035em] text-[var(--ink)] relative z-10 pt-1"
          style={{ fontFamily: 'var(--display)' }}
        >
          Configure security audit
        </h1>
        <p className="text-[15px] text-[var(--ink-2)] max-w-[56ch] relative z-10">
          Target a live running URL or isolate a local codebase in Docker, then calibrate the autonomous attack-step budget.
        </p>
      </div>

      {error && (
        <div className="p-4 rounded-2xl bg-[var(--hot-soft)] border border-[var(--hot-ring)] text-[var(--hot-ink)] text-sm flex items-start gap-3">
          <AlertCircle className="w-4 h-4 mt-0.5 shrink-0 text-[var(--hot)]" />
          <div className="flex-1">
            <div className="font-semibold text-[var(--ink)]">Configuration Error</div>
            <div className="mt-0.5 text-xs">{error}</div>
          </div>
        </div>
      )}

      {/* Main Configuration Pane */}
      <div className="id-pane p-5 sm:p-7 space-y-6">
        {/* Audit Mode Selector */}
        <div className="space-y-2.5">
          <label className="block text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider">
            Audit Mode
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => setTargetMode('url')}
              className={`p-4 rounded-2xl border text-left flex items-start gap-3.5 transition ${
                targetMode === 'url'
                  ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                  : 'border-[var(--rule)] bg-[var(--bg-2)] hover:border-[var(--rule-2)]'
              }`}
            >
              <div className="w-10 h-10 id-plate flex items-center justify-center shrink-0">
                <Globe className={`w-5 h-5 ${targetMode === 'url' ? 'text-[var(--accent)]' : 'text-[var(--ink-3)]'}`} />
              </div>
              <div>
                <div className="font-semibold text-sm text-[var(--ink)]">Live Running Application</div>
                <div className="text-xs text-[var(--ink-2)] mt-0.5">
                  Probe live APIs, Render deployments, or tunneled apps directly
                </div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => setTargetMode('directory')}
              className={`p-4 rounded-2xl border text-left flex items-start gap-3.5 transition ${
                targetMode === 'directory'
                  ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                  : 'border-[var(--rule)] bg-[var(--bg-2)] hover:border-[var(--rule-2)]'
              }`}
            >
              <div className="w-10 h-10 id-plate flex items-center justify-center shrink-0">
                <Folder className={`w-5 h-5 ${targetMode === 'directory' ? 'text-[var(--accent)]' : 'text-[var(--ink-3)]'}`} />
              </div>
              <div>
                <div className="font-semibold text-sm text-[var(--ink)]">Docker Sandbox Build</div>
                <div className="text-xs text-[var(--ink-2)] mt-0.5">
                  Build and isolate a local project directory inside Docker
                </div>
              </div>
            </button>
          </div>
        </div>

        {/* Audit Name */}
        <div className="space-y-1.5">
          <label className="block text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider">
            Audit Name <span className="text-[var(--hot)]">*</span>
          </label>
          <input
            type="text"
            value={auditName}
            onChange={(e) => setAuditName(e.target.value)}
            placeholder="e.g. Procurement API Security Audit"
            className="id-input w-full px-4 py-2.5 rounded-xl text-sm"
          />
          <p className="text-xs text-[var(--ink-3)]">
            Identifies this assessment across reports, timelines, and re-runs.
          </p>
        </div>

        {/* Target Input */}
        {targetMode === 'url' ? (
          <div className="space-y-2">
            <label className="block text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider">
              Live Target Base URL <span className="text-[var(--hot)]">*</span>
            </label>
            <input
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="e.g. https://my-app.onrender.com or https://abc-123.ngrok-free.app"
              className="id-input w-full px-4 py-2.5 rounded-xl font-mono text-sm"
            />
            {targetUrl.match(/(localhost|127\.0\.0\.1|0\.0\.0\.0)/i) &&
              typeof window !== 'undefined' &&
              !['localhost', '127.0.0.1'].includes(window.location.hostname) && (
                <div className="mt-2.5 p-3.5 rounded-xl bg-[rgba(245,158,11,0.1)] border border-[rgba(245,158,11,0.3)] text-amber-200 text-xs flex items-start gap-2.5">
                  <AlertTriangle className="w-4 h-4 shrink-0 text-amber-400 mt-0.5" />
                  <div>
                    <span className="font-semibold text-amber-300">Cloud Deployment Notice:</span> Since StressX is running in the cloud, it cannot reach your local computer&apos;s <code className="bg-black/30 px-1 rounded">localhost</code>.
                    <div className="mt-1 text-amber-200/80">
                      Expose your local port via <code className="bg-black/30 px-1.5 py-0.5 rounded font-mono">npx ngrok http 8080</code> and paste the public <code className="bg-black/30 px-1.5 py-0.5 rounded font-mono">https://...</code> URL here.
                    </div>
                  </div>
                </div>
              )}
            <p className="text-xs text-[var(--ink-3)]">
              Connects directly to your running application without requiring Docker.
            </p>
          </div>
        ) : (
          <div className="space-y-2">
            <label className="block text-[11px] font-semibold text-[var(--ink-3)] uppercase tracking-wider">
              Local Target Project Directory <span className="text-[var(--hot)]">*</span>
            </label>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                value={projectPath}
                onChange={(e) => setProjectPath(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleAnalyze()}
                placeholder="e.g. C:\projects\payment-api or /path/to/target"
                className="id-input flex-1 px-4 py-2.5 rounded-xl font-mono text-sm"
              />
              <button
                onClick={handleAnalyze}
                disabled={analyzing}
                className="pill-dark px-5 py-2.5 text-sm flex items-center justify-center gap-2 disabled:opacity-50"
              >
                {analyzing ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin text-[var(--accent)]" />
                    <span>Analyzing…</span>
                  </>
                ) : (
                  <>
                    <Search className="w-4 h-4 text-[var(--accent)]" />
                    <span>Inspect Target</span>
                  </>
                )}
              </button>
            </div>
            <p className="text-xs text-[var(--ink-3)]">
              Validates build descriptors (pom.xml, package.json, Dockerfile, compose) and computes complexity.
            </p>
          </div>
        )}

        {/* URL Mode Budget + Launch Bar */}
        {targetMode === 'url' && (
          <div className="pt-5 border-t border-[var(--rule)] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 sm:gap-3 w-full sm:w-auto">
              <div className="flex items-center gap-2 text-xs text-[var(--ink-2)]">
                <Sliders className="w-4 h-4 text-[var(--accent)] shrink-0" />
                <span className="font-medium">Step Budget:</span>
                <span className="font-bold text-[var(--accent)] font-mono">{selectedSteps} steps</span>
              </div>
              <input
                type="range"
                min="5"
                max="50"
                step="1"
                value={selectedSteps}
                onChange={(e) => setSelectedSteps(Number(e.target.value))}
                className="w-full sm:w-44 accent-[var(--accent)] cursor-pointer"
              />
            </div>
            <button
              onClick={handleLaunch}
              disabled={launching}
              className="pill-cta w-full sm:w-auto px-6 py-2.5 text-sm flex items-center justify-center gap-2 disabled:opacity-50"
            >
              {launching ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Launching Audit…</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>Launch Live Audit</span>
                </>
              )}
            </button>
          </div>
        )}
      </div>

      {/* Architectural Complexity Profile (Directory Mode) */}
      {analysis && (
        <div className="space-y-5 fx-in">
          <div className="id-pane p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--rule)] pb-4">
              <div>
                <h3 className="text-xs font-semibold text-[var(--ink-3)] uppercase tracking-wider">
                  Architectural Complexity Profile
                </h3>
                <p className="text-sm text-[var(--ink)] font-medium mt-0.5">
                  {analysis.project.name}{' '}
                  <span className="text-[var(--ink-3)] font-normal">
                    ({analysis.project.framework || 'Generic Framework'})
                  </span>
                </p>
              </div>
              <span
                className={`text-xs px-3 py-1 rounded-full font-bold uppercase ${
                  analysis.complexity.level === 'VERY_HIGH' || analysis.complexity.level === 'HIGH'
                    ? 'badge-high'
                    : analysis.complexity.level === 'MEDIUM'
                    ? 'badge-medium'
                    : 'badge-low'
                }`}
              >
                {analysis.complexity.level} ({analysis.complexity.score}/100)
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="p-3.5 bg-[var(--bg-2)] rounded-xl border border-[var(--rule)]">
                <div className="text-[11px] text-[var(--ink-3)]">Estimated Endpoints</div>
                <div className="text-xl font-bold font-mono text-[var(--ink)] mt-0.5">
                  {analysis.complexity.endpoints_estimated}
                </div>
              </div>
              <div className="p-3.5 bg-[var(--bg-2)] rounded-xl border border-[var(--rule)]">
                <div className="text-[11px] text-[var(--ink-3)]">Mutation Routes</div>
                <div className="text-xl font-bold font-mono text-[var(--ink)] mt-0.5">
                  {analysis.complexity.mutation_routes_estimated}
                </div>
              </div>
              <div className="p-3.5 bg-[var(--bg-2)] rounded-xl border border-[var(--rule)]">
                <div className="text-[11px] text-[var(--ink-3)]">Data Stores</div>
                <div className="text-xl font-bold font-mono text-[var(--ink)] mt-0.5">
                  {analysis.complexity.databases_detected.length}
                </div>
              </div>
              <div className="p-3.5 bg-[var(--bg-2)] rounded-xl border border-[var(--rule)]">
                <div className="text-[11px] text-[var(--ink-3)]">Recommended Steps</div>
                <div className="text-xl font-bold font-mono text-[var(--accent)] mt-0.5">
                  {analysis.complexity.recommended_steps}
                </div>
              </div>
            </div>

            {analysis.complexity.reasons && analysis.complexity.reasons.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-semibold text-[var(--ink-2)]">Detection Signals</div>
                <ul className="text-xs text-[var(--ink-2)] space-y-1 pl-4 list-disc">
                  {analysis.complexity.reasons.map((r, idx) => (
                    <li key={idx}>{r}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <div className="id-pane p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-xs font-semibold text-[var(--ink-3)] uppercase tracking-wider flex items-center gap-1.5">
                  <Sliders className="w-4 h-4 text-[var(--accent)]" />
                  <span>Calibrate Attack-Step Budget</span>
                </h3>
                <p className="text-xs text-[var(--ink-2)] mt-0.5">
                  Ceiling governing reasoning and active attack iterations.
                </p>
              </div>
              <div className="flex items-baseline gap-1.5">
                <span className="text-2xl font-bold font-mono text-[var(--accent)]">{selectedSteps}</span>
                <span className="text-xs text-[var(--ink-3)]">steps</span>
              </div>
            </div>

            <div className="space-y-2">
              <input
                type="range"
                min={analysis.complexity.min_steps || 5}
                max={Math.max(50, analysis.complexity.max_steps_allowed || 40)}
                value={selectedSteps}
                onChange={(e) => setSelectedSteps(parseInt(e.target.value, 10))}
                className="w-full h-2 bg-[var(--card-2)] rounded-full appearance-none cursor-pointer accent-[var(--accent)]"
              />
              <div className="flex justify-between text-xs text-[var(--ink-3)] font-mono">
                <span>Min: {analysis.complexity.min_steps || 5}</span>
                <span className="text-[var(--accent)] font-semibold">
                  Recommended: {analysis.complexity.recommended_steps}
                </span>
                <span>Max: {analysis.complexity.max_steps_allowed || 50}</span>
              </div>
            </div>

            <div className="pt-4 border-t border-[var(--rule)] flex items-center justify-end gap-3">
              <button onClick={onCancel} className="pill-dark px-4 py-2 text-sm">
                Cancel
              </button>
              <button
                onClick={handleLaunch}
                disabled={launching}
                className="pill-cta px-6 py-2.5 text-sm flex items-center gap-2 disabled:opacity-50"
              >
                {launching ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Deploying Sandbox…</span>
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5 fill-current" />
                    <span>Launch Audit</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default NewAuditView;
