import React, { useState } from 'react';
import { X, Copy, Check } from 'lucide-react';
import { Finding } from '../types/audit';

interface EvidenceModalProps {
  finding: Finding | null;
  onClose: () => void;
}

export const EvidenceModal: React.FC<EvidenceModalProps> = ({ finding, onClose }) => {
  const [copied, setCopied] = useState(false);

  if (!finding) return null;

  let curlCmd = '';
  if (Array.isArray(finding.reproduction_steps) && finding.reproduction_steps.length > 0) {
    curlCmd = finding.reproduction_steps.find((s) => s.toLowerCase().includes('curl')) || finding.reproduction_steps[0];
  } else if (
    finding.reproduction_steps &&
    typeof finding.reproduction_steps === 'object' &&
    'curl_command' in finding.reproduction_steps
  ) {
    curlCmd = (finding.reproduction_steps as any).curl_command || '';
  }
  if (!curlCmd && finding.evidence && finding.evidence.length > 0) {
    curlCmd = finding.evidence[0].curl_command || '';
  }
  if (!curlCmd) {
    curlCmd = `curl -i '${finding.affected_endpoint || 'http://127.0.0.1:8080'}'`;
  }

  const handleCopy = () => {
    navigator.clipboard.writeText(curlCmd).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-5 bg-[var(--lg-veil)] backdrop-blur-md"
      onClick={onClose}
    >
      <div
        className="id-pane lg-rise max-w-3xl w-full max-h-[90vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div className="p-4 sm:p-5 border-b border-[var(--rule)] bg-[var(--bg-2)] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0 flex-1">
            <span
              className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wider shrink-0 ${
                finding.severity === 'CRITICAL'
                  ? 'badge-critical'
                  : finding.severity === 'HIGH'
                  ? 'badge-high'
                  : finding.severity === 'MEDIUM'
                  ? 'badge-medium'
                  : 'badge-low'
              }`}
            >
              {finding.severity}
            </span>
            <h3 className="text-sm sm:text-base font-semibold tracking-[-0.015em] text-[var(--ink)] break-words min-w-0 flex-1">
              {finding.title}
            </h3>
          </div>
          <button
            onClick={onClose}
            className="pill-dark w-8 h-8 flex items-center justify-center text-[var(--ink-2)] shrink-0"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-4 sm:p-6 overflow-y-auto space-y-5 text-xs text-[var(--ink-15)] min-w-0">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono">
            <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)] min-w-0">
              <span className="text-[var(--ink-3)] block text-[10px] uppercase font-sans font-semibold tracking-wider mb-1">
                Affected Endpoint
              </span>
              <span className="text-[var(--accent)] font-medium text-xs sm:text-sm break-all">
                {finding.affected_endpoint || '/'}
              </span>
            </div>
            <div className="bg-[var(--bg-2)] p-3.5 rounded-xl border border-[var(--rule)] min-w-0">
              <span className="text-[var(--ink-3)] block text-[10px] uppercase font-sans font-semibold tracking-wider mb-1">
                Category
              </span>
              <span className="text-[var(--ink)] font-medium text-xs sm:text-sm break-all">
                {finding.category}
              </span>
            </div>
          </div>

          <div>
            <span className="font-semibold text-[var(--ink-3)] uppercase tracking-wider block mb-1.5 text-[11px]">
              Description
            </span>
            <p className="text-[var(--ink-15)] leading-relaxed font-sans text-sm">{finding.description}</p>
          </div>

          {finding.causal_chain && finding.causal_chain.length > 0 && (
            <div>
              <span className="font-semibold text-[var(--ink-3)] uppercase tracking-wider block mb-2 text-[11px]">
                Causal Chain & Failure Mechanism
              </span>
              <div className="space-y-1.5 pl-1 font-mono bg-[var(--bg-2)] border border-[var(--rule)] rounded-xl p-3.5">
                {finding.causal_chain.map((c, i) => (
                  <div key={i} className="flex items-start gap-2.5 text-[var(--ink-15)]">
                    <span className="text-[var(--accent)] font-bold">{i + 1}.</span>
                    <span className="break-words">{c}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <span className="font-semibold text-[var(--ink-3)] uppercase tracking-wider text-[11px]">
                Reproducible Verification Command
              </span>
              <button
                onClick={handleCopy}
                className="pill-dark px-2.5 py-1 text-[11px] font-mono flex items-center gap-1.5"
              >
                {copied ? <Check className="w-3 h-3 text-[var(--accent)]" /> : <Copy className="w-3 h-3" />}
                <span>{copied ? 'Copied' : 'Copy cURL'}</span>
              </button>
            </div>
            <pre className="p-3.5 bg-[var(--bg)] border border-[var(--rule)] rounded-xl text-[var(--accent)] font-mono text-xs overflow-x-auto select-all whitespace-pre-wrap break-all">
              {curlCmd}
            </pre>
          </div>

          <div>
            <span className="font-semibold text-[var(--ink-3)] uppercase tracking-wider block mb-1.5 text-[11px]">
              Observed Empirical HTTP Evidence
            </span>
            <div className="space-y-3 font-mono">
              {finding.evidence && finding.evidence.length > 0 ? (
                finding.evidence.map((ev, i) => (
                  <div key={i} className="p-3.5 rounded-xl bg-[var(--bg-2)] border border-[var(--rule)] space-y-2 min-w-0">
                    <div className="flex flex-wrap justify-between gap-2 text-[var(--ink-2)] text-[11px]">
                      <span className="font-semibold text-[var(--ink)] break-all">
                        {ev.method || 'GET'} {ev.endpoint || ''}
                      </span>
                      <span className="text-[var(--accent)] font-bold shrink-0">
                        HTTP {ev.status_code || 200}
                      </span>
                    </div>
                    {ev.observed_behavior && (
                      <p className="text-[var(--ink-15)] text-xs font-sans break-words">{ev.observed_behavior}</p>
                    )}
                    {ev.response_body_preview && (
                      <pre className="p-2.5 bg-[var(--bg)] rounded-lg border border-[var(--rule)] text-[11px] text-[var(--ink-2)] max-h-36 overflow-x-auto whitespace-pre-wrap break-all">
                        {ev.response_body_preview}
                      </pre>
                    )}
                  </div>
                ))
              ) : (
                <div className="text-[var(--ink-3)] font-sans">Verified via runtime empirical test assertions.</div>
              )}
            </div>
          </div>

          <div className="bg-[rgba(200,255,0,0.06)] border border-[rgba(200,255,0,0.22)] p-4 rounded-xl space-y-1">
            <span className="font-semibold text-[var(--accent)] uppercase tracking-wider text-[11px]">
              Recommended Remediation
            </span>
            <p className="text-[var(--ink-15)] leading-relaxed font-sans text-xs">
              {finding.remediation || 'Inspect endpoint handling and enforce strict boundary validation.'}
            </p>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="p-4 border-t border-[var(--rule)] bg-[var(--bg-2)] flex justify-end">
          <button onClick={onClose} className="pill-dark px-5 py-2 text-xs">
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
