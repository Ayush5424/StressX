import React, { useState } from 'react';
import { Header, RadarLogo } from './components/Header';
import { DashboardView } from './components/DashboardView';
import { NewAuditView } from './components/NewAuditView';
import { ActiveAuditView } from './components/ActiveAuditView';
import { ReportsView } from './components/ReportsView';
import { EvidenceModal } from './components/EvidenceModal';
import { AuditConfig, Finding } from './types/audit';
import { rerunAudit } from './services/api';

export const App: React.FC = () => {
  const [currentView, setCurrentView] = useState<'dashboard' | 'new-audit' | 'active-audit' | 'reports'>('dashboard');
  const [activeAuditId, setActiveAuditId] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [viewReportId, setViewReportId] = useState<string | null>(null);

  const handleAuditStarted = (config: AuditConfig) => {
    setActiveAuditId(config.audit_id);
    setCurrentView('active-audit');
  };

  const handleRerunAudit = async (auditId: string) => {
    const newConfig = await rerunAudit(auditId);
    setActiveAuditId(newConfig.audit_id);
    setCurrentView('active-audit');
  };

  const handleViewReport = (auditId: string) => {
    setViewReportId(auditId);
    setCurrentView('reports');
  };

  return (
    <div className="bg-[var(--bg)] text-[var(--ink)] min-h-screen w-full max-w-full overflow-x-clip flex flex-col relative selection:bg-[#7FB3B8]/30 selection:text-[var(--ink)]">
      <div className="ambient-canvas" aria-hidden="true" />
      <Header
        currentView={currentView}
        onViewChange={(view) => {
          if (view === 'reports') setViewReportId(null);
          setCurrentView(view as any);
        }}
        hasActiveAudit={!!activeAuditId}
      />

      <main className="relative z-10 flex-1 px-3 sm:px-6 pt-3.5 sm:pt-7 pb-28 md:pb-12 max-w-[1320px] w-full mx-auto space-y-5 sm:space-y-6">
        {currentView === 'dashboard' && (
          <DashboardView
            onStartNewAudit={() => setCurrentView('new-audit')}
            onViewReport={handleViewReport}
            onRerunAudit={handleRerunAudit}
          />
        )}

        {currentView === 'new-audit' && (
          <NewAuditView
            onAuditStarted={handleAuditStarted}
            onCancel={() => setCurrentView('dashboard')}
          />
        )}

        {currentView === 'active-audit' && (
          activeAuditId ? (
            <ActiveAuditView
              auditId={activeAuditId}
              onOpenEvidence={(finding) => setSelectedFinding(finding)}
              onRerunAudit={handleRerunAudit}
            />
          ) : (
            <div className="id-pane p-12 text-center space-y-4 fx-in max-w-xl mx-auto mt-8">
              <div className="w-12 h-12 rounded-2xl id-plate flex items-center justify-center mx-auto">
                <RadarLogo size={26} />
              </div>
              <h3 className="text-lg font-semibold tracking-[-0.02em] text-[var(--ink)]">
                No active audit running
              </h3>
              <p className="text-sm text-[var(--ink-2)] max-w-md mx-auto">
                Launch a new security audit or re-run a past audit to watch autonomous reasoning and live attack probes in real time.
              </p>
              <button
                onClick={() => setCurrentView('new-audit')}
                className="pill-cta px-5 py-2.5 text-sm inline-flex items-center gap-2"
              >
                Configure new audit
              </button>
            </div>
          )
        )}

        {currentView === 'reports' && (
          <ReportsView
            initialAuditId={viewReportId}
            onOpenEvidence={(finding) => setSelectedFinding(finding)}
            onRerunAudit={handleRerunAudit}
          />
        )}
      </main>

      <footer className="relative z-10 border-t border-[var(--rule)] bg-[var(--bg-2)] py-6 px-4 sm:px-6 text-xs text-[var(--ink-3)] mb-24 md:mb-0">
        <div className="max-w-[1320px] mx-auto flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <RadarLogo size={18} />
            <span className="font-semibold text-[var(--ink-15)] tracking-[-0.02em]">stressx</span>
            <span className="text-[var(--ink-3)]">·</span>
            <span>Autonomous attack-first security & resilience testing</span>
          </div>
          <div className="font-mono text-[11px] text-[var(--ink-3)]">
            Authorized evaluation only · Empirical proof required
          </div>
        </div>
      </footer>

      <EvidenceModal
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
      />
    </div>
  );
};

export default App;
