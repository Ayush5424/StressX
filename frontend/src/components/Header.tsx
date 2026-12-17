import React, { useState, useEffect } from 'react';
import { LayoutDashboard, PlusCircle, Activity, FileText, Sun, Moon } from 'lucide-react';
import { getOrCreateUserId } from '../services/api';

interface HeaderProps {
  currentView: string;
  onViewChange: (view: string) => void;
  hasActiveAudit: boolean;
}

export const RadarLogo: React.FC<{ className?: string; size?: number }> = ({ className = '', size = 24 }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    className={className}
    aria-hidden="true"
  >
    <rect
      x="2"
      y="2"
      width="20"
      height="20"
      rx="6"
      fill="rgba(200, 255, 0, 0.1)"
      stroke="var(--accent)"
      strokeWidth="1.5"
      strokeOpacity="0.55"
    />
    <path
      d="M12 6.5L16.8 8.7V12.2C16.8 15.2 14.7 17.7 12 18.5C9.3 17.7 7.2 15.2 7.2 12.2V8.7L12 6.5Z"
      stroke="var(--accent)"
      strokeWidth="1.6"
      strokeLinejoin="round"
    />
    <circle cx="12" cy="12" r="1.5" fill="var(--accent)" />
  </svg>
);

export const Header: React.FC<HeaderProps> = ({ currentView, onViewChange, hasActiveAudit }) => {
  const [userId, setUserId] = useState<string>('');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');

  useEffect(() => {
    setUserId(getOrCreateUserId());
    const saved = localStorage.getItem('stressx_theme');
    if (saved === 'light') {
      document.documentElement.setAttribute('data-theme', 'light');
      setTheme('light');
    }
  }, []);

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    if (next === 'light') {
      document.documentElement.setAttribute('data-theme', 'light');
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
    localStorage.setItem('stressx_theme', next);
  };

  const shortId = userId.length > 10 ? `${userId.substring(0, 8)}…` : userId;

  const navItems = [
    { id: 'dashboard', label: 'Audits', icon: LayoutDashboard },
    { id: 'new-audit', label: 'Configure', icon: PlusCircle },
    { id: 'active-audit', label: 'Live Monitor', icon: Activity, live: hasActiveAudit },
    { id: 'reports', label: 'Reports', icon: FileText },
  ];

  return (
    <>
      {/* Floating Liquid Glass Capsule Navbar */}
      <header className="lg-nav-shell w-full">
        <div className="lg-glass-pill max-w-[1320px] mx-auto h-[56px] px-3.5 sm:px-5 flex items-center justify-between gap-3">
          {/* Left: Brand + Glass Nav Pills */}
          <div className="flex items-center gap-4 sm:gap-6 min-w-0 relative z-10">
            <button
              type="button"
              onClick={() => onViewChange('dashboard')}
              className="flex items-center gap-2.5 cursor-pointer select-none shrink-0"
            >
              <RadarLogo size={25} />
              <span
                className="text-[17px] font-semibold tracking-[-0.03em] text-[var(--ink)]"
                style={{ fontFamily: 'var(--display)' }}
              >
                stressx
              </span>
            </button>

            <nav className="hidden md:flex items-center gap-1">
              {navItems.map((item) => {
                const isActive = currentView === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => onViewChange(item.id)}
                    className={`px-3.5 py-1.5 rounded-full text-[13.5px] font-medium transition flex items-center gap-1.5 ${
                      isActive
                        ? 'bg-[var(--lg-lens)] text-[var(--ink)] shadow-[inset_1px_1px_0_-0.5px_var(--lg-hi),inset_-1px_-1px_0_-0.5px_var(--lg-lo)]'
                        : 'text-[var(--ink-2)] hover:text-[var(--ink)] hover:bg-white/[0.05]'
                    }`}
                  >
                    <span>{item.label}</span>
                    {item.live && (
                      <span className="w-1.5 h-1.5 rounded-full bg-[var(--live)] live-beat" />
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Right: Live Pulse + Workspace ID + Theme + Lime CTA */}
          <div className="flex items-center gap-2 shrink-0 relative z-10">
            <div
              className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-full bg-white/[0.04] border border-white/[0.08] text-[12px]"
              title={`Isolated Workspace: ${userId}`}
            >
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--live)] live-beat shrink-0" />
              <span className="font-mono text-[11.5px] text-[var(--ink-2)]">
                {hasActiveAudit ? 'Audit live' : `ws:${shortId || 'local'}`}
              </span>
            </div>

            <button
              type="button"
              onClick={toggleTheme}
              className="w-8 h-8 rounded-full bg-white/[0.05] hover:bg-white/[0.1] border border-white/[0.1] flex items-center justify-center text-[var(--ink-2)] hover:text-[var(--ink)] transition"
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            </button>

            <button
              type="button"
              onClick={() => onViewChange('new-audit')}
              className="pill-cta px-4 py-1.5 text-[12.5px] flex items-center gap-1.5 whitespace-nowrap"
            >
              <PlusCircle className="w-3.5 h-3.5 stroke-[2.4]" />
              <span>New audit</span>
            </button>
          </div>
        </div>
      </header>

      {/* Mobile Floating Liquid-Glass Bottom Tab Bar */}
      <nav
        className="md:hidden fixed bottom-3 left-3 right-3 z-40 lg-tabbar px-2 py-1.5 flex items-center justify-around max-w-md mx-auto"
        aria-label="Primary navigation"
      >
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = currentView === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onViewChange(item.id)}
              className={`relative flex-1 py-1.5 px-2 rounded-full flex flex-col items-center justify-center gap-0.5 transition ${
                isActive
                  ? 'bg-[var(--lg-lens)] text-[var(--ink)] shadow-[inset_1px_1px_0_-0.5px_var(--lg-hi)]'
                  : 'text-[var(--ink-3)] hover:text-[var(--ink)]'
              }`}
            >
              <div className="relative">
                <Icon className={`w-4 h-4 ${isActive ? 'text-[var(--accent)]' : ''}`} />
                {item.live && (
                  <span className="w-1.5 h-1.5 rounded-full bg-[var(--live)] live-beat absolute -top-0.5 -right-1.5" />
                )}
              </div>
              <span className="text-[10.5px] font-medium leading-none">{item.label}</span>
            </button>
          );
        })}
      </nav>
    </>
  );
};

export default Header;
