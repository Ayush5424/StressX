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
    <circle cx="12" cy="12" r="9.5" stroke="var(--accent)" strokeWidth="1.5" strokeOpacity="0.45" />
    <circle cx="12" cy="12" r="5.5" stroke="var(--accent)" strokeWidth="1.2" strokeOpacity="0.28" />
    <circle cx="12" cy="12" r="1.8" fill="var(--accent)" />
    <g className="radar-sweep">
      <path d="M12 12 L19.5 6.5 A9.5 9.5 0 0 1 21.5 12 Z" fill="var(--accent)" fillOpacity="0.22" />
      <line x1="12" y1="12" x2="19.8" y2="6.5" stroke="var(--accent)" strokeWidth="1.6" strokeLinecap="round" />
    </g>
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
      <header className="lg-bar w-full">
        <div className="h-full px-4 sm:px-6 max-w-[1320px] mx-auto flex items-center justify-between gap-4">
          {/* Left: Radar Mark + Wordmark + Nav */}
          <div className="flex items-center gap-6 min-w-0">
            <button
              type="button"
              onClick={() => onViewChange('dashboard')}
              className="flex items-center gap-2.5 cursor-pointer select-none shrink-0 group"
            >
              <RadarLogo size={26} />
              <span
                className="text-[18px] font-semibold tracking-[-0.03em] text-[var(--ink)]"
                style={{ fontFamily: 'var(--display)' }}
              >
                stressx
              </span>
            </button>

            <nav className="hidden md:flex items-center gap-1.5">
              {navItems.map((item) => {
                const isActive = currentView === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => onViewChange(item.id)}
                    className={`relative px-3 py-1.5 text-[14px] font-medium transition flex items-center gap-1.5 ${
                      isActive
                        ? 'text-[var(--ink)]'
                        : 'text-[var(--ink-2)] hover:text-[var(--ink)]'
                    }`}
                  >
                    <span>{item.label}</span>
                    {item.live && (
                      <span className="w-1.5 h-1.5 rounded-full bg-[var(--live)] live-beat" />
                    )}
                    {isActive && (
                      <span className="absolute left-3 right-3 -bottom-[17px] h-[2px] rounded-full bg-[var(--ink)]" />
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Right: Live Engine Pulse + Workspace ID + Theme Toggle + Primary Lime CTA */}
          <div className="flex items-center gap-2.5 shrink-0">
            <div
              className="hidden sm:flex items-center gap-2 text-[12.5px] text-[var(--ink-2)] pr-1"
              title={`Isolated Workspace: ${userId}`}
            >
              <span className="w-2 h-2 rounded-full bg-[var(--live)] live-beat shrink-0" />
              <span className="font-mono text-[12px] text-[var(--ink-2)]">
                {hasActiveAudit ? 'Audit live' : `ws:${shortId || 'local'}`}
              </span>
            </div>

            <button
              type="button"
              onClick={toggleTheme}
              className="pill-dark w-9 h-9 flex items-center justify-center text-[var(--ink-2)]"
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <button
              type="button"
              onClick={() => onViewChange('new-audit')}
              className="pill-cta px-4 py-2 text-[13px] flex items-center gap-1.5 whitespace-nowrap"
            >
              <PlusCircle className="w-3.5 h-3.5 stroke-[2.4]" />
              <span>New audit</span>
            </button>
          </div>
        </div>
      </header>

      {/* Mobile Floating Liquid-Glass Bottom Tab Bar (iOS-26 / interndoor.com style) */}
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
