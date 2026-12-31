import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { LayoutDashboard, PlusCircle, Plus, Activity, FileText, Sun, Moon, Menu, X } from 'lucide-react';
import { getOrCreateUserId } from '../services/api';

interface HeaderProps {
  currentView: string;
  onViewChange: (view: string) => void;
  hasActiveAudit: boolean;
}

interface LensRect {
  x: number;
  w: number;
  ready: boolean;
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
      fill="rgba(127, 179, 184, 0.14)"
      stroke="var(--accent)"
      strokeWidth="1.5"
      strokeOpacity="0.6"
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
  const [scrolled, setScrolled] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const headerRef = useRef<HTMLElement>(null);
  const pillRef = useRef<HTMLDivElement>(null);
  const pointerRafRef = useRef<number | null>(null);

  const navRef = useRef<HTMLElement>(null);
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [activeLens, setActiveLens] = useState<LensRect>({ x: 0, w: 0, ready: false });
  const [hoverLens, setHoverLens] = useState<LensRect>({ x: 0, w: 0, ready: false });
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  useEffect(() => {
    setUserId(getOrCreateUserId());
    const saved = localStorage.getItem('stressx_theme');
    if (saved === 'light') {
      document.documentElement.setAttribute('data-theme', 'light');
      setTheme('light');
    }
  }, []);

  // Close mobile dropdown on outside tap, Escape, or crossing md breakpoint
  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    const onPointerDown = (e: PointerEvent) => {
      if (headerRef.current && !headerRef.current.contains(e.target as Node)) {
        setMobileMenuOpen(false);
      }
    };
    const onResize = () => {
      if (window.innerWidth >= 768) setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('resize', onResize);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('resize', onResize);
    };
  }, [mobileMenuOpen]);

  // Scroll-reactive navbar elevation throttled via rAF
  useEffect(() => {
    let rafId: number | null = null;
    const syncScroll = () => {
      rafId = null;
      const isScrolled = window.scrollY > 12;
      setScrolled((prev) => (prev === isScrolled ? prev : isScrolled));
    };
    const onScroll = () => {
      if (rafId === null) {
        rafId = requestAnimationFrame(syncScroll);
      }
    };
    syncScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      if (rafId !== null) cancelAnimationFrame(rafId);
    };
  }, []);

  useEffect(() => {
    return () => {
      if (pointerRafRef.current !== null) {
        cancelAnimationFrame(pointerRafRef.current);
      }
    };
  }, []);

  const handlePointerMove = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    const pill = pillRef.current;
    if (!pill) return;
    const rect = pill.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;

    if (pointerRafRef.current !== null) {
      cancelAnimationFrame(pointerRafRef.current);
    }
    pointerRafRef.current = requestAnimationFrame(() => {
      pill.style.setProperty('--mx', `${x.toFixed(1)}px`);
      pill.style.setProperty('--my', `${y.toFixed(1)}px`);
      pill.style.setProperty('--glare', '1');
      pointerRafRef.current = null;
    });
  }, []);

  const handlePointerLeave = useCallback(() => {
    if (pointerRafRef.current !== null) {
      cancelAnimationFrame(pointerRafRef.current);
      pointerRafRef.current = null;
    }
    pillRef.current?.style.setProperty('--glare', '0');
  }, []);

  const measureDesktop = useCallback(() => {
    const activeBtn = tabRefs.current[currentView];
    if (activeBtn && activeBtn.offsetWidth > 0) {
      setActiveLens({
        x: activeBtn.offsetLeft,
        w: activeBtn.offsetWidth,
        ready: true,
      });
    }
    if (hoveredId) {
      const hoverBtn = tabRefs.current[hoveredId];
      if (hoverBtn && hoverBtn.offsetWidth > 0) {
        setHoverLens({
          x: hoverBtn.offsetLeft,
          w: hoverBtn.offsetWidth,
          ready: true,
        });
      }
    }
  }, [currentView, hoveredId]);

  useLayoutEffect(() => {
    measureDesktop();

    const ro = new ResizeObserver(measureDesktop);
    if (navRef.current) ro.observe(navRef.current);
    Object.values(tabRefs.current).forEach((el) => {
      if (el) ro.observe(el);
    });

    window.addEventListener('resize', measureDesktop);

    const fontsReady = document.fonts?.ready;
    if (fontsReady) {
      fontsReady.then(measureDesktop);
    }

    return () => {
      ro.disconnect();
      window.removeEventListener('resize', measureDesktop);
    };
  }, [measureDesktop, hasActiveAudit]);

  const handleNavigate = useCallback(
    (view: string) => {
      setMobileMenuOpen(false);
      onViewChange(view);
    },
    [onViewChange]
  );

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
    { id: 'dashboard', label: 'Audits', hint: 'Overview & audit history', icon: LayoutDashboard },
    { id: 'new-audit', label: 'Configure', hint: 'Start live URL or Docker audit', icon: PlusCircle },
    { id: 'active-audit', label: 'Live Monitor', hint: 'Stream reasoning & probes', icon: Activity, live: hasActiveAudit },
    { id: 'reports', label: 'Reports', hint: 'Findings dossiers & attack replay', icon: FileText },
  ];

  return (
    <header ref={headerRef} className="lg-nav-shell w-full">
      <div
        ref={pillRef}
        data-scrolled={scrolled ? 'true' : 'false'}
        onPointerMove={handlePointerMove}
        onPointerLeave={handlePointerLeave}
        className="lg-glass-pill max-w-[1320px] mx-auto h-[52px] sm:h-[56px] px-3 sm:px-4 flex items-center justify-between gap-2 sm:gap-3"
      >
        {/* Pointer-tracking caustic glass light sheen */}
        <div className="lg-sheen" aria-hidden="true" />

        {/* Left: StressX symbol + wordmark (+ gliding nav on desktop) */}
        <div className="flex items-center gap-3 md:gap-4 lg:gap-5 min-w-0 relative z-10">
          <button
            type="button"
            onClick={() => handleNavigate('dashboard')}
            className="flex items-center gap-2 px-1 py-1 rounded-full cursor-pointer select-none shrink-0 transition-transform duration-150 active:scale-[0.97]"
            aria-label="stressX Home"
          >
            <RadarLogo size={25} />
            <span
              className="text-[16px] sm:text-[17px] font-semibold tracking-[-0.03em] text-[var(--ink)]"
              style={{ fontFamily: 'var(--display)' }}
            >
              stressX
            </span>
          </button>

          <nav
            ref={navRef}
            onPointerLeave={() => setHoveredId(null)}
            className="hidden md:inline-flex nav-track"
            aria-label="Primary navigation"
          >
            {/* Soft hover follower pill */}
            {hoverLens.ready && (
              <span
                aria-hidden="true"
                className="nav-hover-lens"
                style={{
                  width: `${hoverLens.w}px`,
                  transform: `translate3d(${hoverLens.x}px, 0, 0)`,
                  opacity: hoveredId && hoveredId !== currentView ? 1 : 0,
                }}
              />
            )}

            {/* Spring-gliding convex glass active pill */}
            {activeLens.ready && (
              <span
                aria-hidden="true"
                className="nav-active-lens"
                style={{
                  width: `${activeLens.w}px`,
                  transform: `translate3d(${activeLens.x}px, 0, 0)`,
                }}
              />
            )}

            {navItems.map((item) => {
              const isActive = currentView === item.id;
              return (
                <button
                  key={item.id}
                  ref={(el) => {
                    tabRefs.current[item.id] = el;
                  }}
                  type="button"
                  data-active={isActive}
                  onPointerEnter={() => {
                    setHoveredId(item.id);
                    const el = tabRefs.current[item.id];
                    if (el && el.offsetWidth > 0) {
                      setHoverLens({ x: el.offsetLeft, w: el.offsetWidth, ready: true });
                    }
                  }}
                  onClick={() => handleNavigate(item.id)}
                  className="nav-item"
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

        {/* Right: Desktop controls OR crisp Mobile [New icon] + [Menu ☰] */}
        <div className="flex items-center gap-2 shrink-0 relative z-10">
          {/* Desktop Workspace Badge */}
          <div
            className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-full bg-[var(--lg-well)] border border-[var(--lg-edge)] text-[12px] backdrop-blur-md"
            title={`Isolated Workspace: ${userId}`}
          >
            <span className="w-1.5 h-1.5 rounded-full bg-[var(--live)] live-beat shrink-0" />
            <span className="font-mono text-[11.5px] text-[var(--ink-2)]">
              {hasActiveAudit ? 'Audit live' : `ws:${shortId || 'local'}`}
            </span>
          </div>

          {/* Desktop Theme Toggle */}
          <button
            type="button"
            onClick={toggleTheme}
            className="hidden md:flex nav-circle-btn w-8 h-8 rounded-full bg-[var(--lg-well)] hover:bg-[var(--lg-hover-lens)] border border-[var(--lg-edge)] items-center justify-center text-[var(--ink-2)] hover:text-[var(--ink)]"
            title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            aria-label="Toggle theme"
          >
            {theme === 'dark' ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          </button>

          {/* Desktop New Audit CTA */}
          <button
            type="button"
            onClick={() => handleNavigate('new-audit')}
            className="hidden md:flex pill-cta px-4 py-1.5 text-[12.5px] items-center gap-1.5 whitespace-nowrap"
          >
            <PlusCircle className="w-3.5 h-3.5 stroke-[2.4] shrink-0" />
            <span>New audit</span>
          </button>

          {/* Mobile: Clean "+ New" Button + Three-Line Dropdown Icon (nothing else inside navbar) */}
          <button
            type="button"
            onClick={() => handleNavigate('new-audit')}
            aria-label="New audit"
            className="md:hidden pill-cta px-3.5 py-1.5 text-[12.5px] inline-flex items-center gap-1 whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5 stroke-[2.7] shrink-0" />
            <span>New</span>
          </button>

          <button
            type="button"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            aria-expanded={mobileMenuOpen}
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            className="md:hidden nav-circle-btn w-9 h-9 rounded-full bg-[var(--lg-well)] hover:bg-[var(--lg-hover-lens)] border border-[var(--lg-edge)] flex items-center justify-center text-[var(--ink)] shrink-0"
          >
            {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Mobile Dropdown Menu (opens on three-line icon click, collapses when any option or close is clicked) */}
      {mobileMenuOpen && (
        <div className="md:hidden max-w-[1320px] mx-auto mt-2 lg-drawer p-2.5 space-y-1.5 lg-rise">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = currentView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavigate(item.id)}
                className={`w-full px-3.5 py-2.5 rounded-2xl flex items-center justify-between gap-3 text-left transition ${
                  isActive
                    ? 'bg-[var(--accent-soft)] border border-[var(--accent-ring)] text-[var(--ink)]'
                    : 'hover:bg-[var(--lg-hover-lens)] border border-transparent text-[var(--ink-2)]'
                }`}
              >
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-8 h-8 rounded-xl bg-[var(--card-2)] border border-[var(--rule)] flex items-center justify-center shrink-0">
                    <Icon className={`w-4 h-4 ${isActive ? 'text-[var(--accent)]' : 'text-[var(--ink-3)]'}`} />
                  </div>
                  <div className="min-w-0">
                    <div className="text-[13.5px] font-semibold leading-tight text-[var(--ink)]">
                      {item.label}
                    </div>
                    <div className="text-[11px] text-[var(--ink-3)] truncate">{item.hint}</div>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {item.live && (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase badge-lime flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-[var(--live)] live-beat" />
                      Live
                    </span>
                  )}
                  {isActive && !item.live && (
                    <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent)]" />
                  )}
                </div>
              </button>
            );
          })}

          {/* Theme Toggle Inside Dropdown */}
          <button
            type="button"
            onClick={() => {
              toggleTheme();
              setMobileMenuOpen(false);
            }}
            className="w-full px-3.5 py-2.5 rounded-2xl flex items-center justify-between gap-3 text-left hover:bg-[var(--lg-hover-lens)] border border-transparent text-[var(--ink-2)] transition"
          >
            <div className="flex items-center gap-3 min-w-0">
              <div className="w-8 h-8 rounded-xl bg-[var(--card-2)] border border-[var(--rule)] flex items-center justify-center shrink-0">
                {theme === 'dark' ? (
                  <Sun className="w-4 h-4 text-[var(--accent)]" />
                ) : (
                  <Moon className="w-4 h-4 text-[var(--accent)]" />
                )}
              </div>
              <div className="min-w-0">
                <div className="text-[13.5px] font-semibold leading-tight text-[var(--ink)]">
                  {theme === 'dark' ? 'Light mode' : 'Dark mode'}
                </div>
                <div className="text-[11px] text-[var(--ink-3)] truncate">
                  Switch display appearance
                </div>
              </div>
            </div>
          </button>

          <div className="pt-1.5 mt-1 border-t border-[var(--rule)] px-2 py-1 flex items-center justify-between text-[11px] font-mono text-[var(--ink-3)]">
            <span className="flex items-center gap-1.5 truncate">
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--live)] live-beat shrink-0" />
              <span>ws:{shortId || 'local'}</span>
            </span>
            <span>{hasActiveAudit ? 'Audit running' : 'Workspace isolated'}</span>
          </div>
        </div>
      )}
    </header>
  );
};

export default Header;
