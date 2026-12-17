import React, { useLayoutEffect, useRef, useState } from 'react';

export interface SegmentedOption<T extends string> {
  value: T;
  label: React.ReactNode;
}

interface SegmentedControlProps<T extends string> {
  options: SegmentedOption<T>[];
  value: T;
  onChange: (val: T) => void;
  compact?: boolean;
  className?: string;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  compact = false,
  className = '',
}: SegmentedControlProps<T>) {
  const containerRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [lensStyle, setLensStyle] = useState<{ x: number; w: number; ready: boolean }>({
    x: 0,
    w: 0,
    ready: false,
  });

  const measure = () => {
    const activeBtn = btnRefs.current[value];
    if (!activeBtn) return;
    setLensStyle({
      x: activeBtn.offsetLeft,
      w: activeBtn.offsetWidth,
      ready: true,
    });
  };

  useLayoutEffect(() => {
    measure();
    const ro = new ResizeObserver(measure);
    if (containerRef.current) ro.observe(containerRef.current);
    Object.values(btnRefs.current).forEach((el) => {
      if (el) ro.observe(el);
    });
    return () => ro.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, options.length]);

  return (
    <div ref={containerRef} className={`seg ${className}`}>
      {lensStyle.ready && (
        <span
          aria-hidden="true"
          className="seg-lens"
          style={{
            width: `${lensStyle.w}px`,
            transform: `translate3d(${lensStyle.x}px, 0, 0)`,
          }}
        />
      )}
      {options.map((opt) => (
        <button
          key={opt.value}
          ref={(el) => {
            btnRefs.current[opt.value] = el;
          }}
          type="button"
          data-active={value === opt.value}
          onClick={() => onChange(opt.value)}
          className={`seg-btn ${compact ? '!py-1 !px-2.5 !text-[11px]' : ''}`}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}
