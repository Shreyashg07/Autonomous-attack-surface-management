export function Logo({ compact = false }: { compact?: boolean }) {
  return (
    <div className={`brand ${compact ? "brand--compact" : ""}`}>
      <div className="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 40 44" fill="none">
          <path
            d="M20 2.5 35.5 8v12.2c0 9.6-6.2 17.2-15.5 21.3C10.7 37.4 4.5 29.8 4.5 20.2V8L20 2.5Z"
            stroke="currentColor"
            strokeWidth="1.5"
          />
          <path d="M20 9.5v25M9.8 21h20.4" stroke="currentColor" strokeWidth="1.2" opacity=".45" />
          <circle cx="20" cy="21" r="6.2" stroke="currentColor" strokeWidth="1.3" />
          <circle cx="20" cy="21" r="1.8" fill="currentColor" />
        </svg>
      </div>
      {!compact && (
        <div className="brand-copy">
          <span className="brand-name">
            AEGIS<span>ASM</span>
          </span>
          <span className="brand-sub">Attack surface intelligence</span>
        </div>
      )}
    </div>
  );
}
