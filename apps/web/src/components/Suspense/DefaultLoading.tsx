import "@web/components/Suspense/loading.css";

const SIGNALS = [0, 1, 2];
const UNITS = [16, 34, 52];

/** A terminal reaches a host. */
export function DefaultLoading({ label = "Opening SSHable" }: { label?: string }) {
  return (
    <div role="status" className="app-loading">
      <svg aria-hidden="true" className="app-loading-art" viewBox="0 0 120 80">
        <rect className="art-panel" x={2} y={16} width={46} height={48} rx={6} />
        <path className="art-stroke" d="M11 29l7 6-7 6" />
        <path className="art-stroke art-cursor" d="M23 42h9" />
        {SIGNALS.map((signal) => (
          <circle
            key={signal}
            className="art-accent art-signal"
            cx={54}
            cy={40}
            r={2.5}
            style={{ animationDelay: `${signal * 0.6}s` }}
          />
        ))}
        {UNITS.map((y, index) => (
          <g key={y}>
            <rect className="art-panel" x={86} y={y} width={32} height={12} rx={3} />
            <circle
              className="art-accent art-light"
              cx={93}
              cy={y + 6}
              r={2.5}
              style={{ animationDelay: `${index * 0.3}s` }}
            />
          </g>
        ))}
      </svg>
      {label}
    </div>
  );
}
