/** The Cartographer mark, drawn in the theme accent so it follows the chosen theme. */
export function BrandMark({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" className="shrink-0 text-accent">
      <rect width="32" height="32" rx="7" fill="currentColor" />
      <g fill="var(--accent-text)">
        <circle cx="9" cy="10" r="2.6" />
        <circle cx="23" cy="9" r="2.6" />
        <circle cx="16" cy="23" r="2.6" />
      </g>
      <path d="M9 10 23 9 16 23Z" fill="none" stroke="var(--accent-text)" strokeWidth="1.4" strokeLinejoin="round" />
    </svg>
  );
}
