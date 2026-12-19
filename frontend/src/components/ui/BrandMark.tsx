/** AgentSentinel shield-and-eye mark (same geometry as the Figma logo). */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden
    >
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="M7.5 11.5s1.6-2.8 4.5-2.8 4.5 2.8 4.5 2.8-1.6 2.8-4.5 2.8-4.5-2.8-4.5-2.8z" />
      <circle cx="12" cy="11.5" r="1.2" />
    </svg>
  );
}
