/**
 * The single BugFound mark, rendered with Bootstrap Icons like every other
 * icon in the app (no custom SVG). The filled bug variant is the brand;
 * the outline `bi-bug` remains the "finding" glyph in the rail.
 */
export function Logo({ size = 18, className }: { size?: number; className?: string }) {
  return (
    <i
      className={`bi bi-bug-fill${className ? ` ${className}` : ""}`}
      style={{ fontSize: size, lineHeight: 1 }}
      aria-hidden="true"
    />
  );
}
