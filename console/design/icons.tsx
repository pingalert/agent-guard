// Line icons on a 16 px grid, drawn with the current text colour. Shapes only: no text, no external files.
export const ICONS = {
  check: 'M3 8.5l3 3 7-7',
  block: 'M8 1.75a6.25 6.25 0 1 0 0 12.5a6.25 6.25 0 1 0 0-12.5zM3.6 12.4l8.8-8.8',
  pause: 'M8 1.75a6.25 6.25 0 1 0 0 12.5a6.25 6.25 0 1 0 0-12.5zM6.5 5.5v5M9.5 5.5v5',
  power: 'M8 1.5v6M4.6 3.6a5.5 5.5 0 1 0 6.8 0',
  alert: 'M8 1.75l6.5 12H1.5zM8 6.5v3M8 11.75v.5',
  clock: 'M8 1.75a6.25 6.25 0 1 0 0 12.5a6.25 6.25 0 1 0 0-12.5zM8 4.5V8l2.5 1.5',
  copy: 'M5.5 5.5h7v8h-7zM3.5 10.5v-8h7',
  lock: 'M4 7.5h8v6.5H4zM5.75 7.5V5.25a2.25 2.25 0 0 1 4.5 0V7.5',
  info: 'M8 1.75a6.25 6.25 0 1 0 0 12.5a6.25 6.25 0 1 0 0-12.5zM8 7v4.5M8 4.75v.5',
  close: 'M4 4l8 8M12 4l-8 8',
} as const;

export type IconName = keyof typeof ICONS;

/** Decorative unless `label` is given; then it is an image with that accessible name. */
export function Icon({ name, label }: { name: IconName; label?: string }) {
  return (
    <svg className="ag-icon" data-icon={name} viewBox="0 0 16 16" width="16" height="16" focusable="false"
      aria-hidden={label ? undefined : 'true'} role={label ? 'img' : undefined} aria-label={label}>
      <path d={ICONS[name]} fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
