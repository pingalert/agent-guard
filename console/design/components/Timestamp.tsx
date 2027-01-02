const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** The exact time in UTC, as `YYYY-MM-DD HH:MM:SS UTC`. */
export function utcTitle(date: Date): string {
  const iso = date.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/** Relative to `now`: just now, N min, N h, N d (each rounded down), then the UTC date from 30 days on. */
export function relativeTime(date: Date, now: Date): string {
  const diff = now.getTime() - date.getTime();
  const abs = Math.abs(diff);
  if (abs < MINUTE) return 'just now';
  if (abs >= 30 * DAY) return `on ${date.toISOString().slice(0, 10)}`;
  const amount = abs < HOUR ? `${Math.floor(abs / MINUTE)} min` : abs < DAY ? `${Math.floor(abs / HOUR)} h` : `${Math.floor(abs / DAY)} d`;
  return diff >= 0 ? `${amount} ago` : `in ${amount}`;
}

/** A time shown relative to now, with the exact UTC time on hover. The server and the browser may differ by a minute. */
export function Timestamp({ value, now }: { value: string; now?: Date }) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return <span className="ag-timestamp">Unknown time</span>;
  return (
    <time className="ag-timestamp" dateTime={date.toISOString()} title={utcTitle(date)} suppressHydrationWarning>
      {relativeTime(date, now ?? new Date())}
    </time>
  );
}
