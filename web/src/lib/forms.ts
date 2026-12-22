/**
 * A number typed into a limit field: blank is null (no limit). Anything else must be a plain number, because JSON turns
 * NaN into null and the API reads null as "no limit": "1,000" would silently remove a cap.
 */
export function parseLimit(label: string, text: string): number | null {
  const t = text.trim();
  if (t === "") return null;
  if (!/^\d+(\.\d+)?$/.test(t)) throw new Error(`${label}: enter a plain number such as 1000 or 12.50`);
  return Number(t);
}

/**
 * The API's from (inclusive) and to (exclusive) instants for two local calendar days, so "to" includes the whole day
 * the person picked, in their time zone. Values that aren't a plain date are passed through.
 */
export function dayRange(from: string | null, to: string | null): { from: string | null; to: string | null } {
  const midnight = (day: string, add: number) => {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
    if (!m) return day;
    const [y, month, date] = [Number(m[1]), Number(m[2]) - 1, Number(m[3])];
    // Date rolls 30 February over to March: leave a day that doesn't exist for the API to refuse.
    const picked = new Date(y, month, date);
    if (picked.getMonth() !== month || picked.getDate() !== date) return day;
    return new Date(y, month, date + add).toISOString();
  };
  return { from: from && midnight(from, 0), to: to && midnight(to, 1) };
}
