/** Elements a keyboard user can Tab to inside a modal. */
export const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Where Tab should go from the focused element inside a modal so focus never leaves it: the first element after the
 * last, the last before the first, or null to let the browser move normally.
 */
export function trapTarget<T>(els: readonly T[], active: T | null, shift: boolean): T | null {
  if (els.length === 0) return null;
  const first = els[0]!;
  const last = els[els.length - 1]!;
  if (!els.includes(active as T)) return shift ? last : first;
  if (shift && active === first) return last;
  if (!shift && active === last) return first;
  return null;
}
