/**
 * Pure compliance framework ordering and evidenced-share formatting helpers
 * shared between Home and Compliance views (zero external dependencies).
 */

/** The PO's primary frameworks first (2026-11-05: CIS, then NIST), the rest in the order the service returned them. */
export function primaryFrameworksFirst<T>(items: readonly T[], name: (t: T) => string): T[] {
  const rank = (n: string) => (/\bCIS\b/i.test(n) ? 0 : /\bNIST\b/i.test(n) ? 1 : 2);
  return items.map((t, i) => ({ t, i })).sort((a, b) => rank(name(a.t)) - rank(name(b.t)) || a.i - b.i).map(({ t }) => t);
}

const pct1 = (a: number, b: number) => (b > 0 ? Math.round((1000 * a) / b) / 10 : null);

/**
 * B4: the share of evidenced checks that pass (pass / (pass + fail)) and the share with no evidence (unavailable / all);
 * a check without evidence is never counted as failed. `null` when nothing is evidenced / nothing is assigned.
 */
export function evidencedShares(pass: number, fail: number, unavailable: number): { readonly passPct: number | null; readonly noEvidencePct: number | null } {
  return { passPct: pct1(pass, pass + fail), noEvidencePct: pct1(unavailable, pass + fail + unavailable) };
}

/** "37.5% of evidenced controls pass, 19.9% have no evidence"; UNKNOWN parts said as such. */
export function evidencedHeadline(passPct: number | null | undefined, noEvidencePct: number | null | undefined): string {
  const pass = passPct === null || passPct === undefined ? "UNKNOWN" : `${passPct}%`;
  const none = noEvidencePct === null || noEvidencePct === undefined ? "UNKNOWN" : `${noEvidencePct}%`;
  return `${pass} of evidenced controls pass, ${none} have no evidence`;
}

/** The no-evidence share from a coverage percentage, without float noise (100 - 80.1 = 19.9, not 19.900000000000006). */
export function noEvidenceFromCoverage(coveragePct: number | null | undefined): number | null {
  if (coveragePct === null || coveragePct === undefined || Number.isNaN(coveragePct)) return null;
  return Math.round((100 - coveragePct) * 10) / 10;
}
