// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Collapses findings that report the same root cause from different checks.
 *
 * Several checks can detect one underlying problem — software rendering is
 * reported by both the gpu and wayland checks, for example. Without this
 * step, a single problem shows up as multiple findings and is penalized
 * multiple times in the health score.
 *
 * Findings opt in by setting a `dedupeKey`. On conflict the higher severity
 * wins; on a tie the first finding in check order wins (the specialized
 * check is listed before the aggregator one in src/cli.js).
 */
import { SEV_WEIGHT } from "./severities.js";

export function dedupe(findings) {
  const kept = [];
  const byKey = new Map();
  const unverifiedKeys = new Set();
  for (const f of findings) {
    if (!f.dedupeKey) {
      kept.push(f);
      continue;
    }
    if (f.provenance === "UNVERIFIED") unverifiedKeys.add(f.dedupeKey);
    const prev = byKey.get(f.dedupeKey);
    if (!prev || (SEV_WEIGHT[f.severity] ?? 0) > (SEV_WEIGHT[prev.severity] ?? 0)) {
      byKey.set(f.dedupeKey, f);
    }
  }
  // Provenance is conservative: if any source of a root cause is UNVERIFIED,
  // the surviving finding is UNVERIFIED too. A higher severity must not launder
  // unverified evidence into something the fixer may execute.
  return [...kept, ...byKey.values()].map((f) =>
    f.dedupeKey && unverifiedKeys.has(f.dedupeKey) && f.provenance !== "UNVERIFIED"
      ? { ...f, provenance: "UNVERIFIED" }
      : f);
}
