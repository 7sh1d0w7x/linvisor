// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Non-destructive diagnostic relationships.
 *
 * These groups point at explicit code patterns that inspect the same resource
 * class or configuration area. They never replace, hide or merge findings:
 * every original finding stays in the report with its own identity and
 * evidence, and each group repeats the member links + evidence so consumers
 * can trace every claim. Language is deliberately non-causal unless the
 * relation is explicit configuration membership.
 */
export const RELATIONSHIP_DEFINITIONS = [
  {
    id: "storage-pressure",
    title: "Storage pressure signals",
    kind: "shared-resource-class",
    codes: [
      "disk/full", "inodes/full", "cache/large", "cache/trash",
      "journald/large", "containerdisk/high", "containerdisk/warn", "boot/full",
    ],
    summary: "These findings all describe storage capacity or consumption. They may refer to different filesystems or mounts.",
    limitation: "Related by inspected resource class only; this is not a confirmed shared root cause. Compare the mount points and evidence before treating them as one problem.",
  },
  {
    id: "memory-pressure",
    title: "Memory pressure signals",
    kind: "shared-resource-class",
    codes: ["memory/low", "processes/warn", "processes/high", "zram/full", "oom/kills"],
    summary: "These findings describe memory availability, consumer concentration, swap pressure or prior OOM kills.",
    limitation: "Observed in the same report only; timing and causes may differ. The evidence does not prove that one finding caused another.",
  },
  {
    id: "service-lifecycle",
    title: "Service and timer lifecycle",
    kind: "shared-subsystem",
    codes: ["services/failed", "services/restart-loop", "timers/broken"],
    summary: "These findings come from systemd service and timer state.",
    limitation: "The findings may involve different units; compare the unit names in the evidence before treating them as one incident.",
  },
  {
    id: "ssh-access-policy",
    title: "SSH access policy",
    kind: "shared-configuration",
    codes: ["ssh/root-login", "ssh/root-password"],
    summary: "These findings come from the same SSH configuration inspection scope.",
    limitation: "The exact effective directives are listed in each finding's evidence; changing one setting can affect the other.",
  },
  {
    id: "graphics-rendering",
    title: "Graphics stack observations",
    kind: "shared-subsystem",
    codes: [
      "gpu/nvidia-missing", "gpu/amd-missing", "gpu/nouveau", "gpu/software-rendering",
      "wayland/software-rendering", "wayland/no-compositor",
      "gpu-errors/xid", "gpu-errors/ring", "gpu-errors/reset", "gpu-errors/fault",
      "gpu-errors/hang", "gpu-usage/vram-full",
    ],
    summary: "These findings concern the GPU driver, display session or GPU workload in the same report.",
    limitation: "Shared subsystem only; driver, session and workload findings can have independent causes.",
  },
  {
    id: "pending-maintenance",
    title: "Pending maintenance actions",
    kind: "same-action-context",
    codes: [
      "updates/pending", "flatpak/pending", "snap/pending", "firmware/pending",
      "ostree/staged", "reboot/required",
    ],
    summary: "These findings describe pending updates or a pending reboot from independent package/firmware mechanisms.",
    limitation: "Grouped to help plan maintenance; one pending update source does not cause another, and each item may need its own verification.",
  },
];

const MEMBER_FIELDS = ["id", "code", "check", "title", "severity", "provenance", "evidence"];
const SEVERITIES = new Set(["high", "medium", "info"]);
const EVIDENCE_STATUSES = new Set([
  "VERIFIED", "UNVERIFIED", "INCOMPLETE", "SKIPPED", "FAILED_TO_EXECUTE", "NOT_APPLICABLE",
]);

function memberOf(f) {
  const status = f.interpretation && typeof f.interpretation.evidenceStatus === "string"
    && EVIDENCE_STATUSES.has(f.interpretation.evidenceStatus)
    ? f.interpretation.evidenceStatus : null;
  return {
    findingId: Number.isInteger(f.id) ? f.id : null,
    code: typeof f.code === "string" ? f.code : null,
    check: typeof f.check === "string" ? f.check : null,
    title: typeof f.title === "string" ? f.title : null,
    severity: SEVERITIES.has(f.severity) ? f.severity : null,
    provenance: f.provenance === "VERIFIED" ? "VERIFIED" : "UNVERIFIED",
    evidenceStatus: status,
    evidence: typeof f.evidence === "string" ? f.evidence : null,
  };
}

/**
 * Build relationship groups from the canonical, non-folded findings. A group
 * is emitted only when at least two findings match, so a lone finding is
 * never dressed up as a relationship.
 */
export function buildRelationships(findings) {
  const list = Array.isArray(findings) ? findings.filter((f) => f && typeof f === "object") : [];
  if (list.length < 2) return [];
  const groups = [];
  for (const def of RELATIONSHIP_DEFINITIONS) {
    const wanted = new Set(def.codes);
    const members = list.filter((f) => typeof f.code === "string" && wanted.has(f.code));
    if (members.length < 2) continue;
    groups.push({
      id: def.id,
      title: def.title,
      kind: def.kind,
      summary: def.summary,
      limitation: def.limitation,
      memberCount: members.length,
      codes: [...new Set(members.map((m) => m.code))],
      members: members.map(memberOf),
    });
  }
  return groups;
}

/** Relationship groups that include at least one member code matching a finding. */
export function relationshipsForFinding(findings, finding) {
  const code = finding && typeof finding.code === "string" ? finding.code : null;
  if (!code) return [];
  return buildRelationships(findings).filter((group) => group.members.some((m) => m.code === code));
}

export { MEMBER_FIELDS };
