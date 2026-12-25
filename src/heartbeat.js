// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Pro dead-man's switch: after every completed run, ping a heartbeat URL
 * (Healthchecks.io, BetterStack, or any URL that alerts on silence). The
 * monitor that watches the watchers — if the timer is deleted, the box goes
 * offline, or the run itself breaks, the pings stop and the external service
 * raises through its own notification path.
 *
 * The ping is a bare GET with no body: unlike --alert/--push it carries no
 * findings, no hostname, no score — liveness only, so there is nothing
 * sensitive to leak. URL shape is validated with the same guard as --push
 * and --alert; a failed ping throws and the caller treats it as a warning,
 * never a changed exit code.
 */
import { validatePushUrl } from "./fleet.js";
import { featureAuthorization, PRO_ENTITLEMENTS } from "./license.js";

/** GET the heartbeat URL. Throws on network or HTTP errors.
 *  Low-level transport only — CLI paths must use pingHeartbeatIfAuthorized(). */
export async function pingHeartbeat(url, { allowPrivate = false } = {}) {
  const err = validatePushUrl(url, { allowPrivate });
  if (err) throw new Error(err.replace(/^--push /, ""));
  const res = await fetch(url.trim(), {
    method: "GET",
    signal: AbortSignal.timeout(10000),
    redirect: "error",
  });
  if (!res.ok) throw new Error(`heartbeat endpoint responded ${res.status}`);
  return res;
}

/**
 * Execution-boundary wrapper for the Pro heartbeat entitlement.
 * Re-evaluates the verified license immediately before any network send.
 */
export async function pingHeartbeatIfAuthorized(url, options = {}) {
  const auth = featureAuthorization(PRO_ENTITLEMENTS.HEARTBEAT);
  if (!auth.allowed) return { skipped: true, reason: auth.reason };
  await pingHeartbeat(url, options);
  return { skipped: false, reason: null };
}
