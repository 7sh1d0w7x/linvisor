// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Long-running premium loop control.
 *
 * Authorization is re-evaluated at each cycle boundary (and before every
 * premium side effect inside the cycle). Sleep is capped at the current
 * authorization expiry so an expiring license stops the loop promptly without
 * polling every second. Generic callbacks keep this host-independent/testable.
 */
import { authorizationWaitMs } from "./license.js";

export async function runAuthorizedDaemon({
  intervalMs,
  authorize,
  cycle,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  now = Date.now,
} = {}) {
  if (!Number.isFinite(intervalMs) || intervalMs <= 0) {
    throw new TypeError("intervalMs must be a positive number");
  }
  if (typeof authorize !== "function") throw new TypeError("authorize must be a function");
  if (typeof cycle !== "function") throw new TypeError("cycle must be a function");
  if (typeof sleep !== "function") throw new TypeError("sleep must be a function");
  if (typeof now !== "function") throw new TypeError("now must be a function");

  for (;;) {
    let auth;
    try {
      auth = authorize();
    } catch {
      auth = { allowed: false, reason: "license authorization check failed", expiresAt: null };
    }
    if (!auth || auth.allowed !== true) {
      return {
        stopped: true,
        reason: auth?.reason || "license is not active",
        expiresAt: auth?.expiresAt ?? null,
      };
    }

    let result;
    try {
      result = await cycle(auth);
    } catch (err) {
      return {
        stopped: true,
        reason: err && err.message ? err.message : "cycle failed",
        expiresAt: auth.expiresAt ?? null,
      };
    }
    if (result && result.stop === true) {
      const lost = result.authorization && result.authorization.allowed !== true
        ? result.authorization
        : null;
      return {
        stopped: true,
        reason: lost?.reason || result.reason || "license is not active",
        expiresAt: lost?.expiresAt ?? auth.expiresAt ?? null,
      };
    }

    let current;
    try {
      current = now();
    } catch {
      current = Date.now();
    }
    const delay = authorizationWaitMs(intervalMs, auth.expiresAt, current);
    if (delay <= 0) {
      return {
        stopped: true,
        reason: "license authorization expired",
        expiresAt: auth.expiresAt ?? null,
      };
    }
    await sleep(delay);
  }
}
