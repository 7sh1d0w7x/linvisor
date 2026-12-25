// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Optional LinVisor Pro module discovery and the Pro API v1 contract.
 *
 * Pro is a separate, proprietary distribution — it is NOT part of this
 * repository (open-core). This loader is the ONLY bridge: it looks for an
 * installed Pro module and, when found, asks it to register itself against
 * the core primitives (dependency injection, so the private package never
 * imports core file paths).
 *
 * Discovery order:
 *   1. $LINVISOR_PRO_MODULE — path to the module's entry file (handy for
 *      air-gapped installs and tests)
 *   2. "@linvisor/pro" — the installed npm package, with
 *      "@linux-doctor/pro" as a rename-compatible fallback
 *
 * With neither present the run simply proceeds as the free edition; a missing
 * module is silent (that is the default state of the world), while an
 * explicitly-requested module that fails to load surfaces its error.
 *
 * Pro API v1 is versioned independently from the product/package version:
 *   - `CORE_API.apiVersion` / `PRO_API_VERSION` guard the add-on contract;
 *   - `CORE_API.coreVersion` is the synchronized LinVisor product version.
 * A module must declare both `apiVersion: 1` and the matching `coreVersion`
 * (and expose full evidence-contract metadata on every check). Incompatible
 * or malformed modules are rejected without affecting the Free edition.
 */
import { readFileSync } from "node:fs";
import { run, lines, num, shq, journalLines, parseSize, fmtBytes, plural, TIMEOUT_MS } from "./utils.js";
import { defineCheck, ALL_KINDS } from "./checks/define.js";
import {
  checkOutcome,
  probeFailureReason,
  chooseFailureReason,
  detectContainer,
  kernelLogSource,
  kernelLogReadable,
} from "./checks/shared.js";
import { checks as BUILTIN_CHECKS } from "./checks/index.js";
import { checkFingerprint } from "./assessment.js";
import { configuredKey } from "./config.js";
import { finding } from "./findings.js";
import { envValue } from "./env.js";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

/** Pro add-on contract version. Independent from the product version. */
export const PRO_API_VERSION = 1;

/** Product/package version of this core, synchronized with the Pro package. */
export const CORE_VERSION = pkg.version;

/** Primitives handed to the Pro module so it never imports core paths. */
export const CORE_API = Object.freeze({
  apiVersion: PRO_API_VERSION,
  coreVersion: CORE_VERSION,
  run,
  lines,
  num,
  shq,
  journalLines,
  parseSize,
  fmtBytes,
  plural,
  TIMEOUT_MS,
  defineCheck,
  finding,
  checkOutcome,
  probeFailureReason,
  chooseFailureReason,
  detectContainer,
  kernelLogSource,
  kernelLogReadable,
  configuredKey,
});

const BUILTIN_CHECK_IDS = new Set(BUILTIN_CHECKS.map((c) => c.id));

const state = {
  loaded: false,
  loading: null,
  checks: [],
  licensing: null,
  error: null,
};

/** Test hook: forget any previously loaded module. */
export function resetProState() {
  state.loaded = false;
  state.loading = null;
  state.checks = [];
  state.licensing = null;
  state.error = null;
}

/** Read-only view of the loader state (used by src/license.js). */
export function proState() {
  return state;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function summarizeError(err) {
  const raw = err && typeof err === "object" && "message" in err ? err.message : err;
  return String(raw ?? "unknown error")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 500) || "unknown error";
}

function isMissingModuleError(err, spec) {
  if (err?.code !== "ERR_MODULE_NOT_FOUND") return false;
  const message = String(err?.message || "");
  if (spec.startsWith(".") || spec.startsWith("/") || spec.startsWith("file:")) {
    return message.includes(spec);
  }
  return message.includes(`'${spec}'`) || message.includes(`"${spec}"`) || message.includes(` ${spec} `);
}

function ownValue(obj, name) {
  if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return undefined;
  return Object.prototype.hasOwnProperty.call(obj, name) ? obj[name] : undefined;
}

function collectDeclared(api, mod, names) {
  const found = [];
  for (const name of names) {
    const fromApi = ownValue(api, name);
    if (fromApi !== undefined) found.push([`init() result ${name}`, fromApi]);
    const fromMod = ownValue(mod, name);
    if (fromMod !== undefined) found.push([`module export ${name}`, fromMod]);
  }
  return found;
}

function requireDeclared(api, mod, names, label) {
  const found = collectDeclared(api, mod, names);
  if (found.length === 0) throw new Error(`Pro module must declare ${label} (${names[0]})`);
  const value = found[0][1];
  for (const [source, candidate] of found.slice(1)) {
    if (candidate !== value) {
      throw new Error(`Pro module declares conflicting ${label} values (${found[0][0]} vs ${source})`);
    }
  }
  return value;
}

/**
 * Validate one Pro check against the Free evidence contract. Pro checks must
 * carry explicit metadata so they can participate in identity, history and
 * authoritative completeness exactly like a migrated built-in check.
 */
function validateProCheck(c, seenIds) {
  if (!isPlainObject(c)) throw new Error("Pro module exposed an invalid check: not an object");
  if (typeof c.id !== "string" || c.id.trim() === "") {
    throw new Error("Pro module exposed a check without a non-empty id");
  }
  const id = c.id;
  if (typeof c.run !== "function") throw new Error(`Pro check "${id}" must expose run(ctx)`);
  if (typeof c.title !== "string" || c.title.trim() === "") {
    throw new Error(`Pro check "${id}" must have a non-empty title`);
  }
  if (typeof c.category !== "string" || c.category.trim() === "") {
    throw new Error(`Pro check "${id}" must have a category`);
  }
  if (!Array.isArray(c.appliesTo) || c.appliesTo.length === 0
    || c.appliesTo.some((kind) => !ALL_KINDS.includes(kind))) {
    throw new Error(`Pro check "${id}" must declare appliesTo using desktop, laptop or server`);
  }
  if (c.premium !== undefined && typeof c.premium !== "boolean") {
    throw new Error(`Pro check "${id}" has an invalid premium flag`);
  }
  if (c.skipOnAtomic !== undefined && typeof c.skipOnAtomic !== "boolean") {
    throw new Error(`Pro check "${id}" has an invalid skipOnAtomic flag`);
  }
  if (c.atomicReason !== undefined && typeof c.atomicReason !== "string") {
    throw new Error(`Pro check "${id}" has an invalid atomicReason`);
  }
  if (!Array.isArray(c.requiredSources)) {
    throw new Error(`Pro check "${id}" must declare requiredSources as an array of strings`);
  }
  if (!Array.isArray(c.optionalSources)) {
    throw new Error(`Pro check "${id}" must declare optionalSources as an array of strings`);
  }
  try {
    checkFingerprint(c);
  } catch (err) {
    throw new Error(`Pro check "${id}" has invalid evidence contract metadata: ${summarizeError(err)}`);
  }
  if (BUILTIN_CHECK_IDS.has(id)) {
    throw new Error(`Pro check "${id}" collides with a built-in check`);
  }
  if (seenIds.has(id)) throw new Error(`Pro module exposes duplicate check id "${id}"`);
  seenIds.add(id);
}

function validateProModuleSync(api, mod) {
  const apiVersion = requireDeclared(api, mod, ["apiVersion", "PRO_API_VERSION"], "Pro API version");
  if (apiVersion !== PRO_API_VERSION) {
    throw new Error(
      `Pro module API version ${JSON.stringify(apiVersion)} is incompatible with PRO_API_VERSION=${PRO_API_VERSION}`
    );
  }
  const coreVersion = requireDeclared(api, mod, ["coreVersion", "productVersion", "version"], "coreVersion (synchronized product version)");
  if (typeof coreVersion !== "string" || coreVersion.trim() === "") {
    throw new Error("Pro module coreVersion must be a non-empty string");
  }
  if (coreVersion !== CORE_VERSION) {
    throw new Error(
      `Pro module coreVersion "${coreVersion}" does not match LinVisor ${CORE_VERSION}; Free and Pro product versions must be synchronized`
    );
  }
  if (!Array.isArray(api.checks)) throw new Error("Pro module must expose { checks: [...] } via init()");
  const seenIds = new Set();
  for (const c of api.checks) validateProCheck(c, seenIds);

  if (!isPlainObject(api.licensing)) throw new Error("Pro module must expose a licensing object via init()");
  if (typeof api.licensing.info !== "function") {
    throw new Error("Pro licensing interface must expose info(key)");
  }
  if (api.licensing.isActive !== undefined && typeof api.licensing.isActive !== "function") {
    throw new Error("Pro licensing.isActive must be a function when provided");
  }
  return { checks: api.checks, licensing: api.licensing };
}

async function validateProModule(mod) {
  if (!mod || typeof mod.init !== "function") {
    throw new Error("Pro module must export init(core)");
  }
  const api = await mod.init(CORE_API);
  if (!isPlainObject(api)) {
    throw new Error("Pro module init() must return an object { checks, licensing }");
  }
  return validateProModuleSync(api, mod);
}

/**
 * Attempt to load the Pro module (once per process). Never throws — a broken,
 * incompatible or absent Pro install must degrade to the free edition, not
 * break a run.
 */
export async function loadProModule() {
  if (state.loaded) return state;
  if (state.loading) return state.loading;
  state.loading = (async () => {
    state.checks = [];
    state.licensing = null;
    state.error = null;

    const explicit = envValue("PRO_MODULE");
    const specs = explicit ? [explicit] : ["@linvisor/pro", "@linux-doctor/pro"];
    let lastError = null;
    let lastSpec = null;
    for (const spec of specs) {
      let mod;
      try {
        mod = await import(spec);
      } catch (err) {
        // A missing default package is the normal free-edition world; try the
        // legacy alias, or stay silent when neither is installed.
        if (!explicit && isMissingModuleError(err, spec)) continue;
        lastError = err;
        lastSpec = spec;
        break;
      }
      lastSpec = spec;
      try {
        const accepted = await validateProModule(mod);
        state.checks = accepted.checks;
        state.licensing = accepted.licensing;
        state.loaded = true;
        return state;
      } catch (err) {
        lastError = err;
        break;
      }
    }
    if (explicit) {
      state.error = `${summarizeError(lastError)} (LINVISOR_PRO_MODULE=${explicit})`;
    } else if (lastError) {
      state.error = `${summarizeError(lastError)}${lastSpec ? ` (Pro module ${lastSpec})` : ""}`;
    }
    state.loaded = true;
    return state;
  })();
  try {
    return await state.loading;
  } finally {
    state.loading = null;
  }
}
