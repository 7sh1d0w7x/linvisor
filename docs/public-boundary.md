# Community public boundary

LinVisor Community is GPL-3.0-or-later and is distributed through Git, npm
and Tauri desktop bundles. Private commercial work lives outside this
repository. The public-boundary guard keeps those worlds separate without
treating every mention of a paid tier as private code.

The policy is part of the repository (`scripts/public-boundary-lib.mjs`) and
is enforced by tests and CI. It is a forward-looking leakage guard, not a
change to any licence or historical commit.

## What is checked

The guard covers four boundaries:

- **Git repository / staged index** — tracked paths and file contents, plus
  staged Git blobs (including renames, spaces and Unicode paths).
- **npm package** — the exact file list returned by
  `npm pack --dry-run --json`, checked against `package.json#files`, with
  required CLI, GUI and diagnostic entrypoints verified.
- **Tauri desktop bundle** — `tauri.conf.json`, `frontendDist`, bundled
  `bundle.resources`, icons, Linux desktop assets, capabilities, Rust shell
  inputs, and static inspection of build/packaging scripts for dynamic copies.
- **CI and release publication** — a dedicated pull-request/push job runs the
  guard, and release packaging jobs run it before building or publishing
  artifacts.

It blocks structured private paths, private documents, credential/key
artifacts, and high-confidence private implementation signatures. It is not a
word blacklist: public files named `src/pro.js`, `src/license.js` or
`src/fleet.js`, the public Pro API v1 contract, public entitlement interfaces,
diagnostics, GUI/CLI code and documentation mentioning commercial editions are
valid Community material.

## Classification and review

- **Public** — Community diagnostics, CLI, GUI, public documentation and tests,
  existing GPL code, the public Pro API v1 loader and public entitlement/fleet
  interfaces. These are not blocked merely for containing words such as
  `pro`, `license`, `fleet` or `premium`.
- **Private** — commercial implementations, private licensing/signing
  material, enterprise receivers/operations, internal strategy or pricing
  material, signing keys and commercial-only fixtures. Keep this material in
  its private location, never in this tree.
- **Mixed** — shared interfaces or GUI hooks with an integration point into a
  paid offering. Changing how a mixed component is distributed needs owner
  review and a narrow, tested classification decision before it changes.

Classification exceptions are explicit and reviewed in the policy file. There
is no runtime allowlist file or environment override; a policy change or
exception is a visible code change reviewed like any other security change.
The public scrubber regression tests intentionally contain synthetic
key-shaped strings to test redaction, and the open-core guard test names its
detection patterns; those are the only narrow documented exceptions.

## Running locally

```bash
# Repository + npm package + Tauri resources (what CI runs)
npm run check:public-boundary

# Individual boundaries
node scripts/check-public-boundary.mjs --staged
node scripts/check-public-boundary.mjs --repository
node scripts/check-public-boundary.mjs --npm
node scripts/check-public-boundary.mjs --tauri

# Built-in synthetic policy checks
node scripts/check-public-boundary.mjs --self-test
```

`--staged` reads the actual staged blobs from the Git index, so it catches a
private file even if the working-tree copy was changed back afterwards. Use it
after `git add` and before committing.

Exit codes are stable: `0` clean, `1` confirmed policy violation(s), and `2`
the scanner could not run reliably (missing tool, malformed configuration,
unsupported pattern, or another fail-closed error). Findings are sorted and
printed as `VIOLATION [boundary/rule] path: reason`; errors go to stderr.

An optional `--root <dir>` lets tests and maintainers scan another checkout or
fixture. Modes only inspect the selected repository/index, npm-packed files,
or Tauri-configured resources — never arbitrary home directories or external
archives.

## CI and release enforcement

`.github/workflows/ci.yml` runs the repository, npm and Tauri checks on pushes
and pull requests, before the existing test/build jobs, with read-only
permissions. `.github/workflows/release.yml` runs the same guard in release
packaging jobs before tarballs, desktop bundles or npm publication. No new
external service or dependency is required: the guard uses Node built-ins,
Git and npm.

## Adding legitimate public resources

1. Keep new Community source under existing public locations (`src/`,
   `src/checks/`, `src-gui/`, `bin/`, public `docs/`).
2. If it belongs in the npm package, declare it through `package.json#files`
   and keep the CLI, GUI and diagnostic entrypoints included. The guard checks
   required entrypoints, not a fixed file count.
3. If it belongs in the Tauri bundle, declare it with a relative source path
   inside this repository and a safe destination. Build scripts must reference
   only public paths; generated runtime files need a declared producer script.
4. Public documentation may describe the commercial editions, the public
   Pro API v1 interface and integration points. Do not paste internal
   implementation, private pricing or customer material into docs or fixtures.
5. Use synthetic temporary fixtures in tests. Never commit real keys, private
   source snapshots or private commercial documents.

If a legitimate file trips the guard, do not weaken the rule broadly or add an
environment bypass. Open a reviewable change that narrows the signature or
adds a tested, documented exception for that public path, and keep the
negative coverage for the real private case.

## Limits

This guard is designed to catch accidental leakage and defined policy
violations. It does not claim to stop a deliberate malicious insider,
obfuscated code, staged data exfiltration or every possible extraction
technique. Preserve the public/private boundary in review and release access
controls as well.
