# Distribution compliance and notices

This page documents how LinVisor builds, packages and verifies licensing and
third-party attribution materials. It is a technical packaging document, not
legal advice. Passing the checks below is evidence that the configured files
and generated notices are present; it is not a legal compliance certification.

## Authoritative sources and generated files

| File | Role |
|---|---|
| `licensing/inventory.json` | Authoritative inventory: every Cargo lockfile crate, npm lock entry, pinned Node runtime, embedded font, runtime system dependency and project asset group. Each entry records exact version, license expression, distribution status, direct/transitive relationship, attribution and (for distributed components) license text references. |
| `licensing/license-texts.json` | Deduplicated full license texts keyed by SHA-256. Identical texts are stored once; every text records its source evidence. |
| `licensing/upstream/` | Vendored upstream license files for components whose published crate archives omitted a standalone license file, plus the pinned Node.js LICENSE; provenance and hashes are recorded in `licensing/upstream/README.md`. |
| `THIRD-PARTY-NOTICES.md` | Generated human-readable notices: component tables, attribution, explicit distributed vs build-only vs lockfile-only status, runtime system dependency notes, unresolved items and deduplicated full license texts. |
| `licensing/linvisor.copyright` | Generated Debian-format copyright file installed as `/usr/share/doc/linvisor/copyright`; includes upstream copyright, full GPLv3 project license text, Node/font/compiled-crate attribution and source references. Full third-party license texts are installed alongside it in `THIRD-PARTY-NOTICES.md`. |
| `scripts/generate-license-notices.mjs` | Reproducible generator/validator CLI (no third-party dependencies). |
| `scripts/check-distribution-artifacts.mjs` | Inspects final artifacts and fails closed if required licensing materials, expected Community files or bundled runtime components are missing or stale. |

The root `LICENSE` is not replaced or regenerated. LinVisor's Community
licensing model is unchanged.

## Inventory method and distribution categories

`node scripts/generate-license-notices.mjs --refresh-inventory` refreshes the
inventory from:

- `src-tauri/Cargo.lock` and local Cargo metadata/crate license files (plus
  `licensing/upstream/` for crate archives that omit a license file);
- `package-lock.json` (npm runtime dependencies are zero; `@tauri-apps/cli`
  and its platform packages are build-only);
- `scripts/fetch-node-runtime.mjs` (`NODE_VERSION`, currently `v22.23.2`) and
  the vendored Node LICENSE;
- `src-gui/fonts/` (subsetted Inter and JetBrains Mono WOFF plus SIL OFL 1.1
  texts);
- the runtime system dependency list and project asset list in the generator.

Components are classified explicitly:

1. **Bundled runtime** — the pinned Node.js binary placed at `runtime/node` in
   desktop packages (`deb`, `rpm`, `AppImage`).
2. **Embedded assets** — subsetted Inter and JetBrains Mono WOFF files embedded
   in `src-gui/index.html` (all artifacts containing that HTML, including npm).
3. **Compiled dependencies** — the non-build, non-proc-macro Linux Cargo graph
   compiled into `linvisor-app` (280 crates in the current inventory: 7 direct,
   273 transitive). Full license texts and attribution are included.
4. **Build-only dependencies** — build scripts, build-dependencies, proc-macro
   crates and npm CLI build tools. They are executed during the build but are
   not redistributed in the application; they are listed separately and are
   not represented as shipped components.
5. **Lockfile-only platform dependencies** — crates present in `Cargo.lock`
   for non-Linux targets; listed separately as not distributed on Linux.
6. **Runtime system dependencies** — native libraries supplied by the target
   distribution (or copied into the AppImage from its Fedora build image), and
   the host Node.js requirement for CLI/npm users. They are listed with source
   and known limitations rather than treated as vendored packages.

The generator fails closed on malformed inventory, missing license texts for
distributed components, missing attribution, unknown/unapproved SPDX
identifiers, missing root `LICENSE`, lockfile/version mismatches or stale
generated outputs. `--check` is offline and deterministic; it does not require
Cargo or network access.

## Distribution artifact matrix

| Artifact | Build command / producer | Contents relevant to licensing | Verification |
|---|---|---|---|
| **npm tarball** | `npm pack` (release `cli` job; manual `npm publish` disabled pending trusted publisher) | `LICENSE`, `THIRD-PARTY-NOTICES.md`, `docs/distribution-compliance.md`, JS source, embedded fonts/OFL text. No bundled Node runtime and no compiled Rust binary. | `node scripts/check-distribution-artifacts.mjs npm <tgz>` checks required files and exact generated content. |
| **Source archive / Git tag** | GitHub tag/repository or `git archive`; `source` validation uses `git archive --format=tar <ref>` | Full tracked source, `LICENSE`, generated notices/copyright, `licensing/` inventory and license texts, vendored upstream license files, build scripts, `package-lock.json`, `src-tauri/Cargo.lock`, `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`, font license texts. | `node scripts/check-distribution-artifacts.mjs source --git-ref <ref>` and `npm run check:licenses`. |
| **Debian `.deb`** | `npx tauri build --bundles deb,rpm` in `gui-deb-rpm` job | `/usr/share/doc/linvisor/copyright`, `/usr/share/doc/linvisor/THIRD-PARTY-NOTICES.md`, `/usr/share/doc/linvisor/LICENSE`, `/usr/share/doc/linvisor/distribution-compliance.md`; Node `runtime/node`; compiled `linvisor-app`; embedded fonts/OFL; JS resources. Native libs are system dependencies declared in Debian control. | `dpkg-deb -I` / `-c` in workflow plus `node scripts/check-distribution-artifacts.mjs deb <deb>` (portable ar/tar parser, no `dpkg-deb` required by the check itself). |
| **RPM `.rpm`** | Same `npx tauri build --bundles deb,rpm` job | Same documentation paths under `/usr/share/doc/linvisor/`; Node `runtime/node`; compiled binary; embedded fonts/OFL; JS resources. Native libs are system package requirements. | `rpm -qlp` / `rpm -qpl` plus `node scripts/check-distribution-artifacts.mjs rpm <rpm>` (uses `rpm2cpio` to inspect the payload). |
| **AppImage** | `npx tauri build -v --bundles appimage` in `gui-appimage` job, then repack/re-sign | Same documentation paths inside the AppDir (`usr/share/doc/linvisor/...`); Node `runtime/node`; compiled binary; embedded fonts/OFL; JS resources; native libraries copied by Tauri/linuxdeploy from the Fedora build environment. | `node scripts/check-distribution-artifacts.mjs appimage <AppImage>` extracts with `--appimage-extract` and validates the final content (or validates an extracted AppDir in tests). |
| **AUR / Alpine / OBS RPM packaging metadata** | Packaging specs under `packaging/` (manual downstream channels; source is the npm/release tarball) | Install `LICENSE`, `THIRD-PARTY-NOTICES.md` and the runtime source; Node is a distribution dependency on these channels (`depends`/`Requires`), not bundled. | Covered by the npm/source checks; downstream package managers remain responsible for their own package metadata. |

## Rebuilding and checking locally

```bash
# Validate inventory, lockfiles and generated outputs (deterministic/offline)
npm run check:licenses

# Regenerate notices/copyright from the committed inventory after editing it
node scripts/generate-license-notices.mjs --write

# Maintainer-only: refresh inventory + license texts from Cargo registry/lockfile
node scripts/generate-license-notices.mjs --refresh-inventory

# Validate the working tree as source distribution
node scripts/check-distribution-artifacts.mjs source

# Validate built artifacts
npm pack --pack-destination /tmp/linvisor-pack
node scripts/check-distribution-artifacts.mjs npm /tmp/linvisor-pack/linvisor-*.tgz
node scripts/check-distribution-artifacts.mjs deb path/to/LinVisor_*.deb
node scripts/check-distribution-artifacts.mjs rpm path/to/LinVisor-*.rpm
node scripts/check-distribution-artifacts.mjs appimage path/to/LinVisor_*.AppImage
```

The release workflow runs `check:licenses`, source-archive validation, the
Public Boundary Guard and the relevant artifact validators before publishing
or attaching any artifact. Checks are fail-closed and do not weaken existing
pinned Actions or least-privilege permissions.

## Corresponding source and GPL notes

- LinVisor's application source is GPL-3.0-or-later. The source URL is
  `https://github.com/7sh1d0w7x/linvisor`; source corresponding to a binary
  build is the matching Git tag/release source tree (which contains build
  scripts, lockfiles, vendored upstream license texts and generated licensing
  materials).
- GitHub's automatically generated source archives are a convenience channel,
  not by themselves proof that every required file is present. The release
  workflow therefore checks an explicit `git archive --format=tar` of the
  pushed tag/commit for the required source/build/licensing files and rejects
  mismatches with the generated notices.
- The Debian copyright file and `THIRD-PARTY-NOTICES.md` identify the upstream
  source and license texts; third-party crates are available from their
  upstream repositories/crates.io as recorded in `licensing/inventory.json`
  and `licensing/upstream/README.md`.
- The generated materials and automated checks are technical evidence only;
  they do not assert that every legal obligation has been independently
  adjudicated. Existing v0.9.2 release assets were not modified or
  retroactively repaired.

## Historical v0.9.2 artifact baseline (not modified)

The already-published v0.9.2 assets were inspected read-only and are not
modified or retroactively repaired by this change:

- `Linux.Doctor_0.9.2_amd64.deb` (SHA-256
  `71966f496782743fe8fe919f376cf682e35a826dcc91cf77c7059c7ab29448df`) had
  107 files, including 96 JavaScript source files and a 124,836,408-byte
  bundled `runtime/node`, but no `LICENSE`, `COPYING`, `NOTICE`, README or
  `/usr/share/doc/linvisor/` licensing files, and no embedded font OFL notice.
- The published `linvisor@0.9.2` npm tarball included `LICENSE`,
  `COMMERCIAL-LICENSE.md` and `docs/licensing.md`; v0.9.2 artifacts did not
  include the newer WOFF font binaries or their embedded OFL notice.
- Those v0.9.2 artifacts predate this distribution-notice mechanism. The new
  checks apply to future builds and reject artifacts generated without the
  required documentation.

## Known limitations and unresolved legal questions

1. **MPL-2.0 crates:** `cssparser`, `cssparser-macros`, `dtoa-short`,
   `option-ext` and `selectors` declare MPL-2.0. Full license texts and notices
   are included, but file-level copyleft/source obligations for the compiled
   binary require qualified legal review.
2. **Native libraries in the AppImage:** Tauri/linuxdeploy copies selected
   native shared libraries (WebKitGTK, GTK and transitive libraries) from the
   Fedora build image into the AppImage. The inventory records the principal
   runtime system dependencies and flags their limitations; exact package
   versions and complete native notice/source obligations require
   build-environment inventory and legal review before any legal compliance
   claim.
3. **Node.js bundled runtime:** The upstream Node.js `LICENSE` includes many
   bundled third-party component licenses and is included in full in
   `THIRD-PARTY-NOTICES.md`; legal review of notice/source scope for the
   bundled runtime remains advisable.
4. **Font versions:** The subsetted WOFF files do not record an upstream
   version; attribution relies on the bundled SIL OFL 1.1 texts and WOFF
   SHA-256 identifiers.
5. **Attribution gaps in upstream crate metadata:** A few published crate
   archives omit a standalone license file; `licensing/upstream/` records the
   pinned upstream files used. One or more crate metadata sets omit a stated
   copyright holder; these are flagged in `licensing/inventory.json` and the
   notices rather than silently invented.
6. **Downstream package repositories:** AUR/Alpine/OBS packaging metadata is
   maintained separately; a passing repository test does not replace
   downstream repository review or legal counsel's review of the overall
   distribution model.
