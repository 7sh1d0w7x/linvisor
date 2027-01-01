# Vendored upstream license texts

These files are copied verbatim from upstream sources for components whose
published crate archives did not include a standalone license file, plus the
Node.js license text for the pinned desktop runtime. They are inputs to
`scripts/generate-license-notices.mjs`; the generator deduplicates license
texts into `licensing/license-texts.json` and `THIRD-PARTY-NOTICES.md`.

| Local file | Upstream source | Revision / release | SHA-256 |
|---|---|---|---|
| `node-v22.23.2/LICENSE` | https://raw.githubusercontent.com/nodejs/node/v22.23.2/LICENSE | Node.js v22.23.2 | `c738ae413cf561f174e34f6961f8ca458aae2369a73640dda6234c629b98bcc4` |
| `alloc-stdlib-0.3.0/LICENSE` | https://raw.githubusercontent.com/dropbox/rust-alloc-no-stdlib/0a81fd6928ea3b33c8cd484aa4575d50ffb98012/LICENSE | crate `alloc-stdlib` 0.3.0 VCS revision | `c0c56f26d9c051cac4d200c34c84e7ae9aaa853e01a982a1df08b09931e518ae` |
| `dlopen2-0.8.2/LICENSE` | https://raw.githubusercontent.com/OpenByteDev/dlopen2/cc80e4a0a90d499b677fdf7743699b4b3a43a989/LICENSE | crate `dlopen2` 0.8.2 VCS revision | `39fa265207450e77c62e90c5594a06c085b655d8374c7ced4bf7894b6bd95dd2` |
| `dlopen2_derive-0.4.3/LICENSE` | https://raw.githubusercontent.com/OpenByteDev/dlopen2/cc80e4a0a90d499b677fdf7743699b4b3a43a989/LICENSE | crate `dlopen2_derive` 0.4.3 VCS revision (shared repository) | `39fa265207450e77c62e90c5594a06c085b655d8374c7ced4bf7894b6bd95dd2` |
| `selectors-0.38.0/LICENSE` | https://www.mozilla.org/media/MPL/2.0/index.txt | Mozilla Public License 2.0 canonical text | `3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04` |
| `tauri-plugin-2.7.2/LICENSE-APACHE-2.0` | https://raw.githubusercontent.com/tauri-apps/tauri/59b63ab500da9859f12d8888c3298bc29bba0b92/LICENSE-APACHE-2.0 | crate `tauri-plugin` 2.7.2 VCS revision | `0d542e0c8804e39aa7f37eb00da5a762149dc682d7829451287e11b938e94594` |
| `tauri-plugin-2.7.2/LICENSE-MIT` | https://raw.githubusercontent.com/tauri-apps/tauri/59b63ab500da9859f12d8888c3298bc29bba0b92/LICENSE-MIT | crate `tauri-plugin` 2.7.2 VCS revision | `9dd42ea92cff2ede5cd477cbfcce051b2d0115c0ac7f368ee88cb545055dff1d` |
| `libappindicator-sys-0.9.0/LICENSE-APACHE` | https://raw.githubusercontent.com/tauri-apps/libappindicator-rs/eafd1e3682a1247f595410266091e9684021cb6f/LICENSE-APACHE | crate `libappindicator-sys` 0.9.0 VCS revision | `a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2` |
| `libappindicator-sys-0.9.0/LICENSE-MIT` | https://raw.githubusercontent.com/tauri-apps/libappindicator-rs/eafd1e3682a1247f595410266091e9684021cb6f/LICENSE-MIT | crate `libappindicator-sys` 0.9.0 VCS revision | `eb227437252b2a7a9c1fc342c93ade1f3d7ce38cc6dd754f613db07d53ceff0b` |

The files are used only as license text evidence; no third-party source code is
copied into LinVisor.
