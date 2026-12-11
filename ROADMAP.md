# SSD Sentinel Roadmap

> **Status:** Active planning document for [`yuefdev/ssd-sentinel`](https://github.com/yuefdev/ssd-sentinel) (baseline: `v1.12.0`).  
> **Guiding Principle:** Every milestone prioritizes data safety ([`docs/SAFETY_SPEC.md`](docs/SAFETY_SPEC.md)), transparent clean-room engineering ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)), and verifiable Windows + Linux parity before adding surface-level features.

---

## Milestone Overview

| Phase | Target Version | Focus |
|---|---|---|
| **Phase 0** | `v1.12.1` | Correctness, Linux/CLI hardening, `native_gui` contract fixes, and cross-platform documentation/site visibility |
| **Phase 1** | `v1.13.0` | Windows console binary (`ssd-sentinel-cli`), `--cli check` monitoring, SignPath code signing, and package manager rollout |
| **Phase 2** | `v1.14.0` | Cargo workspace split, monolith decomposition, and scalable community i18n (`fluent-templates` / `rust-i18n`) |
| **Phase 3** | `v2.0.0` | Background daemon & alerting, native Linux NVMe/ATA `ioctl` SMART, and CoW/reflink awareness |

---

## Phase 0 (`v1.12.1`) — Correctness, Visibility & Contract Parity

Phase 0 stabilizes what was built in `v1.12.0` and aligns repository docs, website pages, and templates with actual Windows + Linux + CLI capabilities.

### Linux & CLI Correctness
- [x] **Linux Polkit, UDisks2, `io_uring`, updater & CLI hardening (PR #6 branch `fix/linux-hardening-and-correctness`, awaiting merge to `main`)**:
  - Fix UDisks2 `SkSmartAttributeUnit` decoding (`3` = Sectors instead of millikelvin, `4` = millikelvin to °C, `id == 9` ms to hours in `src-tauri/src/linux_udisks.rs`).
  - Harden Polkit `--privileged-helper` block device validation against `/dev/{mem,kmem,port,tty*}`, add post-open `fstat` `S_IFBLK` TOCTOU checks, RAII `RawAlignedBuf`, and restricted root `PATH` lookup in `src-tauri/src/linux_priv.rs` and `src-tauri/src/platform.rs`.
  - Fix `/proc/self/mountinfo` octal UTF-8 decoding, udev `\xHH` label unescaping, and `performance()` `u64` overflow protection in `src-tauri/src/platform_linux.rs`.
  - Fix `io_uring` `drain_in_flight` hang/leak and 0-byte EOF handling in `src-tauri/src/io_linux.rs` plus `EINTR` retry loops in `src-tauri/src/recovery.rs`.
  - Harden Linux updater URL authority checks, semver prerelease ordering, `x86_64`/`aarch64` asset matching, and SHA-256 hex validation in `src-tauri/src/native_gui/linux_desktop.rs`.
  - Fix `--flag=value` parsing, `--json` report honor, `--cli bench` `"preparing"` wait & non-`"completed"` exit codes, and unique replay tempdir cleanup in `src-tauri/src/cli.rs`.
- [x] **Fix `--cli bench` validation, preferences isolation & Windows paths (`src-tauri/src/cli.rs`, `src-tauri/src/platform.rs`)**:
  - Supply all 8 keys required by `jobs::validate_options("benchmark", ...)` via `jobs::benchmark_options`.
  - Replace persistent `core.set_preferences(false, None, None, Some(false))` mutation with RAII `EphemeralWriteUnlock` so `--cli bench --confirm` never disables `read_only_guard` or `minimise_to_tray` in `preferences.json`.
  - Honor `--data-dir`, `--smartctl`, `--portable`, Windows `%LOCALAPPDATA%\com.ssdsentinel.desktop`, and bundled `smartmontools/bin/smartctl.exe` discovery in CLI mode.
- [x] **Fix Linux `native_gui` runtime contract mismatches (`src-tauri/src/native_gui/`)**:
  - **`native_gui/views/surface.rs`**: Pass canonical `jobs::benchmark_options` & `jobs::surface_options`; read `job["results"]` (`r["row"]["name"]`, `r["best"]["latency_us"]` with legacy `rows` fallback); handle `"fast"`/`"normal"` heatmap zone statuses and `"latency_ms"` (`"ms"` fallback).
  - **`native_gui/views/recovery.rs`**: Pass `jobs::recovery_options` (`size_mib: "auto"`).
  - **`native_gui/views/optimize.rs`**: Align action strings (`ntfs_trim` `"enable"`/`"rollback"` + Active badge, `pcie_aspm` `"off"`/`"moderate"`, `hibernation` `"off"`/`"on"`), parse nested `write_cache`/`io_scheduler` fields, and display `summary_en` vs `summary_tr` per active UI language (`src-tauri/src/tiering.rs`).
  - **`native_gui/views/overview.rs` & `smart.rs`**: Parse nested `io_scheduler.current` and SQLite event `time`/`message`.
  - **`native_gui/views/mod.rs` & `modal.rs`**: Include `"preparing"` in `active_job`, use `crate::i18n::pick`, and align `autostart`/`query_op_bounds` unlock rules.
- [x] **Add canonical job builders, recursive backend i18n guard & CI smoke coverage**:
  - Added `jobs::benchmark_options`, `jobs::surface_options`, `jobs::recovery_options` (`src-tauri/src/jobs.rs`).
  - Made `tools/gen_backend_i18n.mjs` `rustFiles()` recursive across `native_gui/`, `desktop/`, and `recovery/` subdirectories.
  - Added `native_gui` and `cli` unit tests plus CI `--cli bench` S1 lock smoke test.

### Visibility, Docs & Repository Storefront
- [x] **Cross-platform documentation & storefront updates (`README.md`, `CHANGELOG.md`, `docs/`, `site/`)**:
  - Updated `README.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `docs/SAFETY_SPEC.md`, `docs/VERIFICATION.md`, `CONTRIBUTING.md`, `SECURITY.md`, `Start-SSD-Sentinel.cmd`, and `.github/` templates for Windows + Linux + CLI.
  - Published `docs/CLI.md`, `docs/HEALTH_SCORING.md`, `site/linux/`, `site/cli/`, and updated `site/index.html` / `site/llms.txt` / `site/sitemap.xml`.
- [ ] **GitHub repository metadata & Discussions (`@yuefdev` repo admin)**:
  - Update GitHub repository description & 20 topics (adding `linux`, `cli`, `io-uring`, `btrfs`, `zfs`, `egui`) and enable GitHub Discussions (`Q&A`, `Hardware Compatibility`, `Ideas`).

---

## Phase 1 (`v1.13.0`) — Windows CLI Binary, Code Signing & Package Managers

Phase 1 removes adoption friction on both platforms: reliable Windows CLI terminal output, monitoring exit codes, trusted Windows binaries, and zero-friction package manager installs.

### CLI Monitoring & Dedicated Console Binary
- [x] **Ship dedicated Windows console-subsystem binary (`ssd-sentinel-cli` in `src-tauri/src/bin/ssd_sentinel_cli.rs`)**:
  - Keeps `ssd-sentinel.exe` as `#![windows_subsystem = "windows"]` so GUI launches never flash a console window.
  - Ships companion console binary `ssd-sentinel-cli.exe` (bundled in portable ZIP & release automation) with clean PowerShell/CMD `stdout`/`stderr`, pipe redirection (`>` / `|`), and exit codes.
- [x] **Add headless monitoring command (`--cli check`) & systemd user units**:
  - Nagios/Zabbix/Uptime Kuma/cron-compatible `--cli check [--warn-temp <C>] [--crit-temp <C>] [--min-health <PCT>] [--json]` returning `0=OK`, `1=WARNING`, `2=CRITICAL`, `3=ERROR`.
  - Added reference `packaging/linux/ssd-sentinel-check.service` and `packaging/linux/ssd-sentinel-check.timer`.
- [x] **Extract shared storage & `smartctl` resolver (`src-tauri/src/paths.rs`)**:
  - Unify path resolution helper code between `desktop.rs`, `native_gui/mod.rs`, and `cli.rs`.

### Windows Code Signing & SmartScreen Strategy
- [ ] **Complete SignPath Foundation OSS onboarding**:
  - Finalize SignPath Foundation approval for GitHub-hosted runners (`windows-latest`) in `.github/workflows/release.yml` to sign first-party `ssd-sentinel.exe`, `ssd-sentinel-cli.exe`, NSIS installer, and uninstaller while keeping upstream GPLv2+ `smartctl.exe` unmodified per [`CODE_SIGNING.md`](CODE_SIGNING.md).
- [ ] **Evaluate MSIX / Microsoft Store distribution**:
  - Because newly issued Authenticode/EV certificates still require reputation accumulation for Microsoft Defender SmartScreen, evaluate an **MSIX** / Microsoft Store package for day-one SmartScreen trust.

### Package Manager Matrix & Supply-Chain Hardening
- [x] **In-repo manifests & release automation (`v1.12.0` verified checksums)**:
  - Added `packaging/winget/yuefdev.SSDSentinel/1.12.0/` manifests and automated `publish-winget` (`vedantmgoyal9/winget-releaser`) job in `.github/workflows/release.yml` (gated on `WINGET_TOKEN` secret).
  - Added `packaging/scoop/ssd-sentinel.json` manifest with `persist: "data"` and `autoupdate`.
  - Updated `packaging/linux/PKGBUILD` (`ssd-sentinel` source tarball with verified SHA-256) and added `packaging/linux/PKGBUILD-bin` (`ssd-sentinel-bin`).
  - Added site validation, `ssd-sentinel-cli` smoke tests, and manifest checks to `.github/workflows/ci.yml`.
- [ ] **External package repository submissions**:
  - Follow up on `microsoft/winget-pkgs` PR #490930 and submit `1.12.0`+ updates (`winget install yuefdev.SSDSentinel`).
  - Publish `yuefdev/scoop-bucket` (and upstream to `ScoopInstaller/Extras` after reaching `100+` stars / `50+` forks).
  - Publish `ssd-sentinel` and `ssd-sentinel-bin` to Arch Linux AUR with `.SRCINFO`.
  - Publish `ssd-sentinel-cli` to `crates.io` (`cargo install ssd-sentinel-cli`) and contribute `ssd-sentinel` to Nixpkgs.
- [x] **Linux ARM64 (`aarch64`), `cargo deny`, RPM/AppImage CI & SBOMs**:
  - Enforced `cargo deny check` (`src-tauri/deny.toml`) and CycloneDX SBOM validation in CI, added `build-rpm.sh`/`build-appimage.sh` + `desktop-file-validate` checks to PR CI, added `ubuntu-24.04-arm` (`aarch64`) Linux release matrix artifacts, and attached CycloneDX SBOMs (`ssd-sentinel-sbom.cdx.json`) to tagged releases.
- [ ] **Community Discovery & Launch Waves**:
  - Reach `50+` GitHub stars for `awesome-rust`, then run coordinated technical launches across Show HN, `r/linux`, `r/rust`, `r/DataHoarder`, `r/selfhosted`, `r/windows11`, and AlternativeTo.

---

## Phase 2 (`v1.14.0`) — Modular Workspace, Monolith Decomposition & Scalable i18n

Phase 2 reduces friction for external contributors across the ~61k-line codebase.

- [ ] **Split single crate into a Cargo workspace**:
  - `crates/sentinel-core`, `crates/sentinel-win`, `crates/sentinel-linux`, `crates/sentinel-cli`, `crates/sentinel-gui`, replacing inline `#[cfg(...)]` blocks with explicit platform traits.
- [x] **Decompose oversized Rust & TypeScript files**:
  - Split monolith Rust modules into focused submodule directories (`recovery/`, `forensics/`, `media_repair/`, `tiering/`, `surface_heal/`, `dev_workspace/`, `nvme_ioctl/`, `monitor/`, `space_map/`, `exporter/`, `cli/`), split `src/style.css` into `src/styles/*.css`, and extracted frontend renderers from `src/main.ts` into `src/views/*.ts`.
- [ ] **Migrate to keyed multi-language localization (`fluent-templates` / `rust-i18n`)**:
  - Replace inline `L(tr, en)` and `i18n_backend_data.ts` regex translation with JSON/FTL locale catalogs, store structured event codes in `store.rs`, and open community translations (`de`, `es`, `fr`, `ja`, `zh-CN`, etc.) via Weblate/Crowdin.

---

## Phase 3 (`v2.0.0`) — Proactive Monitoring, Native Linux `ioctl` & CoW Intelligence

- [x] **Headless Background Daemon & Webhook / Prometheus Monitoring (`--cli watch` / `--cli exporter`)**:
  - Lightweight background watcher (`src-tauri/src/monitor/`) with state-transition + cooldown deduplication, recovery notifications (`--notify-recovery`), strict HTTP/HTTPS URL validation, graceful `SIGINT`/`SIGTERM`/Ctrl-C shutdown, and Discord/Telegram/Slack/ntfy/Gotify/generic webhooks; plus zero-HTTP-crate Prometheus `/metrics` (`ssd_sentinel_build_info`, per-drive health/temp/TBW gauges) & `/healthz` exporter (`src-tauri/src/exporter/`), systemd user units (`ssd-sentinel-{watch,exporter}.service`), and `packaging/monitoring/grafana-dashboard.json`.
- [x] **Native Linux NVMe & ATA `ioctl` SMART (`smartctl`-free Linux telemetry) (`src-tauri/src/nvme_ioctl/`, `platform_linux.rs`, `linux_priv.rs`, `core.rs`)**:
  - Direct read-only `NVME_IOCTL_ADMIN_CMD` (`0x02` Get Log Page `0x02` SMART/Health + `0x01`/`0x06` Error/Self-Test logs + Identify Controller/Namespace) and `SG_IO` (`0x2285`) ATA PASS-THROUGH(16) SMART Read Data (`0xB0`/`0xD0`), SMART Read Thresholds (`0xB0`/`0xD1`), SMART Return Status (`0xB0`/`0xDA`), Identify (`0xEC`), and 512-byte checksum validation inside `nvme_ioctl/`, `platform_linux.rs`, and `linux_priv.rs` with strict `S_IFBLK` / block-node validation while retaining `smartctl` (and `usb_bridge`) fallback for USB/RAID bridges and unprivileged environments.
- [x] **Reflink (`FICLONE`), Hardlink & Btrfs Subvolume Awareness (`src-tauri/src/cow_fs.rs`, `tiering/` & `dev_workspace/`)**:
  - Inspect `st_nlink > 1` (and Win32 `BY_HANDLE_FILE_INFORMATION` on Windows), deduplicate `(dev, ino)` inode byte counts, detect Btrfs subvolume boundaries (`BTRFS_SUPER_MAGIC` / `ino == 256`), and probe CoW reflink (`FICLONE`) capability before calculating reclaimable space or relocating directories.
- [x] **Automatic USB-SATA / USB-NVMe `smartctl` `-d` Bridge Auto-Probing & SQLite Cache (`src-tauri/src/usb_bridge.rs`, `store.rs`, `core.rs`)**:
  - Ordered probing across `sat`, `sat,12`, `sntjmicron`, `sntrealtek`, `sntasmedia`, `usbjmicron`, `usbcypress`, `usbsunplus` with TTL-backed SQLite caching (`usb_bridge_cache`) and automatic invalidation fallback.
- [x] **Read-Only Space Breakdown & Native GUI Tab (`src-tauri/src/space_map/`, `--cli space`, `native_gui/views/space.rs`)**:
  - Fast strictly read-only parallel space analyzer & bounded-depth treemap builder reusing `cow_fs::HardlinkTracker` `(dev, ino)` deduplication, `--same-fs` mount/Btrfs subvolume boundary detection, non-following symlink loop protection, top largest directories/files ranking, `--min-size` and `--category` filters, extension/category breakdown, and integrated Linux `native_gui` Space Map tab (`Tab::Space`).

---

## Non-Goals & Architectural Boundaries

1. **Flathub / Flatpak Packaging (Not Targeted):** Flatpak's Bubblewrap sandbox prohibits host privilege elevation (`pkexec`) and blanket `--filesystem=host` block/device access needed for raw `/dev/*` inspection, `io_uring` `O_DIRECT` testing, and host filesystem recovery. Linux distribution focuses on native `.deb`, `.rpm`, AUR, `crates.io` CLI, Nixpkgs, `.tar.gz`, and AppImage.
2. **Block-Level Caching or Kernel-Mode Drivers:** SSD Sentinel relies strictly on file-level SHA-256 verified NTFS junctions (`FSCTL_SET_REPARSE_POINT`) and POSIX symlinks rather than custom kernel write-back cache drivers.
3. **Silent Auto-Cleaning:** Mutating cleanups remain blocked behind `read_only_guard = true`, Dry-Run confirmation manifests, and the 25-entry forbidden path firewall (`S8`).
4. **Cloud Accounts, Telemetry, or Paid Feature Gates:** All SMART history, endurance forecasts, diagnostics, and recovery remain 100% local-first, offline-capable, and MIT-licensed (with upstream `smartmontools` under GPL-2.0-or-later).
