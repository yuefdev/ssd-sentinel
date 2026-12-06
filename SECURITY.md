# Security Policy

## Scope & Threat Model

**SSD Sentinel** is a local-only cross-platform desktop and CLI storage utility for **Windows and Linux**. Formal architecture and data-safety guarantees are documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/SAFETY_SPEC.md`](docs/SAFETY_SPEC.md), [`docs/LINUX.md`](docs/LINUX.md), and [`docs/CLI.md`](docs/CLI.md). By design:

- It does **not** expose any network listeners, remote APIs, or telemetry endpoints.
- It does **not** transmit disk serial numbers, SMART metrics, filenames, or crash dumps off the device.
- **Default Read-Only Guard (`read_only_guard`):** Fresh installs start with Read-Only Guard enabled (`true`). Mutating disk operations (benchmarks, surface repair/isolation, partition shrink/extend, optimization toggles, NTFS/Linux tier relocation/rollback) are blocked inside `src-tauri/src/core.rs` and `src-tauri/src/optimize.rs` until explicitly unlocked by the user (or scoped in-memory via `EphemeralWriteUnlock` for confirmed `--cli bench --confirm` runs without mutating `preferences.json`).
- **Linux Privilege Separation (`--privileged-helper`):** The Linux `eframe`/`egui` GUI never runs as `root`. Elevated storage actions run via a scoped `pkexec ssd-sentinel --privileged-helper` stdio JSON-RPC helper (`src-tauri/src/linux_priv.rs`) enforcing `/dev/*` block allowlists, post-open `fstat` `S_IFBLK` validation, and sysfs/tool parameter constraints.
- **Dry-Run Manifest & Confirmation Gate:** Every mutating operation requires explicit modal confirmation displaying the target, underlying OS/CLI calls, write scope, rollback path, and deterministic IPC confirmation token checked in Rust.
- **Strict Read-Only Scans & Forensics:** SMART polling, physical LBA surface scanning (`physical_scan`), NTFS forensic parsing (`$MFT`, `$UsnJrnl`, `$I30`, VSS, carving), Linux Btrfs/ZFS/Timeshift snapshot discovery, and file preview open storage read-only; restored files save only to user-picked external locations.
- **HTTPS Updates:** Live mode checks GitHub Releases once on startup by default. Disable this under **Tools & Settings → Check for updates automatically on startup**. **Check for updates** remains available for manual checks. Downloads require user confirmation and SHA-256 verification against `SHA256SUMS.txt` (Windows) or `SHA256SUMS-linux.txt` (Linux). The update repository defaults to `yuefdev/ssd-sentinel`. Set `SSD_SENTINEL_UPDATE_REPO=none` to disable built-in update requests. See the [Privacy Policy](https://yuefdev.github.io/ssd-sentinel/privacy/).
- **Redacted Exports:** Snapshot exports redact device serial numbers and WWN/EUI-64 identifiers by default (`redact: true`).

## Supply-Chain & Binary Verification

- The [Code signing policy](CODE_SIGNING.md) documents the intended signing scope and approval roles.
- Pull requests and pushes run automated `npm audit --omit=dev` and `cargo audit` dependency vulnerability scans.
- Official release assets (`v*` tags) publish `SHA256SUMS.txt` (Windows), `SHA256SUMS-linux.txt` (Linux), and SLSA GitHub Build Provenance attestations (`actions/attest-build-provenance@v2`). Verify any downloaded artifact with:

```powershell
gh attestation verify "SSD-Sentinel_<version>_x64-setup.exe" --owner yuefdev
gh attestation verify "SSD-Sentinel-<version>-x86_64.AppImage" --owner yuefdev
```

## Reporting a Vulnerability

If you discover a security or data-safety vulnerability—especially:
- Unexpected write/destructive behavior during read-only operations or while Read-Only Guard is active,
- Path traversal or unsafe symlink/junction handling in storage tiering or file restoration,
- Arbitrary command execution or unvalidated IPC parameters bridging WebView2 to Rust,
- Accidental leakage of private machine identifiers in fixture/export pipelines—

please **do not** disclose live exploitation steps publicly before a patch is available. Instead:

1. Open a private GitHub **Security Advisory** (`Security` -> `Advisories` -> `Report a vulnerability`) if hosted on GitHub, **or**
2. Contact the repository maintainer privately with:
   - Affected SSD Sentinel version (`vX.Y.Z`),
   - Reproduction steps (using `--snapshot-dir` fixture mode when possible),
   - Impact assessment (e.g., race condition, NTFS junction edge case, privilege boundary).

## Hardening Commitments

- Keep `smartctl` and Windows `System32` arguments strictly constructed as fixed argument vectors (`Command::arg`)—never via shell interpolation.
- Never silently downgrade a failing write, hash check, or incomplete SMART read into a synthetic success state.
- Keep WebView2 CSP restrictive (`default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'`).
