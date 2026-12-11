import { test } from "node:test";
import assert from "node:assert/strict";
import { setLang } from "../src/i18n.ts";
import {
  active,
  disabledReasonFor,
  fmt,
  fmtBytes,
  fmtVolume,
  optBtn,
  optRecordFor,
  pill,
  writeDisabledReasonFor,
} from "../src/views/helpers.ts";
import { overviewView } from "../src/views/overview.ts";
import { activeRecoveryTab, recoveryScanDetails } from "../src/views/recovery.ts";
import { smartView } from "../src/views/smart.ts";
import { mergedTierMoves, smartTierResultBanner } from "../src/views/tiering.ts";
import type { AppState, Disk, Job, TierMoveRecord } from "../src/types.ts";

function sampleDisk(): Disk {
  return {
    id: "nvme-1",
    stable_identity: true,
    device: "/dev/nvme0n1",
    device_type: "nvme",
    model: "Test <script>alert(1)</script> NVMe",
    serial: "SN123456",
    firmware: "1.0",
    type: "NVMe SSD",
    protocol: "NVMe",
    metrics: {
      capacity_bytes: 1_000_000_000_000,
      temperature_c: 39,
      power_on_hours: 120,
      power_cycles: 14,
      written_bytes: "500000000000",
      read_bytes: "250000000000",
      percentage_used: 4,
      available_spare: 100,
      unsafe_shutdowns: 1,
      media_errors: 0,
    },
    health: {
      percent: 96,
      status: "ok",
      method: "nvme_percentage_used",
      explanation: "Sağlık normal",
    },
    smart: [
      {
        id: "5",
        name: "Yeniden eşlenen sektör",
        original: "Reallocated_Sector_Ct",
        raw: "0",
        value: 100,
        worst: 100,
        threshold: 10,
        description: "Sektor durumu",
        level: "ok",
      },
    ],
    alerts: [],
    capabilities: { self_test: true, trim: true, logs: true },
    interface: "1.4",
    volumes: [
      {
        letter: "C",
        label: "Windows",
        filesystem: "NTFS",
        size_bytes: 500_000_000_000,
        free_bytes: 200_000_000_000,
      },
    ],
    os_disk_number: 0,
    os_serial: "SN123456",
    os_model: "Test NVMe",
    bus_link: { current: "PCIe 4.0 x4", max: "PCIe 4.0 x4", bottleneck: false },
    optimization: { aligned_4k: true, over_provisioning_percent: 7.0 },
  };
}

function sampleState(overrides: Partial<AppState> = {}): AppState {
  const disk = sampleDisk();
  return {
    version: "1.12.1",
    source: "live",
    admin: true,
    busy: false,
    stale: false,
    updating: false,
    updated_at: "2026-12-10T10:00:00Z",
    disks: [disk],
    job: null,
    history_points: 2,
    platform: "windows",
    read_only_guard: false,
    optimizations: [
      {
        key: "ntfs_trim:system",
        target: "system",
        title: "Windows TRIM",
        previous_value: "0",
        applied_value: "1",
        updated_at: "2026-12-10T10:00:00Z",
      },
    ],
    ...overrides,
  };
}

test("view helpers format volumes, badges, option buttons, and write guards", () => {
  setLang("en");
  assert.equal(fmt(1234), "1,234");
  assert.equal(fmtBytes(1000), "1 KB");
  assert.equal(fmtVolume("C"), "C:");
  assert.equal(fmtVolume("/mnt/data"), "/mnt/data");
  assert.equal(active(null), false);
  assert.equal(active({ status: "running" } as Job), true);
  assert.equal(active({ status: "completed" } as Job), false);

  assert.equal(pill("<XSS>", "ok"), '<span class="pill ok">&lt;XSS&gt;</span>');
  const btn = optBtn("ntfs_trim", "system", "enable", 'Enable "TRIM"', false, "primary");
  assert.ok(btn.includes('data-opt-action="ntfs_trim"'));
  assert.ok(btn.includes("Enable &quot;TRIM&quot;"));

  const st = sampleState();
  assert.equal(optRecordFor(st, "ntfs_trim:system")?.applied_value, "1");
  assert.equal(optRecordFor(st, "missing"), undefined);

  const d = sampleDisk();
  assert.equal(disabledReasonFor(d, st), "");
  assert.equal(writeDisabledReasonFor(d, { ...st, read_only_guard: true }).length > 0, true);
  setLang("tr");
});

test("tiering and recovery view helpers merge moves and pick active tabs", () => {
  setLang("en");
  const localMove: TierMoveRecord = {
    id: "m1",
    source_path: "C:\\cold",
    target_path: "D:\\archive\\cold",
    source_letter: "C",
    target_letter: "D",
    is_dir: true,
    junction_created: true,
    size_bytes: 1024,
    file_count: 5,
    direction: "to_hdd",
    moved_at: "2026-12-10T10:00:00Z",
  };
  const merged = mergedTierMoves(
    [localMove],
    sampleState({ tier_moves: [localMove, { ...localMove, id: "m2" }] }),
    null,
  );
  assert.deepEqual(
    merged.map((m) => m.id),
    ["m1", "m2"],
  );

  const tierJob = {
    id: "tj1",
    disk_id: "nvme-1",
    kind: "smart_tier",
    letter: "C",
    model: "Test",
    status: "completed",
    progress: 100,
    phase: "done",
    started_at: "2026-12-10T10:00:00Z",
    read_bytes: 0,
    repair_summary: {
      mode: "ssd_extent_optimize",
      extents_before: 120,
      extents_after: 8,
      files_consolidated: 4,
      bytes_written: 10_000_000,
      retrim_ok: true,
      scope: "C:\\ clean",
    },
  } as Job;
  const banner = smartTierResultBanner(tierJob);
  assert.ok(banner.includes("120"));
  assert.ok(banner.includes("ReTrim ✓"));

  const appsOnlyJob = {
    id: "rj1",
    status: "completed",
    read_bytes: 2048,
    options: { mode: "quick" },
    recovery_items: [],
    deleted_apps: [{ name: "Demo", exe_path: "C:\\Demo.exe" }],
    repair_summary: { mft_scanned: 42, vss_found: 2, high_confidence: 1 },
  } as unknown as Job;
  assert.equal(activeRecoveryTab(appsOnlyJob, false, "files"), "apps");
  assert.equal(activeRecoveryTab(appsOnlyJob, true, "files"), "files");
  const details = recoveryScanDetails(appsOnlyJob, "en");
  assert.ok(details.includes("Scan information"));
  assert.ok(details.includes("42"));
  setLang("tr");
});

test("overviewView and smartView render localized HTML with XSS escaping", () => {
  const d = sampleDisk();
  const st = sampleState();

  setLang("en");
  const ovEn = overviewView({ disk: d, state: st, history: [], healthForecast: null });
  assert.ok(!ovEn.includes("<script>alert(1)</script>"));
  assert.ok(ovEn.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(ovEn.includes("96<small>%</small>"));
  assert.ok(ovEn.includes("Collecting samples"));

  const smEn = smartView({
    disk: d,
    state: st,
    search: "",
    filter: "all",
    sort: "id",
    field: "5",
    advanced: false,
  });
  assert.ok(smEn.includes("Reallocated_Sector_Ct"));
  assert.ok(!smEn.includes("<script>alert(1)</script>"));

  setLang("tr");
  const ovTr = overviewView({ disk: d, state: st, history: [], healthForecast: null });
  assert.ok(ovTr.includes("KALAN DAYANIM"));
  assert.ok(ovTr.includes("96<small>%</small>"));
});
