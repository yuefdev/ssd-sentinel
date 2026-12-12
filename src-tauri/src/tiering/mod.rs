//! SMART-guarded hot/cold storage tiering, CoW/hardlink-aware reclaim scoring, and SHA-256
//! verified relocation using transparent NTFS junctions or POSIX symlinks with SQLite rollback.

#[cfg(any(windows, test))]
use crate::process;
use crate::{
    core::{lock, Core, JobRequest},
    jobs::{autopilot_hdd_defrag_guard_for_lang, cancelled, phase_bi},
    model::Disk,
    platform,
};
use serde_json::json;
#[cfg(test)]
use serde_json::Value;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::time::Duration;
#[cfg(any(windows, target_os = "linux"))]
use std::time::SystemTime;
#[cfg(target_os = "linux")]
use std::{
    fs::OpenOptions,
    io::{Read, Write},
};

mod analyzer;
mod firewall;
mod relocate;
mod scoring;

#[cfg(any(windows, target_os = "linux"))]
use analyzer::days_since_touched;
pub use analyzer::{analyze_volume, analyze_volume_replay, analyze_volume_root};
#[cfg(test)]
pub(crate) use firewall::is_forbidden_in_test_sandbox;
#[cfg(any(windows, target_os = "linux", test))]
use firewall::{has_forbidden_components, is_existing_reparse};
pub use firewall::{has_reparse_ancestor, is_forbidden_path};
pub use relocate::{
    relocate_item, relocate_item_into_dir, relocate_item_into_dir_with_cancel,
    relocate_item_with_progress, rollback_move, rollback_move_with_progress,
};
pub use scoring::{is_ssd_disk, score_tier_candidate, TierScore};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;
#[cfg(any(windows, target_os = "linux"))]
const SSD_EXTENT_THRESHOLD: usize = 50;
#[cfg(any(windows, target_os = "linux"))]
const SSD_WRITE_BUDGET_BYTES: u64 = 2 * GIB;
#[cfg(any(windows, target_os = "linux"))]
const HDD_OUTER_MOVE_BUDGET_BYTES: u64 = 4 * GIB;

/// Executes `kind == "smart_tier"` background optimization job:
/// - `ssd_extent_optimize`: Consolidates ONLY extreme-fragmented (`>= 50` extents) NTFS files
///   up to a strict 2 GiB write budget cap, then runs SSD ReTrim (`defrag /L /V`). NEVER runs classic defrag!
/// - `hdd_outer_optimize`: Enforces `autopilot_hdd_defrag_guard(disk)` first, then packs
///   fragmented (`>= 2` extents) & hot user/game/app files contiguously starting from LCN 0
///   (fastest outer ZBR tracks, up to 4 GiB per session).
pub fn run_smart_tier_job(
    core: &Core,
    request: &JobRequest,
    disk: &Disk,
    root: &Path,
) -> Result<(), String> {
    let mode = request.options["mode"].as_str().unwrap_or("");
    match mode {
        "ssd_extent_optimize" => {
            if disk.kind == "HDD" {
                return Err(
                    core.t("SSD Akıllı Parça Temizliği yalnız SSD sürücülerde çalışır; HDD için Dış-İz Hızlı Yerleşim kullanın.", "Smart Extent Consolidation works on SSD drives only; use Outer-Track Placement for HDDs.")
                        .into(),
                );
            }
            if !platform::is_admin() {
                return Err(core
                    .t(
                        "Akıllı depolama optimizasyonu için Yönetici erişimi gereklidir.",
                        "Administrator access is required for smart storage optimization.",
                    )
                    .into());
            }
            #[cfg(windows)]
            {
                win::run_ssd_extent_optimize(core, request, root)
            }
            #[cfg(target_os = "linux")]
            {
                linux_tier::run_ssd_extent_optimize(core, request, disk, root)
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = (core, request, root);
                Err(core
                    .t(
                        "SSD Akıllı Parça Temizliği bu platformda desteklenmiyor.",
                        "SSD Smart Extent Consolidation is not supported on this platform.",
                    )
                    .into())
            }
        }
        "hdd_outer_optimize" => {
            if disk.kind != "HDD" {
                return Err(
                    core.t("HDD Dış-İz Hızlı Yerleşim yalnız mekanik HDD'lerde çalışır; SSD için Akıllı Parça Temizliği kullanın.", "HDD Outer-Track Placement works on mechanical HDDs only; use Smart Extent Consolidation for SSDs.")
                        .into(),
                );
            }
            if let Some(warning) = autopilot_hdd_defrag_guard_for_lang(disk, core.is_en()) {
                return Err(warning);
            }
            if !platform::is_admin() {
                return Err(core
                    .t(
                        "Akıllı depolama optimizasyonu için Yönetici erişimi gereklidir.",
                        "Administrator access is required for smart storage optimization.",
                    )
                    .into());
            }
            #[cfg(windows)]
            {
                win::run_hdd_outer_optimize(core, request, root)
            }
            #[cfg(target_os = "linux")]
            {
                linux_tier::run_hdd_outer_optimize(core, request, disk, root)
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = (core, request, root);
                Err(core
                    .t(
                        "HDD Dış-İz Hızlı Yerleşim bu platformda desteklenmiyor.",
                        "HDD Outer-Track Placement is not supported on this platform.",
                    )
                    .into())
            }
        }
        _ => Err(core
            .t(
                "Geçersiz akıllı katmanlama optimizasyon modu.",
                "Invalid smart tiering optimization mode.",
            )
            .into()),
    }
}

#[cfg(windows)]
mod win;

#[cfg(target_os = "linux")]
mod linux_tier;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Health;

    fn mock_disk(id: &str, kind: &str, model: &str, volumes: Vec<Value>) -> Disk {
        Disk {
            id: id.into(),
            stable_identity: true,
            device: "/dev/sda".into(),
            device_type: "sat".into(),
            model: model.into(),
            serial: Some("SER123".into()),
            firmware: None,
            kind: kind.into(),
            protocol: Some("ATA".into()),
            metrics: json!({}),
            health: Health {
                percent: Some(98),
                status: "ok".into(),
                method: None,
                explanation: String::new(),
            },
            smart: Vec::new(),
            alerts: Vec::new(),
            capabilities: json!({}),
            interface: None,
            logical_block_size: Some(512),
            physical_block_size: Some(4096),
            rotation_rate: Some(if kind == "HDD" { 7200 } else { 0 }),
            nvme_eui64: Vec::new(),
            nvme_nguid: Vec::new(),
            wwn: None,
            source_time: None,
            os_disk_number: Some(0),
            os_serial: Some("SER123".into()),
            os_model: Some(model.into()),
            volumes,
            bus_link: Value::Null,
            optimization: Value::Null,
            read_incomplete: false,
            read_warning: None,
        }
    }

    #[test]
    fn forbidden_paths_are_strictly_rejected() {
        let forbidden = [
            "C:\\Windows\\System32\\cmd.exe",
            "C:\\Program Files\\App\\app.exe",
            "C:\\Program Files (x86)\\Tool\\tool.bin",
            "C:\\ProgramData\\Cache\\big.dat",
            "C:\\Users\\ali\\AppData\\Local\\cache.bin",
            "C:\\$Recycle.Bin\\S-1-5\\file.mkv",
            "C:\\System Volume Information\\snap.bin",
            "C:\\Recovery\\WindowsRE\\winre.wim",
            "C:\\PerfLogs\\trace.etl",
            "C:\\MSOCache\\pkg.cab",
            "C:\\Config.Msi\\a.rbf",
            "D:\\SSD-Sentinel-Arsiv\\C\\Videos\\movie.mkv",
            "C:\\.ssd-sentinel-quarantine\\q.bin",
            "C:\\pagefile.sys",
            "C:\\hiberfil.sys",
            "C:\\swapfile.sys",
            "C:\\Users\\ali\\..\\Windows\\foo.bin",
            "C:\\",
            "C:\\Users",
        ];
        for p in forbidden {
            assert!(
                is_forbidden_path(Path::new(p)),
                "Expected forbidden path to be rejected: {p}"
            );
            assert!(
                score_tier_candidate(Path::new(p), false, 200 * MIB, 120, true).is_none(),
                "score_tier_candidate must return None for forbidden path: {p}"
            );
        }
        // Moving an entire user profile directory is also rejected.
        assert!(
            score_tier_candidate(Path::new("C:\\Users\\ali"), true, 2 * GIB, 120, true).is_none()
        );
    }

    #[test]
    fn cold_and_hot_scoring_ranks_media_code_and_games_accurately() {
        let cold_movie = score_tier_candidate(
            Path::new("C:\\Users\\ali\\Videos\\tatil-4k.mkv"),
            false,
            4 * GIB,
            100,
            true,
        )
        .unwrap();
        assert!(
            cold_movie.cold_score >= 90,
            "cold_movie={}",
            cold_movie.cold_score
        );
        assert_eq!(cold_movie.category, "video");
        assert_eq!(cold_movie.recommended_direction, "to_hdd");

        let cold_iso = score_tier_candidate(
            Path::new("C:\\Users\\ali\\Downloads\\ubuntu.iso"),
            false,
            2 * GIB,
            60,
            true,
        )
        .unwrap();
        assert!(cold_iso.cold_score >= 85);
        assert_eq!(cold_iso.category, "iso");

        let cold_installer = score_tier_candidate(
            Path::new("C:\\Users\\ali\\Downloads\\setup.exe"),
            false,
            300 * MIB,
            45,
            true,
        )
        .unwrap();
        assert!(cold_installer.cold_score >= 65);
        assert_eq!(cold_installer.category, "installer");

        let active_code = score_tier_candidate(
            Path::new("C:\\Projeler\\app\\src\\main.rs"),
            false,
            80 * MIB,
            20,
            true,
        )
        .unwrap();
        assert!(
            active_code.cold_score <= 15,
            "active_code cold_score should be low, got {}",
            active_code.cold_score
        );

        let active_db = score_tier_candidate(
            Path::new("C:\\Data\\app.sqlite3"),
            false,
            200 * MIB,
            10,
            true,
        )
        .unwrap();
        assert!(
            active_db.cold_score <= 15,
            "active_db cold_score should be low, got {}",
            active_db.cold_score
        );

        let hot_game = score_tier_candidate(
            Path::new("D:\\Games\\Cyberpunk2077"),
            true,
            12 * GIB,
            2,
            false,
        )
        .unwrap();
        assert!(hot_game.hot_score >= 85, "hot_game={}", hot_game.hot_score);
        assert_eq!(hot_game.category, "game");
        assert_eq!(hot_game.recommended_direction, "to_ssd");

        let stale_game =
            score_tier_candidate(Path::new("D:\\Games\\OldGame"), true, 12 * GIB, 90, false)
                .unwrap();
        assert!(stale_game.hot_score <= 35);
    }

    #[test]
    fn analyze_volume_root_detects_companion_slc_pressure_and_ranks_candidates() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("Users\\demo\\Videos")).unwrap();
        std::fs::create_dir_all(root.path().join("Users\\demo\\Downloads")).unwrap();
        std::fs::create_dir_all(root.path().join("Windows\\System32")).unwrap();
        std::fs::create_dir_all(root.path().join("Users\\demo\\AppData\\Local")).unwrap();

        std::fs::write(
            root.path().join("Users\\demo\\Videos\\old_film.mkv"),
            vec![0xABu8; 256 * 1024],
        )
        .unwrap();
        std::fs::write(
            root.path().join("Users\\demo\\Downloads\\archive.zip"),
            vec![0xCDu8; 128 * 1024],
        )
        .unwrap();
        // Forbidden files must never appear in candidates!
        std::fs::write(
            root.path().join("Windows\\System32\\kernel.bin"),
            vec![0xEEu8; 512 * 1024],
        )
        .unwrap();
        std::fs::write(
            root.path().join("Users\\demo\\AppData\\Local\\secret.mkv"),
            vec![0xEEu8; 512 * 1024],
        )
        .unwrap();

        let ssd = mock_disk(
            "ssd-1",
            "NVMe SSD",
            "Samsung 980 PRO",
            vec![json!({
                "letter": "C",
                "filesystem": "NTFS",
                "size_bytes": 500 * GIB,
                "free_bytes": 80 * GIB // 84% full -> high SLC pressure
            })],
        );
        let hdd = mock_disk(
            "hdd-1",
            "HDD",
            "Seagate Barracuda 2TB",
            vec![json!({
                "letter": "D",
                "filesystem": "NTFS",
                "size_bytes": 2000 * GIB,
                "free_bytes": 1200 * GIB
            })],
        );
        let disks = vec![ssd.clone(), hdd.clone()];

        let analysis = analyze_volume_root(root.path(), &disks, &ssd, "C", &[], 64 * 1024).unwrap();
        assert_eq!(analysis["is_ssd"], true);
        assert_eq!(analysis["slc_pressure"], "high");
        assert!(analysis["fill_percent"].as_f64().unwrap() > 75.0);
        assert_eq!(analysis["companion_role"], "hdd_archive");
        assert_eq!(analysis["companion"]["letter"], "D");

        let candidates = analysis["candidates"].as_array().unwrap();
        assert_eq!(candidates.len(), 2);
        for c in candidates {
            let rel = Path::new(c["path"].as_str().unwrap())
                .strip_prefix(root.path())
                .unwrap()
                .to_string_lossy();
            assert!(
                !rel.contains("Windows"),
                "Forbidden Windows path leaked: {rel}"
            );
            assert!(
                !rel.contains("AppData"),
                "Forbidden AppData path leaked: {rel}"
            );
            assert!(!rel.contains("kernel.bin"));
            assert!(!rel.contains("secret.mkv"));
        }
        assert_eq!(candidates[0]["name"], "old_film.mkv");
        assert_eq!(candidates[0]["recommended_direction"], "to_hdd");
        assert_eq!(
            analysis["total_reclaimable_bytes"].as_u64().unwrap(),
            (256 + 128) * 1024
        );

        // When no HDD is attached, companion must be null honestly.
        let solo = analyze_volume_root(
            root.path(),
            std::slice::from_ref(&ssd),
            &ssd,
            "C",
            &[],
            64 * 1024,
        )
        .unwrap();
        assert!(solo["companion"].is_null());
        assert!(solo["companion_role"].is_null());

        // For HDD with >= 20 GiB free SSD, companion is ssd_boost.
        let hdd_replay = analyze_volume_replay(&disks, &hdd, "D", &[]);
        assert_eq!(hdd_replay["replay"], true);
        assert_eq!(hdd_replay["companion_role"], "ssd_boost");
        assert_eq!(hdd_replay["companion"]["letter"], "C");
    }

    #[test]
    fn standalone_file_relocate_and_rollback_sha256_roundtrip() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let file_path = src_dir.path().join("movie_sample.mkv");
        let payload: Vec<u8> = (0..131_072u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&file_path, &payload).unwrap();

        let rec = relocate_item_into_dir(&file_path, dst_dir.path(), "to_hdd", false, 0).unwrap();
        assert_eq!(rec["is_dir"], false);
        assert_eq!(rec["junction_created"], false);
        assert_eq!(rec["size_bytes"], payload.len() as u64);
        assert_eq!(rec["file_count"], 1);
        assert!(!file_path.exists());
        let moved_path = PathBuf::from(rec["target_path"].as_str().unwrap());
        assert_eq!(std::fs::read(&moved_path).unwrap(), payload);

        let rb = rollback_move(&rec).unwrap();
        assert_eq!(rb["rolled_back"], true);
        assert!(!moved_path.exists());
        assert_eq!(std::fs::read(&file_path).unwrap(), payload);
    }

    #[test]
    fn directory_relocate_with_ntfs_junction_and_safe_rollback_roundtrip() {
        let src_parent = tempfile::tempdir().unwrap();
        #[cfg_attr(not(windows), allow(unused_variables))]
        let dst_parent = tempfile::tempdir().unwrap();
        let folder = src_parent.path().join("MyVideos");
        let sub = folder.join("2025");
        std::fs::create_dir_all(&sub).unwrap();
        let f1 = folder.join("clip1.mp4");
        let f2 = sub.join("clip2.mkv");
        let data1 = b"SSD Sentinel v1.8.0 verified video payload alpha".to_vec();
        let data2 = vec![0x42u8; 65_536];
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let rec = relocate_item_into_dir(&folder, dst_parent.path(), "to_hdd", true, 0).unwrap();
        assert_eq!(rec["is_dir"], true);
        assert_eq!(rec["junction_created"], true);
        assert_eq!(rec["file_count"], 2);
        assert_eq!(rec["size_bytes"], (data1.len() + data2.len()) as u64);

        // Source path is now a transparent NTFS Junction (or symlink) resolving to target!
        assert!(is_existing_reparse(&folder));
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);

        let target_folder = PathBuf::from(rec["target_path"].as_str().unwrap());
        assert!(target_folder.is_dir());
        assert!(!is_existing_reparse(&target_folder));
        assert_eq!(
            std::fs::read(target_folder.join("clip1.mp4")).unwrap(),
            data1
        );

        // Reject relocating an already-junctioned folder a second time.
        assert!(relocate_item_into_dir(&folder, dst_parent.path(), "to_hdd", true, 0).is_err());

        // 1-Click Rollback removes ONLY the junction, restores real folder + files with SHA-256!
        let rb = rollback_move(&rec).unwrap();
        assert_eq!(rb["rolled_back"], true);
        assert!(!target_folder.exists());
        assert!(folder.is_dir());
        assert!(!is_existing_reparse(&folder));
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);
    }

    #[test]
    fn relocate_rejects_forbidden_folder_inside_sandbox() {
        let src_parent = tempfile::tempdir().unwrap();
        #[cfg_attr(not(windows), allow(unused_variables))]
        let dst_parent = tempfile::tempdir().unwrap();
        let win_dir = src_parent.path().join("Windows");
        std::fs::create_dir_all(&win_dir).unwrap();
        std::fs::write(win_dir.join("test.bin"), b"nope").unwrap();

        assert!(relocate_item_into_dir(&win_dir, dst_parent.path(), "to_hdd", true, 0).is_err());
        assert!(win_dir.join("test.bin").exists());
    }

    #[test]
    fn relocate_rejects_insufficient_reserve_and_invalid_inputs_without_touching_source() {
        let src_parent = tempfile::tempdir().unwrap();
        #[cfg_attr(not(windows), allow(unused_variables))]
        let dst_parent = tempfile::tempdir().unwrap();
        let sample = src_parent.path().join("keep_me.mkv");
        std::fs::write(&sample, b"precious-data").unwrap();

        #[cfg(windows)]
        {
            assert!(relocate_item_into_dir(
                &sample,
                dst_parent.path(),
                "to_hdd",
                false,
                u64::MAX / 2,
            )
            .is_err());
            assert_eq!(std::fs::read(&sample).unwrap(), b"precious-data");
        }

        assert!(relocate_item(Path::new("C:\\Windows\\notepad.exe"), "D", "to_hdd").is_err());
        assert!(relocate_item(&sample, "c", "to_hdd").is_err());
        assert!(relocate_item(&sample, "C", "invalid").is_err());
        assert_eq!(std::fs::read(&sample).unwrap(), b"precious-data");
    }

    #[test]
    fn smart_tier_job_guards_disk_type_and_failing_hdd_smart() {
        use crate::core::Config;
        use crate::model::SmartRow;

        let tmp = tempfile::tempdir().unwrap();
        let core = Core::new(Config {
            smartctl: "missing.exe".into(),
            data_dir: tmp.path().into(),
            snapshot_dir: None,
        })
        .unwrap();

        let ssd = mock_disk("ssd-1", "NVMe SSD", "Samsung", vec![]);
        let mut failing_hdd = mock_disk("hdd-bad", "HDD", "OldHDD", vec![]);
        failing_hdd.smart.push(SmartRow {
            id: "197".into(),
            name: "Bekleyen sektör".into(),
            original: "Current_Pending_Sector".into(),
            raw: "2".into(),
            value: Some(100.0),
            worst: Some(100.0),
            threshold: Some(0.0),
            description: String::new(),
            level: "warning".into(),
        });

        let ssd_on_hdd = JobRequest {
            kind: "smart_tier".into(),
            disk_id: failing_hdd.id.clone(),
            letter: "D".into(),
            confirmation: String::new(),
            options: json!({"mode": "ssd_extent_optimize"}),
        };
        assert!(run_smart_tier_job(&core, &ssd_on_hdd, &failing_hdd, tmp.path()).is_err());

        let hdd_on_ssd = JobRequest {
            kind: "smart_tier".into(),
            disk_id: ssd.id.clone(),
            letter: "C".into(),
            confirmation: String::new(),
            options: json!({"mode": "hdd_outer_optimize"}),
        };
        assert!(run_smart_tier_job(&core, &hdd_on_ssd, &ssd, tmp.path()).is_err());

        let bad_hdd_req = JobRequest {
            kind: "smart_tier".into(),
            disk_id: failing_hdd.id.clone(),
            letter: "D".into(),
            confirmation: String::new(),
            options: json!({"mode": "hdd_outer_optimize"}),
        };
        let err = run_smart_tier_job(&core, &bad_hdd_req, &failing_hdd, tmp.path()).unwrap_err();
        assert!(
            err.contains("#197"),
            "Expected SMART #197 guard, got: {err}"
        );
    }

    #[test]
    fn relocate_with_progress_streams_updates_and_honors_cancellation_cleanly() {
        let src_parent = tempfile::tempdir().unwrap();
        #[cfg_attr(not(windows), allow(unused_variables))]
        let dst_parent = tempfile::tempdir().unwrap();
        let folder = src_parent.path().join("BigFolder");
        std::fs::create_dir_all(&folder).unwrap();
        let buf_a = vec![0x11u8; 2 * 1024 * 1024];
        let buf_b = vec![0x22u8; 2 * 1024 * 1024];
        let buf_c = vec![0x33u8; 2 * 1024 * 1024];
        std::fs::write(folder.join("a.bin"), &buf_a).unwrap();
        std::fs::write(folder.join("b.bin"), &buf_b).unwrap();
        std::fs::write(folder.join("c.bin"), &buf_c).unwrap();

        let cancel = AtomicBool::new(false);
        let mut updates: Vec<(u64, u64)> = Vec::new();
        let rec = relocate_item_into_dir_with_cancel(
            &folder,
            dst_parent.path(),
            "to_hdd",
            true,
            0,
            &cancel,
            &mut |done, total, _, _, _| {
                updates.push((done, total));
            },
        )
        .unwrap();
        assert!(updates.len() >= 3, "Expected streamed progress updates");
        assert!(updates.windows(2).all(|w| w[0].0 <= w[1].0));
        assert_eq!(updates.last().unwrap().0, updates.last().unwrap().1);

        rollback_move(&rec).unwrap();
        assert!(folder.is_dir());
        assert!(!is_existing_reparse(&folder));

        let mut saw_progress = false;
        let err = relocate_item_into_dir_with_cancel(
            &folder,
            dst_parent.path(),
            "to_hdd",
            true,
            0,
            &cancel,
            &mut |_, _, _, _, _| {
                saw_progress = true;
                cancel.store(true, Ordering::SeqCst);
            },
        )
        .unwrap_err();
        assert_eq!(err, process::CANCELLED);
        assert!(saw_progress);
        assert!(!dst_parent.path().join("BigFolder").exists());
        assert_eq!(std::fs::read(folder.join("a.bin")).unwrap(), buf_a);
        assert_eq!(std::fs::read(folder.join("b.bin")).unwrap(), buf_b);
        assert_eq!(std::fs::read(folder.join("c.bin")).unwrap(), buf_c);
    }

    #[test]
    fn analyze_volume_root_deduplicates_hardlinked_candidate_sizes() {
        let root = tempfile::tempdir().unwrap();
        let downloads = root.path().join("Users").join("demo").join("Downloads");
        let pack = downloads.join("ArchivePack");
        std::fs::create_dir_all(&pack).unwrap();

        let p1 = pack.join("blob_1.iso");
        let p2 = pack.join("blob_2.iso");
        std::fs::write(&p1, vec![0x5Au8; 64 * 1024]).unwrap();
        std::fs::hard_link(&p1, &p2).unwrap();

        let disk = Disk {
            id: "ssd-cow-test".into(),
            stable_identity: true,
            device: "/dev/nvme0n1".into(),
            device_type: "nvme".into(),
            model: "Demo NVMe".into(),
            serial: Some("SN-COW-1".into()),
            firmware: None,
            kind: "NVMe SSD".into(),
            protocol: Some("NVMe".into()),
            metrics: json!({}),
            health: crate::model::Health {
                percent: Some(95),
                status: "ok".into(),
                method: None,
                explanation: "ok".into(),
            },
            smart: Vec::new(),
            alerts: Vec::new(),
            capabilities: json!({}),
            interface: None,
            logical_block_size: None,
            physical_block_size: None,
            rotation_rate: Some(0),
            nvme_eui64: Vec::new(),
            nvme_nguid: Vec::new(),
            wwn: None,
            source_time: None,
            os_disk_number: None,
            os_serial: None,
            os_model: None,
            volumes: vec![json!({
                "letter": "/",
                "filesystem": "btrfs",
                "size_bytes": 500_000_000_000_u64,
                "free_bytes": 100_000_000_000_u64
            })],
            bus_link: Value::Null,
            optimization: Value::Null,
            read_incomplete: false,
            read_warning: None,
        };

        let res = analyze_volume_root(
            root.path(),
            std::slice::from_ref(&disk),
            &disk,
            "/",
            &[],
            1024,
        )
        .unwrap();
        let cands = res["candidates"].as_array().unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0]["size_bytes"], 64 * 1024);
        assert_eq!(cands[0]["apparent_size_bytes"], 128 * 1024);
        assert_eq!(cands[0]["reclaimable_bytes"], 64 * 1024);
        assert_eq!(cands[0]["hardlinked_files"], 2);
        assert_eq!(res["total_reclaimable_bytes"], 64 * 1024);
    }
}
