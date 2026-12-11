//! Strictly read-only forensic trace analysis for uninstalled applications, games,
//! Prefetch/ShimCache/UserAssist records, NTFS `$UsnJrnl`/`$I30` slack, and Linux trash/snapshots.

mod app_identity;
mod game_configs;
mod known_apps;
#[cfg(target_os = "linux")]
mod linux_forensics;
mod noise;
mod ntfs_artifacts;
mod path_norm;
mod prefetch;
mod registry_artifacts;
mod time_utf16;
mod types;
#[cfg(windows)]
mod win;

#[cfg(windows)]
use app_identity::clean_exe_from_command;
#[cfg(any(windows, target_os = "linux"))]
use app_identity::friendly_name_from_path;
pub use app_identity::{
    canonical_app_key, classify_app_category, clean_app_display_name, extract_install_dir,
    reinstall_command_for_app, winget_command_for_app,
};
pub use game_configs::parse_game_config_entry;
pub use known_apps::lookup_known_app;
pub use noise::is_noise_app_exe;
pub use ntfs_artifacts::{parse_indx_slack, parse_lnk_target_path, parse_usn_records_v2};
pub use path_norm::{
    expand_windows_env_vars, extract_drive_letter, normalize_windows_path,
    resolve_known_folder_guid, rot13_decode,
};
pub use prefetch::{parse_prefetch_filename_fallback, parse_prefetch_scca};
pub use registry_artifacts::{
    parse_firewall_rule_value, parse_shimcache_10ts, parse_userassist_72,
};
#[cfg(any(windows, target_os = "linux"))]
use time_utf16::system_time_to_rfc3339;
#[cfg(windows)]
use time_utf16::{decode_utf16le, filetime_to_rfc3339};
#[cfg(any(windows, target_os = "linux"))]
use types::MAX_FORENSIC_APPS;
#[cfg(test)]
use types::WINDOWS_EPOCH_OFFSET_100NS;
pub use types::{
    AppDataEntry, CachedMsiFile, DownloadsInstaller, ForensicAppTrace, ForensicSweep,
    IndxGhostEntry, ParsedGameConfig, ParsedPrefetch, UsnDeletedRecord, VolumeMap, VssSnapshotFile,
};

#[cfg(any(windows, test))]
use std::collections::HashMap;
#[cfg(windows)]
use std::io::Read;
use std::{
    collections::HashSet,
    fs::File,
    path::{Path, PathBuf},
};

pub fn collect_forensic_sweep(letter: &str) -> ForensicSweep {
    #[cfg(windows)]
    {
        win::collect_windows_forensics(letter)
    }
    #[cfg(target_os = "linux")]
    {
        linux_forensics::collect_linux_forensics(letter)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = letter;
        ForensicSweep::default()
    }
}

pub fn read_usn_deleted_records(letter: &str, max_records: usize) -> Vec<UsnDeletedRecord> {
    #[cfg(windows)]
    {
        win::read_usn_deleted_records(letter, max_records)
    }
    #[cfg(not(windows))]
    {
        let _ = (letter, max_records);
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_volume_map() -> VolumeMap {
        let mut guid_to_drive = HashMap::new();
        guid_to_drive.insert(
            "{a1b2c3d4-1111-2222-3333-444455556666}".to_owned(),
            "C:".to_owned(),
        );
        guid_to_drive.insert(
            "{f0e1d2c3-aaaa-bbbb-cccc-ddddeeeeffff}".to_owned(),
            "D:".to_owned(),
        );
        let mut serial_to_drive = HashMap::new();
        serial_to_drive.insert(0xCAFE_BABEu32, "C:".to_owned());
        serial_to_drive.insert(0xDEAD_BEEFu32, "D:".to_owned());
        VolumeMap {
            device_to_drive: vec![
                ("\\device\\harddiskvolume1".to_owned(), "C:".to_owned()),
                ("\\device\\harddiskvolume10".to_owned(), "E:".to_owned()),
                ("\\device\\harddiskvolume3".to_owned(), "D:".to_owned()),
            ],
            guid_to_drive,
            serial_to_drive,
            system_drive: "C:".to_owned(),
        }
    }

    #[test]
    fn volume_guid_serial_and_device_normalization_handles_all_windows_formats() {
        let vm = test_volume_map();

        // Standard \VOLUME{guid}\...
        assert_eq!(
            normalize_windows_path(
                "\\VOLUME{f0e1d2c3-aaaa-bbbb-cccc-ddddeeeeffff}\\Games\\Hades\\Hades.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("D:\\Games\\Hades\\Hades.exe")
        );

        // Prefetch Win10/11 \VOLUME{filetime-serial}\...
        assert_eq!(
            normalize_windows_path(
                "\\VOLUME{01da3a4b5c6d7e8f-deadbeef}\\SteamLibrary\\Cyberpunk2077.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("D:\\SteamLibrary\\Cyberpunk2077.exe")
        );
        assert_eq!(
            normalize_windows_path(
                "\\VOLUME{01da3a4b5c6d7e8f-cafebabe}\\Users\\Ali\\Discord.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("C:\\Users\\Ali\\Discord.exe")
        );

        // \Device\HarddiskVolume10 must NOT match \Device\HarddiskVolume1!
        assert_eq!(
            normalize_windows_path(
                "\\Device\\HarddiskVolume10\\Apps\\Blender\\blender.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("E:\\Apps\\Blender\\blender.exe")
        );
        assert_eq!(
            normalize_windows_path(
                "\\Device\\HarddiskVolume1\\Program Files\\Spotify\\Spotify.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("C:\\Program Files\\Spotify\\Spotify.exe")
        );

        // Unmapped volume returns None without fallback (prevents false cross-drive mapping)
        assert_eq!(
            normalize_windows_path("\\VOLUME{01da000000000000-11223344}\\App.exe", &vm, None),
            None
        );
        // With explicit fallback letter it maps cleanly
        assert_eq!(
            normalize_windows_path(
                "\\VOLUME{01da000000000000-11223344}\\App.exe",
                &vm,
                Some("F"),
            )
            .as_deref(),
            Some("F:\\App.exe")
        );
    }

    #[test]
    fn firewall_rules_and_game_config_store_parsers_extract_apps_and_games() {
        let vm = test_volume_map();

        let fw_rule = "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|App=D:\\SteamLibrary\\steamapps\\common\\Hades\\x64\\Hades.exe|Name=Hades|Desc=Hades|";
        let (exe, name) = parse_firewall_rule_value(fw_rule, &vm).unwrap();
        assert_eq!(
            exe,
            "D:\\SteamLibrary\\steamapps\\common\\Hades\\x64\\Hades.exe"
        );
        assert_eq!(name.as_deref(), Some("Hades"));

        // Indirect Windows resource Name=@FirewallAPI.dll should be ignored while keeping exe
        let fw_indirect =
            "v2.31|Action=Allow|App=C:\\Apps\\ObsStudio\\obs64.exe|Name=@FirewallAPI.dll,-28752|";
        let (exe2, name2) = parse_firewall_rule_value(fw_indirect, &vm).unwrap();
        assert_eq!(exe2, "C:\\Apps\\ObsStudio\\obs64.exe");
        assert_eq!(name2, None);

        // System rule without .exe is skipped
        assert!(
            parse_firewall_rule_value("v2.31|Action=Allow|App=System|Name=Kernel|", &vm).is_none()
        );

        // GameConfigStore game entry
        let gcs = parse_game_config_entry(
            "D:\\Games\\Cyberpunk 2077\\bin\\x64\\Cyberpunk2077.exe",
            Some("Cyberpunk 2077"),
            &vm,
        )
        .unwrap();
        assert_eq!(
            gcs.exe_path,
            "D:\\Games\\Cyberpunk 2077\\bin\\x64\\Cyberpunk2077.exe"
        );
        assert_eq!(gcs.title.as_deref(), Some("Cyberpunk 2077"));
        assert!(gcs.is_game);

        // Fullscreen browser/media player in GameConfigStore is NOT tagged as game
        let gcs_vlc = parse_game_config_entry(
            "C:\\Program Files\\VideoLAN\\VLC\\vlc.exe",
            Some("VLC media player"),
            &vm,
        )
        .unwrap();
        assert!(!gcs_vlc.is_game);
    }

    #[test]
    fn noise_filter_blocks_windows_system_binaries_and_keeps_real_apps() {
        for noisy in [
            "C:\\Windows\\System32\\svchost.exe",
            "C:\\Windows\\System32\\conhost.exe",
            "C:\\Windows\\System32\\RuntimeBroker.exe",
            "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\msedgewebview2.exe",
            "C:\\Users\\Ali\\AppData\\Local\\Temp\\is-A1B2C.tmp\\setup_temp.exe",
            "C:\\Program Files\\MyApp\\unins000.exe",
            "C:\\Program Files\\MyApp\\uninstall.exe",
            "C:\\Tools\\smartctl.exe",
            "C:\\Program Files\\SSD Sentinel\\ssd-sentinel.exe",
            "C:\\Apps\\4f8a9c12.exe",
            "C:\\Apps\\ab.exe",
            "TIWORKER.EXE",
            "COMPATTELRUNNER.EXE",
        ] {
            assert!(is_noise_app_exe(noisy, None), "Expected noise: {noisy}");
        }

        for real in [
            "C:\\Users\\Ali\\AppData\\Roaming\\Spotify\\Spotify.exe",
            "D:\\Games\\Cyberpunk 2077\\bin\\x64\\Cyberpunk2077.exe",
            "C:\\Program Files\\7-Zip\\7zFM.exe",
            "C:\\Program Files\\VideoLAN\\VLC\\vlc.exe",
            "C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe",
            "D:\\Tools\\Rufus\\rufus-4.5.exe",
            "C:\\Users\\Ali\\Downloads\\DiscordSetup.exe",
        ] {
            assert!(
                !is_noise_app_exe(real, None),
                "False positive noise: {real}"
            );
        }
    }

    #[test]
    fn canonical_app_key_and_prefetch_filename_fallback_normalize_cleanly() {
        assert_eq!(
            canonical_app_key("C:\\Users\\Ali\\Downloads\\SpotifySetup.exe"),
            "spotify"
        );
        assert_eq!(
            canonical_app_key("C:\\Users\\Ali\\AppData\\Roaming\\Spotify\\Spotify.exe"),
            "spotify"
        );
        assert_eq!(canonical_app_key("Spotify"), "spotify");
        assert_eq!(
            canonical_app_key("OBS-Studio-30.2.3-Windows-Installer.exe"),
            "obsstudio"
        );
        assert_eq!(canonical_app_key("obs64.exe"), "obsstudio");
        assert_eq!(canonical_app_key("Hades-Win64-Shipping.exe"), "hades");
        assert_eq!(
            winget_command_for_app("spotify", "Spotify"),
            "winget install --id Spotify.Spotify -e"
        );
        assert_eq!(
            winget_command_for_app("mycustomtool", "My Custom Tool"),
            "winget search \"My Custom Tool\""
        );

        let fb = parse_prefetch_filename_fallback(
            "DISCORD.EXE-A1B2C3D4.pf",
            Some("2026-05-01T10:00:00+00:00".into()),
        )
        .unwrap();
        assert_eq!(fb.exe_name, "DISCORD.EXE");
        assert_eq!(fb.full_path, None);
        assert_eq!(fb.run_count, 1);
        assert!(parse_prefetch_filename_fallback("NOTVALID.pf", None).is_none());
    }

    #[test]
    fn rot13_and_userassist_72byte_decoder_extract_runs_and_timestamp() {
        assert_eq!(
            rot13_decode("P:\\Cebtenz Svyrf\\Ncc\\tnzr.rkr"),
            "C:\\Program Files\\App\\game.exe"
        );
        let mut blob = [0u8; 72];
        blob[4..8].copy_from_slice(&17u32.to_le_bytes());
        let ft = WINDOWS_EPOCH_OFFSET_100NS + 1_730_000_000 * 10_000_000;
        blob[60..68].copy_from_slice(&ft.to_le_bytes());
        let (runs, ts) = parse_userassist_72(&blob).unwrap();
        assert_eq!(runs, 17);
        assert!(ts.unwrap().starts_with("2024-10-27"));
    }

    #[test]
    fn shimcache_10ts_parser_reads_paths_and_timestamps() {
        let mut data = vec![0u8; 52]; // Win10 global header
        let path_u16: Vec<u16> = "\\??\\D:\\Games\\CyberApp.exe".encode_utf16().collect();
        let path_bytes: Vec<u8> = path_u16.iter().flat_map(|w| w.to_le_bytes()).collect();
        let entry_body_len = (2 + path_bytes.len() + 8 + 4) as u32;
        data.extend_from_slice(b"10ts");
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&entry_body_len.to_le_bytes());
        data.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        data.extend_from_slice(&path_bytes);
        let ft = WINDOWS_EPOCH_OFFSET_100NS + 1_720_000_000 * 10_000_000;
        data.extend_from_slice(&ft.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());

        let parsed = parse_shimcache_10ts(&data);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "D:\\Games\\CyberApp.exe");
        assert!(parsed[0].1.as_deref().unwrap().starts_with("2024-07-03"));
    }

    #[test]
    fn prefetch_scca_v30_extracts_exe_path_run_count_and_timestamp() {
        let mut pf = vec![0u8; 512];
        pf[0..4].copy_from_slice(&30u32.to_le_bytes());
        pf[4..8].copy_from_slice(b"SCCA");
        for (i, w) in "DISCORD.EXE".encode_utf16().enumerate() {
            pf[0x10 + i * 2..0x12 + i * 2].copy_from_slice(&w.to_le_bytes());
        }
        let strings_off = 0x100usize;
        let full_str: Vec<u16> = "\\VOLUME{123}\\USERS\\DEMO\\DISCORD.EXE"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let s_bytes: Vec<u8> = full_str.iter().flat_map(|w| w.to_le_bytes()).collect();
        pf[0x64..0x68].copy_from_slice(&(strings_off as u32).to_le_bytes());
        pf[0x68..0x6C].copy_from_slice(&(s_bytes.len() as u32).to_le_bytes());
        let ft = WINDOWS_EPOCH_OFFSET_100NS + 1_735_000_000 * 10_000_000;
        pf[0x80..0x88].copy_from_slice(&ft.to_le_bytes());
        pf[0xD0..0xD4].copy_from_slice(&24u32.to_le_bytes());
        pf[strings_off..strings_off + s_bytes.len()].copy_from_slice(&s_bytes);

        let parsed = parse_prefetch_scca(&pf).unwrap();
        assert_eq!(parsed.exe_name, "DISCORD.EXE");
        assert_eq!(parsed.run_count, 24);
        assert_eq!(
            parsed.full_path.as_deref(),
            Some("\\VOLUME{123}\\USERS\\DEMO\\DISCORD.EXE")
        );
    }

    #[test]
    fn usn_record_v2_and_indx_slack_and_lnk_parsers_work() {
        // USN_RECORD_V2 deleted file
        let fname: Vec<u16> = "SteamSetup.exe".encode_utf16().collect();
        let fbytes: Vec<u8> = fname.iter().flat_map(|w| w.to_le_bytes()).collect();
        let rec_len = (60 + fbytes.len()).div_ceil(8) * 8;
        let mut usn = vec![0u8; rec_len];
        usn[0..4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        usn[4..6].copy_from_slice(&2u16.to_le_bytes());
        usn[8..16].copy_from_slice(&777u64.to_le_bytes());
        usn[16..24].copy_from_slice(&55u64.to_le_bytes());
        let ft = WINDOWS_EPOCH_OFFSET_100NS + 1_740_000_000 * 10_000_000;
        usn[32..40].copy_from_slice(&ft.to_le_bytes());
        usn[40..44].copy_from_slice(&0x0000_0200u32.to_le_bytes()); // FILE_DELETE
        usn[56..58].copy_from_slice(&(fbytes.len() as u16).to_le_bytes());
        usn[58..60].copy_from_slice(&60u16.to_le_bytes());
        usn[60..60 + fbytes.len()].copy_from_slice(&fbytes);

        let usn_parsed = parse_usn_records_v2(&usn);
        assert_eq!(usn_parsed.len(), 1);
        assert_eq!(usn_parsed[0].file_name, "SteamSetup.exe");
        assert_eq!(usn_parsed[0].parent_ref, 55);

        // INDX slack ghost entry
        let mut indx = vec![0u8; 4096];
        indx[0..4].copy_from_slice(b"INDX");
        indx[4..6].copy_from_slice(&40u16.to_le_bytes());
        indx[6..8].copy_from_slice(&1u16.to_le_bytes());
        indx[28..32].copy_from_slice(&200u32.to_le_bytes()); // slack starts at 224
        let gpos = 256usize;
        let gname: Vec<u16> = "OyunSave.zip".encode_utf16().collect();
        let glen = (16 + 66 + gname.len() * 2).div_ceil(8) * 8;
        indx[gpos + 8..gpos + 10].copy_from_slice(&(glen as u16).to_le_bytes());
        indx[gpos + 10..gpos + 12].copy_from_slice(&((66 + gname.len() * 2) as u16).to_le_bytes());
        indx[gpos + 16..gpos + 24].copy_from_slice(&88u64.to_le_bytes());
        indx[gpos + 16 + 16..gpos + 16 + 24].copy_from_slice(&ft.to_le_bytes());
        indx[gpos + 16 + 48..gpos + 16 + 56].copy_from_slice(&65536u64.to_le_bytes());
        indx[gpos + 16 + 64] = gname.len() as u8;
        indx[gpos + 16 + 65] = 1;
        for (i, w) in gname.iter().enumerate() {
            indx[gpos + 16 + 66 + i * 2..gpos + 16 + 68 + i * 2].copy_from_slice(&w.to_le_bytes());
        }
        let ghosts = parse_indx_slack(&indx);
        assert_eq!(ghosts.len(), 1);
        assert_eq!(ghosts[0].file_name, "OyunSave.zip");
        assert_eq!(ghosts[0].real_size, 65536);

        // MS-SHLLINK (.lnk)
        let mut lnk = vec![0u8; 76];
        lnk[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        lnk[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        lnk[20..24].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo only
        let target = b"D:\\Apps\\Blender\\blender.exe\0";
        let li_sz = (28 + target.len()) as u32;
        lnk.extend_from_slice(&li_sz.to_le_bytes());
        lnk.extend_from_slice(&28u32.to_le_bytes());
        lnk.extend_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        lnk.extend_from_slice(&0u32.to_le_bytes());
        lnk.extend_from_slice(&28u32.to_le_bytes()); // LocalBasePathOffset
        lnk.extend_from_slice(&0u32.to_le_bytes());
        lnk.extend_from_slice(&0u32.to_le_bytes());
        lnk.extend_from_slice(target);
        assert_eq!(
            parse_lnk_target_path(&lnk).as_deref(),
            Some("D:\\Apps\\Blender\\blender.exe")
        );
    }
}
