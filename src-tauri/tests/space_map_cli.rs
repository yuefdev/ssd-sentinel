use serde_json::{json, Value};
use ssd_sentinel_core::{
    cli,
    exporter::render_prometheus_metrics,
    space_map::{analyze_space, SpaceScanOptions},
};

fn build_sample_tree() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let code = root.join("src");
    let media = root.join("videos");
    let archives = root.join("backups");
    std::fs::create_dir_all(&code).unwrap();
    std::fs::create_dir_all(&media).unwrap();
    std::fs::create_dir_all(&archives).unwrap();

    std::fs::write(code.join("small.rs"), vec![b'a'; 512]).unwrap();
    std::fs::write(code.join("large.rs"), vec![b'b'; 4096]).unwrap();
    std::fs::write(media.join("tiny.png"), vec![b'c'; 512]).unwrap();
    std::fs::write(media.join("clip.mkv"), vec![b'd'; 8192]).unwrap();
    std::fs::write(archives.join("disk.vhdx"), vec![b'e'; 16384]).unwrap();
    tmp
}

#[test]
fn space_map_filters_and_serializes_cleanly() {
    let tmp = build_sample_tree();

    let unfiltered = analyze_space(tmp.path(), SpaceScanOptions::default()).unwrap();
    assert_eq!(unfiltered.file_count, 5);
    assert_eq!(
        unfiltered.deduplicated_bytes,
        512 + 4096 + 512 + 8192 + 16384
    );

    let media_large = analyze_space(
        tmp.path(),
        SpaceScanOptions {
            max_depth: 3,
            top_limit: 10,
            same_filesystem: true,
            min_file_bytes: Some(2048),
            category_filter: Some("MEDIA".into()),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(media_large.file_count, 1);
    assert_eq!(media_large.deduplicated_bytes, 8192);
    assert_eq!(media_large.min_file_bytes, Some(2048));
    assert_eq!(media_large.category_filter.as_deref(), Some("media"));
    assert_eq!(media_large.top_dirs.len(), 1);
    assert_eq!(media_large.top_dirs[0].name, "videos");
    assert_eq!(media_large.top_files.len(), 1);
    assert_eq!(media_large.top_files[0].name, "clip.mkv");

    let encoded: Value = serde_json::to_value(&media_large).unwrap();
    assert_eq!(encoded["min_file_bytes"], 2048);
    assert_eq!(encoded["category_filter"], "media");
}

#[test]
fn cli_space_filter_flags_and_prometheus_build_info() {
    let tmp = build_sample_tree();
    let path_str = tmp.path().to_string_lossy().into_owned();
    let args: Vec<String> = [
        "space",
        "--path",
        &path_str,
        "--min-size",
        "2KiB",
        "--category",
        "archives_images",
        "--json",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(cli::run(&args), 0);

    for bad in [
        vec!["space", "--path", &path_str, "--min-size", "bad"],
        vec!["space", "--path", &path_str, "--category", "unknown_cat"],
    ] {
        let owned: Vec<String> = bad.into_iter().map(str::to_owned).collect();
        assert_eq!(cli::run(&owned), 2);
    }

    let snap = render_prometheus_metrics(
        &json!({ "stale": false, "disks": [] }),
        55.0,
        65.0,
        50.0,
        0.01,
        1_700_000_000,
    );
    assert!(snap
        .metrics_text
        .contains("ssd_sentinel_build_info{version=\""));
    assert!(snap
        .metrics_text
        .contains("# TYPE ssd_sentinel_build_info gauge"));
}
