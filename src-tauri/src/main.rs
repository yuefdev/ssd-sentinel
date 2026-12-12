#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(all(windows, feature = "desktop"))]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--hdd-folder")) {
        let code = std::env::args_os().nth(2).map_or(1, |p| {
            ssd_sentinel_core::desktop::show_folder(std::path::Path::new(&p))
        });
        std::process::exit(code);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();

    #[cfg(target_os = "linux")]
    {
        if args.first().map(String::as_str) == Some("--privileged-helper") {
            std::process::exit(ssd_sentinel_core::linux_priv::run_helper_stdio());
        }
        if std::env::var_os("PKEXEC_UID").is_some() {
            eprintln!("Refusing non-helper invocation under pkexec.");
            std::process::exit(1);
        }
    }

    if matches!(args.first().map(String::as_str), Some("--version" | "-V")) {
        println!("ssd-sentinel {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if matches!(args.first().map(String::as_str), Some("--help" | "-h")) {
        ssd_sentinel_core::cli::print_help();
        return;
    }

    if args.first().map(String::as_str) == Some("--cli") {
        std::process::exit(ssd_sentinel_core::cli::run(&args[1..]));
    }

    #[cfg(all(target_os = "linux", feature = "native-gui"))]
    {
        std::process::exit(ssd_sentinel_core::native_gui::run());
    }

    #[cfg(all(
        feature = "desktop",
        not(all(target_os = "linux", feature = "native-gui"))
    ))]
    {
        ssd_sentinel_core::desktop::run();
    }

    #[cfg(all(
        not(feature = "desktop"),
        not(all(target_os = "linux", feature = "native-gui"))
    ))]
    {
        ssd_sentinel_core::cli::print_help();
        std::process::exit(2);
    }
}
