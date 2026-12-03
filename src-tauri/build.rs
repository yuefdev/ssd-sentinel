fn main() {
    #[cfg(feature = "desktop")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=src/desktop/quick_open_win.cpp");
        cc::Build::new()
            .cpp(true)
            .std("c++17")
            .flag_if_supported("/EHsc")
            .file("src/desktop/quick_open_win.cpp")
            .compile("sentinel_quick_open");
        for lib in ["dwmapi", "shell32", "ole32", "oleaut32", "uuid", "pdh"] {
            println!("cargo:rustc-link-lib={lib}");
        }
    }
    #[cfg(feature = "desktop")]
    tauri_build::build();
}
