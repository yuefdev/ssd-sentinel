fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("--version" | "-V")) {
        println!("ssd-sentinel-cli {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.is_empty() || matches!(args.first().map(String::as_str), Some("--help" | "-h")) {
        ssd_sentinel_core::cli::print_help();
        return;
    }
    let slice = if args.first().map(String::as_str) == Some("--cli") {
        &args[1..]
    } else {
        &args[..]
    };
    std::process::exit(ssd_sentinel_core::cli::run(slice));
}
