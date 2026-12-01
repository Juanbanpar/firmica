#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn main() {
    if std::env::args_os().skip(1).collect::<Vec<_>>() != ["--stdio"]
        || firmica_key_worker::serve().is_err()
    {
        std::process::exit(1);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn main() {
    std::process::exit(1);
}
