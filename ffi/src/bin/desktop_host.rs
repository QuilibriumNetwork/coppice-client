#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    // The pipe is private to the parent process. Never copy requests, secrets,
    // application data or keychain errors to stderr.
    if coppice_mobile::desktop::run(None).is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    // Private operation requires a supported OS keystore.
    std::process::ExitCode::FAILURE
}
