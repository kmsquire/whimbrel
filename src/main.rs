use std::process::ExitCode;

fn main() -> ExitCode {
    whimbrel::redact_panics(env!("CARGO_BIN_NAME"));
    whimbrel::run(
        env!("CARGO_BIN_NAME"),
        env!("CARGO_PKG_VERSION"),
        std::env::args().skip(1),
    )
}
