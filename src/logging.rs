//! Logs, on stderr: what is fetched and from where, for whoever wants to know
//! why something went wrong. Off by default but for warnings.
//!
//! | flag   | level    |
//! |--------|----------|
//! | none   | warnings |
//! | `-v`   | info     |
//! | `-vv`  | debug    |
//! | `-vvv` | trace    |
//!
//! `BPF_EXPLORER_LOG`, an [`EnvFilter`] directive (e.g. `ureq=debug`),
//! overrides the flags.

use tracing_subscriber::{EnvFilter, fmt::time::Uptime};

/// The variable overriding the log filter.
pub const ENV: &str = "BPF_EXPLORER_LOG";

fn directives(verbose: u8) -> &'static str {
    match verbose {
        0 => "bpf_explorer=warn",
        1 => "bpf_explorer=info",
        2 => "debug",
        _ => "trace",
    }
}

/// Logs on stderr, as `verbose` (the count of `-v`) or [`ENV`] say.
pub fn init(verbose: u8) {
    let filter = std::env::var(ENV)
        .ok()
        .and_then(|directives| match EnvFilter::try_new(&directives) {
            Ok(filter) => Some(filter),
            Err(err) => {
                // logs aren't up yet
                crate::output::warn(format_args!("ignoring {ENV}={directives}: {err}"));
                None
            }
        })
        .unwrap_or_else(|| EnvFilter::new(directives(verbose)));

    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        // anstream drops the colours unless stderr is a terminal
        .with_writer(anstream::stderr)
        .with_ansi(true);
    match verbose {
        0 | 1 => builder.without_time().with_target(false).init(),
        _ => builder.with_timer(Uptime::default()).init(),
    }
}
