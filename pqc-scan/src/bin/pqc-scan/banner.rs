//! MAY-PQC banner for interactive scans.

use std::ffi::OsStr;
use std::io::{IsTerminal as _, Write as _};

const LOGO: &str = r#"  __  __     _  __   __      ____    ___    ____
 |  \/  |   / \ \ \ / /     |  _ \  / _ \  / ___|
 | |\/| |  / _ \ \ V /_____ | |_) || | | || |
 | |  | | / ___ \ | ||_____||  __/ | |_| || |___
 |_|  |_|/_/   \_\|_|       |_|     \__\_\ \____|
"#;

fn non_empty(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| !v.is_empty())
}

/// Any non-empty value disables the banner. OsStr also accepts values
/// that are not valid Unicode.
fn should_show_banner(is_tty: bool, no_banner_flag: bool, env_value: Option<&OsStr>) -> bool {
    is_tty && !no_banner_flag && !non_empty(env_value)
}

/// CI systems usually do not attach a terminal, but some allocate one anyway.
fn is_ci(value: Option<&OsStr>) -> bool {
    match value {
        Some(v) if !v.is_empty() => v != "0" && !v.eq_ignore_ascii_case("false"),
        _ => false,
    }
}

fn use_color(is_tty: bool, no_color: Option<&OsStr>) -> bool {
    is_tty && no_color.is_none()
}

fn render(color: bool) -> String {
    let version = concat!(
        "pqc-scan v",
        env!("CARGO_PKG_VERSION"),
        " - hors ligne - sans compte - sans telemetrie\n"
    );
    if color {
        format!("\x1b[1;36m{LOGO}\x1b[0m{version}\n")
    } else {
        format!("{LOGO}{version}\n")
    }
}

/// Print the banner to stderr only. A closed stderr must not fail the scan.
pub(crate) fn print(no_banner: bool) {
    let stderr = std::io::stderr();
    let is_tty = stderr.is_terminal();
    if !is_tty || no_banner {
        return;
    }
    let disabled = std::env::var_os("PQC_NO_BANNER");
    let ci = ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD"]
        .iter()
        .any(|name| is_ci(std::env::var_os(name).as_deref()));
    if ci || !should_show_banner(is_tty, no_banner, disabled.as_deref()) {
        return;
    }

    let no_color = std::env::var_os("NO_COLOR");
    let term = std::env::var("TERM").ok();
    // Legacy Windows consoles print ANSI escape sequences literally. Enable
    // color there only for terminals that advertise ANSI support.
    let ansi_supported = term.as_deref() != Some("dumb")
        && (!cfg!(windows)
            || std::env::var_os("WT_SESSION").is_some()
            || std::env::var_os("ANSICON").is_some()
            || std::env::var_os("ConEmuANSI").is_some_and(|v| v == "ON")
            || term.as_deref().is_some_and(|t| {
                t.starts_with("xterm") || t == "ansi" || t == "cygwin" || t.starts_with("screen")
            }));
    let color = use_color(is_tty, no_color.as_deref()) && ansi_supported;
    let mut lock = stderr.lock();
    let _ = lock.write_all(render(color).as_bytes());
    let _ = lock.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_is_shown_on_a_terminal_by_default() {
        assert!(should_show_banner(true, false, None));
        assert!(should_show_banner(true, false, Some(OsStr::new(""))));
    }

    #[test]
    fn banner_is_hidden_without_a_terminal_or_when_disabled() {
        for is_tty in [false, true] {
            for flag in [false, true] {
                for env in [
                    None,
                    Some(""),
                    Some("1"),
                    Some("0"),
                    Some("false"),
                    Some(" "),
                ] {
                    let expected = is_tty && !flag && env.unwrap_or("").is_empty();
                    assert_eq!(
                        should_show_banner(is_tty, flag, env.map(OsStr::new)),
                        expected,
                        "tty={is_tty}, flag={flag}, env={env:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn ci_variables_are_detected() {
        assert!(!is_ci(None));
        assert!(!is_ci(Some(OsStr::new(""))));
        assert!(!is_ci(Some(OsStr::new("0"))));
        assert!(!is_ci(Some(OsStr::new("false"))));
        assert!(is_ci(Some(OsStr::new("true"))));
        assert!(is_ci(Some(OsStr::new("1"))));
    }

    #[test]
    fn banner_is_ascii_and_fits_in_eighty_columns() {
        assert!(LOGO.lines().count() >= 5);
        let plain = render(false);
        for text in [LOGO, plain.as_str()] {
            for line in text.lines() {
                assert!(line.len() <= 80, "line too long: {line}");
                assert!(
                    line.bytes().all(|b| (0x20..=0x7e).contains(&b)),
                    "line is not printable ASCII: {line}"
                );
            }
        }
        assert!(plain.contains(concat!("pqc-scan v", env!("CARGO_PKG_VERSION"))));
    }

    #[test]
    fn color_requires_a_terminal_and_no_no_color_variable() {
        assert!(use_color(true, None));
        assert!(!use_color(false, None));
        assert!(!use_color(true, Some(OsStr::new("1"))));
        assert!(!use_color(true, Some(OsStr::new(""))));
        let colored = render(true);
        assert!(colored.contains("\x1b[1;36m"));
        assert_eq!(
            colored.replace("\x1b[1;36m", "").replace("\x1b[0m", ""),
            render(false)
        );
    }
}
