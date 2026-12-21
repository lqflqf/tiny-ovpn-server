//! Start-up banner.
//!
//! The daemon writes the banner on stdout when it starts, before the first log
//! line. The banner shows the logo, the version and the image build time. It
//! does not show settings, keys or paths.

use std::io::Write;

/// Maximum width of the banner in columns, for a phone in portrait mode. A
/// longer field value makes the frame wider.
pub const MAX_WIDTH: usize = 40;

/// "OPENVPN" with a shadow. Each line has the same number of characters.
const LOGO: [&str; 6] = [
    " ██╗ ███╗ ████╗█╗ █╗█╗  █╗███╗ █╗ █╗",
    "█╔═█╗█╔═█╗█╔══╝██╗█║█║  █║█╔═█╗██╗█║",
    "█║ █║███╔╝███╗ █╚██║█║  █║███╔╝█╚██║",
    "█║ █║█╔═╝ █╔═╝ █║╚█║╚█╗█╔╝█╔═╝ █║╚█║",
    "╚██╔╝█║   ████╗█║ █║ ╚█╔╝ █║   █║ █║",
    " ╚═╝ ╚╝   ╚═══╝╚╝ ╚╝  ╚╝  ╚╝   ╚╝ ╚╝",
];

const REPO: &str = "lqflqf/tiny-ovpn-server";
const BASE: &str = "Alpine Linux · s6-overlay";

/// Image build time (UTC, ISO 8601). The image build sets `TOVPN_BUILD_TIME`.
/// Without it, the value is `unknown`.
pub fn build_time() -> &'static str {
    or_unknown(option_env!("TOVPN_BUILD_TIME"))
}

fn or_unknown(value: Option<&'static str>) -> &'static str {
    match value {
        Some(v) if !v.is_empty() => v,
        _ => "unknown",
    }
}

/// Make the banner text. Each line ends with a newline.
pub fn render(version: &str, build_time: &str) -> String {
    let fields = [
        ("repo", REPO),
        ("base", BASE),
        ("version", version),
        ("built", build_time),
    ];
    let info: Vec<String> = fields
        .iter()
        .map(|(key, value)| format!("▸ {key:<8} {value}"))
        .collect();
    let logo_width = LOGO.iter().map(|l| width(l)).max().unwrap_or(0);
    let content = info.iter().map(|l| width(l)).fold(logo_width, usize::max);
    // One space on each side of the content, and one border on each side.
    let inner = (content + 2).max(MAX_WIDTH - 2);
    let rule = "─".repeat(inner);
    let empty = format!("│{}│\n", " ".repeat(inner));
    let indent = " ".repeat((inner - logo_width) / 2);

    let mut out = format!("╭{rule}╮\n");
    out.push_str(&empty);
    for line in LOGO {
        out.push_str(&format!("│{:<inner$}│\n", format!("{indent}{line}")));
    }
    out.push_str(&empty);
    out.push_str(&format!("├{rule}┤\n"));
    out.push_str(&empty);
    for line in &info {
        out.push_str(&format!("│ {line:<w$}│\n", w = inner - 1));
    }
    out.push_str(&empty);
    out.push_str(&format!("╰{rule}╯\n"));
    out
}

/// Number of columns. All banner characters use one column.
fn width(s: &str) -> usize {
    s.chars().count()
}

/// Write the banner on stdout. An error is not important: the daemon logs it and continues.
pub fn print() {
    let text = render(crate::version(), build_time());
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        tracing::debug!("cannot write the start-up banner: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SINGLE_WIDTH: &str = "─│╭╮╰╯├┤█╗║╝═╚╔▸·";

    fn lines(text: &str) -> Vec<&str> {
        text.lines().collect()
    }

    #[test]
    fn normal_values_fit_max_width() {
        let text = render("2.7.10-r1", "2026-12-20T09:15:00Z");
        for line in lines(&text) {
            assert_eq!(width(line), MAX_WIDTH, "{line}");
        }
        assert!(text.contains("│ ▸ version  2.7.10-r1 "));
        assert!(text.contains("│ ▸ built    2026-12-20T09:15:00Z "));
        assert!(text.ends_with("╯\n"));
    }

    #[test]
    fn long_value_makes_frame_wider() {
        let version = "v".repeat(60);
        let text = render(&version, "unknown");
        let widths: Vec<usize> = lines(&text).iter().map(|l| width(l)).collect();
        assert!(widths[0] > MAX_WIDTH);
        assert!(widths.iter().all(|w| *w == widths[0]), "{widths:?}");
        assert!(text.contains(&format!("▸ version  {version} │")));
    }

    #[test]
    fn only_single_width_characters() {
        let text = render("2.7.10-r1", "2026-12-20T09:15:00Z");
        for c in text.chars() {
            assert!(
                c == '\n' || c == ' ' || c.is_ascii_graphic() || SINGLE_WIDTH.contains(c),
                "unexpected character {c:?}"
            );
        }
    }

    #[test]
    fn logo_lines_have_the_same_width() {
        assert!(LOGO.iter().all(|l| width(l) == width(LOGO[0])));
        assert!(width(LOGO[0]) + 4 <= MAX_WIDTH);
    }

    #[test]
    fn readme_has_the_same_logo() {
        let readme = include_str!("../README.md");
        // The README frame has two spaces on each side of the logo.
        let inner = width(LOGO[0]) + 4;
        let rule = "─".repeat(inner);
        let empty = format!("│{}│", " ".repeat(inner));
        let mut frame = vec![format!("╭{rule}╮"), empty.clone()];
        frame.extend(LOGO.iter().map(|l| format!("│  {l}  │")));
        frame.extend([empty, format!("╰{rule}╯")]);
        let block = format!(
            "<div align=\"center\">\n<pre>\n{}\n</pre>\n</div>\n",
            frame.join("\n")
        );
        assert!(readme.contains(&block), "README.md logo is not LOGO");
    }

    #[test]
    fn empty_or_missing_build_time_is_unknown() {
        assert_eq!(or_unknown(None), "unknown");
        assert_eq!(or_unknown(Some("")), "unknown");
        assert_eq!(
            or_unknown(Some("2026-12-20T09:15:00Z")),
            "2026-12-20T09:15:00Z"
        );
    }
}
