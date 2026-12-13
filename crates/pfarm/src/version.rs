//! The build identity shown in every page footer, on the Health page and by `--version`.

/// "pfARM <crate version> (<short git commit>, built <UTC date>)".
pub const TEXT: &str = concat!(
    "pfARM ",
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("PFARM_GIT_COMMIT"),
    ", built ",
    env!("PFARM_BUILD_DATE"),
    ")"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_has_version_commit_and_date() {
        assert!(TEXT.starts_with(concat!("pfARM ", env!("CARGO_PKG_VERSION"), " (")));
        assert!(TEXT.ends_with(')'));
        assert!(TEXT.contains(", built "));
        let date = env!("PFARM_BUILD_DATE");
        assert_eq!(date.len(), 10);
        assert_eq!(date.as_bytes()[4], b'-');
    }
}
