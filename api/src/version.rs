//! Chord versions, compared with the configured minimum.

/// The numeric part of a version such as `1.4.2` or `1.4.2-beta.1`, with
/// missing parts read as 0. A pre-release suffix is ignored.
pub fn parse(version: &str) -> Option<[u64; 3]> {
    let core = version.trim().split(['-', '+']).next()?;
    let mut parts = [0u64; 3];
    for (count, part) in core.split('.').enumerate() {
        if count == 3 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts[count] = part.parse().ok()?;
    }
    Some(parts)
}

/// Whether `version` is at least `minimum`. A version that does not parse is
/// not.
pub fn at_least(version: &str, minimum: &str) -> bool {
    match (parse(version), parse(minimum)) {
        (Some(version), Some(minimum)) => version >= minimum,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert!(at_least("1.10.0", "1.9.3"));
        assert!(at_least("1.4.2-beta.1", "1.4.2"));
        assert!(at_least("2", "1.99.99"));
        assert!(!at_least("1.4.1", "1.4.2"));
        assert!(!at_least("", "0.0.0"));
        assert!(!at_least("one", "0.0.0"));
        assert!(!at_least("1.2.3.4", "0.0.0"));
        assert_eq!(parse("0.0.0"), Some([0, 0, 0]));
    }
}
