//! Chord versions, compared with the configured minimum.

use std::cmp::Ordering;

/// A version such as `1.4.2` or `1.0.0-beta.16`, ordered as Semantic
/// Versioning orders precedence: by the numbers, then a pre-release below
/// the release it leads to, pre-releases compared identifier by identifier.
/// Build metadata after a `+` is ignored.
#[derive(Debug, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<Identifier>,
}

/// One dot-separated part of a pre-release. Numbers sort below words, and
/// numbers by value.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Identifier {
    Number(u64),
    Word(String),
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The version `version` names, with missing numbers read as 0, or `None`
/// when it is not one.
pub fn parse(version: &str) -> Option<Version> {
    let version = version.trim();
    let version = version
        .split_once('+')
        .map_or(version, |(version, _)| version);
    let (core_text, pre_text) = match version.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (version, None),
    };
    let mut core = [0u64; 3];
    for (count, part) in core_text.split('.').enumerate() {
        if count == 3 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        core[count] = part.parse().ok()?;
    }
    let mut pre = Vec::new();
    if let Some(pre_text) = pre_text {
        for part in pre_text.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            pre.push(if part.bytes().all(|b| b.is_ascii_digit()) {
                Identifier::Number(part.parse().ok()?)
            } else {
                Identifier::Word(part.to_owned())
            });
        }
    }
    Some(Version { core, pre })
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
        assert!(at_least("2", "1.99.99"));
        assert!(at_least("1.4.2+build.7", "1.4.2"));
        assert!(!at_least("1.4.1", "1.4.2"));
        assert!(!at_least("", "0.0.0"));
        assert!(!at_least("one", "0.0.0"));
        assert!(!at_least("1.2.3.4", "0.0.0"));
        assert!(!at_least("1.0.0-", "0.0.0"));
        assert!(!at_least("1.0.0-beta..1", "0.0.0"));
        assert!(parse("0.0.0").is_some());
    }

    #[test]
    fn a_pre_release_sorts_below_its_release() {
        assert!(!at_least("1.0.0-beta.15", "1.0.0-beta.16"));
        assert!(at_least("1.0.0-beta.16", "1.0.0-beta.16"));
        assert!(at_least("1.0.0-beta.17", "1.0.0-beta.16"));
        assert!(at_least("1.0.0-beta.100", "1.0.0-beta.16"));
        assert!(at_least("1.0.0", "1.0.0-beta.16"));
        assert!(at_least("1.0.1-alpha.1", "1.0.0"));
        assert!(!at_least("1.4.2-beta.1", "1.4.2"));
        assert!(!at_least("0.9.9", "1.0.0-beta.16"));
        // Semantic Versioning's own example of precedence.
        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for pair in ordered.windows(2) {
            assert!(parse(pair[0]) < parse(pair[1]), "{} < {}", pair[0], pair[1]);
        }
    }
}
