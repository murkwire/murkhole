//! Blocklists and allowlists

use std::{collections::HashSet, fs, io, net::IpAddr, path::PathBuf};

#[derive(Default)]
pub struct Lists {
    blocked: HashSet<Box<str>>,
    allowed: HashSet<Box<str>>,
}

impl Lists {
    pub fn load(block: &[PathBuf], allow: &[PathBuf]) -> io::Result<Self> {
        Ok(Self { blocked: read(block)?, allowed: read(allow)? })
    }

    #[cfg(test)]
    pub fn new(block: &str, allow: &str) -> Self {
        Self { blocked: domains(block).collect(), allowed: domains(allow).collect() }
    }

    pub fn blocked_count(&self) -> usize {
        self.blocked.len()
    }

    /// The blocklist entry that blocks name`, if any
    /// An entry also covers its subdomains
    pub fn blocked_by<'a>(&self, name: &'a str) -> Option<&'a str> {
        let parents = name.match_indices('.').map(|(dot, _)| &name[dot + 1..]);
        for domain in std::iter::once(name).chain(parents) {
            if self.allowed.contains(domain) {
                return None;
            }
            if self.blocked.contains(domain) {
                return Some(domain);
            }
        }
        None
    }
}

fn read(paths: &[PathBuf]) -> io::Result<HashSet<Box<str>>> {
    let mut found = HashSet::new();
    for path in paths {
        let text = fs::read(path)
            .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", path.display())))?;
        found.extend(domains(&String::from_utf8_lossy(&text)));
    }
    Ok(found)
}

pub fn domains(text: &str) -> impl Iterator<Item = Box<str>> {
    text.lines().flat_map(|line| {
        line.split('#').next().unwrap_or_default().split_whitespace().filter_map(|word| {
            let word = word.trim_start_matches("||").trim_start_matches("*.");
            let word = word.trim_end_matches('^').trim_end_matches('.');
            let is_domain = word.contains('.')
                && word.parse::<IpAddr>().is_err()
                && word != "localhost.localdomain"
                && word.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
            is_domain.then(|| word.to_ascii_lowercase().into())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_every_format() {
        let text = "# comment\n127.0.0.1 localhost\n127.0.0.1 localhost.localdomain\n::1 ip6-localhost\n\
                    0.0.0.0 0.0.0.0\n0.0.0.0 Ads.Example.com # note\n0.0.0.0 a.test b.test\r\n\
                    plain.test\n||adblock.test^\n*.wild.test\n! title: x.y/z\n\n";
        let found: Vec<_> = domains(text).collect();
        let found: Vec<&str> = found.iter().map(AsRef::as_ref).collect();
        assert_eq!(
            found,
            ["ads.example.com", "a.test", "b.test", "plain.test", "adblock.test", "wild.test"]
        );
    }

    #[test]
    fn blocks_subdomains_but_not_lookalikes() {
        let lists = Lists::new("ads.test", "");
        assert_eq!(lists.blocked_by("ads.test"), Some("ads.test"));
        assert_eq!(lists.blocked_by("eu.ads.test"), Some("ads.test"));
        assert_eq!(lists.blocked_by("notads.test"), None);
        assert_eq!(lists.blocked_by("test"), None);
        assert_eq!(lists.blocked_by(""), None);
    }

    #[test]
    fn closest_entry_wins() {
        let lists = Lists::new(
            "example.test\nads.cdn.example.test\nboth.test",
            "cdn.example.test\nboth.test",
        );
        assert!(lists.blocked_by("example.test").is_some());
        assert!(lists.blocked_by("img.cdn.example.test").is_none());
        assert!(lists.blocked_by("ads.cdn.example.test").is_some());
        assert!(lists.blocked_by("both.test").is_none());
    }
}
