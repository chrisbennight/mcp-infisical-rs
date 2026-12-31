//! Deterministic local search over the served operation catalog.

pub(crate) const REVIEWED_ALIASES: &[(&str, &str)] = &[
    (
        "secretRotations.sql.rotate",
        "rotate database password credential credentials",
    ),
    (
        "dynamicSecretLeases.create",
        "create temporary database credential credentials",
    ),
    ("secrets.metadata.list", "name names without"),
    ("secrets.reveal", "read show reveal secret value password"),
    ("sshCertificates.sign", "sign ssh certificate public key"),
    ("kms.encrypt", "encrypt data"),
];

pub(crate) fn query_terms(query: &str) -> Result<Vec<String>, &'static str> {
    if query.chars().count() > 128 {
        return Err("query must contain at most 128 characters");
    }
    let terms: Vec<_> = query
        .split(|character: char| !character.is_alphanumeric())
        .filter(|term| !term.is_empty())
        .map(str::to_lowercase)
        .collect();
    if terms.is_empty() {
        return Err("query must contain a word; omit query to browse operations");
    }
    Ok(terms)
}

/// Keep both forms so a single identifier and its separate words remain searchable.
pub(crate) struct SearchText {
    name: String,
    words: String,
    description: String,
    aliases: &'static str,
}

impl SearchText {
    pub(crate) fn new(name: &str, description: &str) -> Self {
        let mut words = String::with_capacity(name.len());
        for ch in name.chars() {
            if ch.is_ascii_uppercase() {
                words.push(' ');
            }
            words.push(if ch == '.' {
                ' '
            } else {
                ch.to_ascii_lowercase()
            });
        }
        Self {
            name: name.to_ascii_lowercase(),
            words,
            description: description.to_lowercase(),
            aliases: REVIEWED_ALIASES
                .iter()
                .find_map(|(operation, aliases)| (*operation == name).then_some(*aliases))
                .unwrap_or_default(),
        }
    }

    pub(crate) fn score(&self, terms: &[String]) -> Option<u32> {
        if terms.is_empty() {
            return Some(0);
        }
        if self.name.split('.').eq(terms) || self.words.split_ascii_whitespace().eq(terms) {
            return Some(u32::MAX);
        }
        if self.name.rsplit('.').eq(terms) {
            return Some(u32::MAX - 1);
        }
        terms.iter().try_fold(0, |score, term| {
            let weight = if self.words.split_ascii_whitespace().any(|word| word == term) {
                30
            } else if self.name.contains(term) {
                20
            } else if self
                .aliases
                .split_ascii_whitespace()
                .any(|word| word == term)
            {
                10
            } else if self.description.contains(term) {
                1
            } else {
                return None;
            };
            Some(score + weight)
        })
    }
}

pub(crate) fn brief(description: &str) -> String {
    let sentence = description
        .split_once(". ")
        .map_or(description, |(first, _)| first);
    if sentence.chars().count() <= 160 {
        sentence.to_owned()
    } else {
        sentence.chars().take(159).chain(['…']).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewed_intent_aliases_match_all_query_terms() {
        let terms = query_terms("Rotate database password").unwrap();
        assert!(
            SearchText::new("secretRotations.sql.rotate", "Rotate credentials.")
                .score(&terms)
                .is_some()
        );
        assert!(
            SearchText::new("secrets.reveal", "Read a password.")
                .score(&terms)
                .is_none()
        );
    }

    #[test]
    fn bounds_count_unicode_characters_and_summaries_do_not_split_them() {
        assert!(query_terms(&"é".repeat(128)).is_ok());
        assert!(query_terms(&"é".repeat(129)).is_err());
        assert!(query_terms("!? ").is_err());
        assert_eq!(brief(&"é".repeat(161)).chars().count(), 160);
        assert_eq!(brief("First sentence. More detail."), "First sentence");
    }
}
