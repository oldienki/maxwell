use std::borrow::Cow;

use crate::error::DomainError;

pub(crate) const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// Validates and normalizes an ASCII FQDN.
///
/// Strips at most one trailing dot and lowercases ASCII uppercase bytes.
/// Returns `Cow::Borrowed` with zero heap allocation when `raw` is already normalized.
pub(crate) fn normalize_domain(raw: &str) -> Result<Cow<'_, str>, DomainError> {
    if raw.is_empty() {
        return Err(DomainError::Empty);
    }

    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() {
        return Err(DomainError::Empty);
    }

    let bytes = trimmed.as_bytes();
    if bytes.len() > MAX_DOMAIN_LEN {
        return Err(DomainError::TooLong);
    }
    if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return Err(DomainError::EmptyLabel);
    }
    if bytes.array_windows::<2>().any(|w| *w == *b"..") {
        return Err(DomainError::EmptyLabel);
    }

    let mut has_upper = false;
    for label in trimmed.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() {
            return Err(DomainError::EmptyLabel);
        }
        if lb.len() > MAX_LABEL_LEN {
            return Err(DomainError::LabelTooLong);
        }
        if lb[0] == b'-' || lb[lb.len() - 1] == b'-' {
            return Err(DomainError::InvalidHyphen);
        }
        for &b in lb {
            if b.is_ascii_uppercase() {
                has_upper = true;
            } else if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
                return Err(DomainError::InvalidCharacter);
            }
        }
    }

    if has_upper {
        Ok(Cow::Owned(trimmed.to_ascii_lowercase()))
    } else {
        Ok(Cow::Borrowed(trimmed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_borrows_normalized_and_lowercases_when_needed() {
        let borrowed = normalize_domain("api.example.com").unwrap();
        assert!(matches!(borrowed, Cow::Borrowed("api.example.com")));

        let stripped = normalize_domain("api.example.com.").unwrap();
        assert!(matches!(stripped, Cow::Borrowed("api.example.com")));

        let lowered = normalize_domain("API.Example.COM.").unwrap();
        assert!(matches!(lowered, Cow::Owned(ref s) if s == "api.example.com"));
    }

    #[test]
    fn edge_cases_max_lengths_single_label_underscore_and_punycode() {
        assert_eq!(normalize_domain("localhost").unwrap().as_ref(), "localhost");
        assert_eq!(
            normalize_domain("_443._https.xn--bcher-kva.example")
                .unwrap()
                .as_ref(),
            "_443._https.xn--bcher-kva.example"
        );

        let max_label = "a".repeat(63);
        assert_eq!(normalize_domain(&max_label).unwrap().as_ref(), max_label);

        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes
        let max_domain = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_domain.len(), 253);
        assert!(matches!(
            normalize_domain(&max_domain),
            Ok(Cow::Borrowed(_))
        ));

        // Trailing dot does not count toward the 253-byte normalized limit.
        let max_with_dot = format!("{max_domain}.");
        assert_eq!(max_with_dot.len(), 254);
        assert!(matches!(
            normalize_domain(&max_with_dot),
            Ok(Cow::Borrowed(_))
        ));
    }

    #[test]
    fn negative_cases_reject_malformed_domains() {
        assert_eq!(normalize_domain(""), Err(DomainError::Empty));
        assert_eq!(normalize_domain("."), Err(DomainError::Empty));
        assert_eq!(normalize_domain(".."), Err(DomainError::EmptyLabel));
        assert_eq!(
            normalize_domain(".example.com"),
            Err(DomainError::EmptyLabel)
        );
        assert_eq!(
            normalize_domain("example.com.."),
            Err(DomainError::EmptyLabel)
        );
        assert_eq!(normalize_domain("a..b.com"), Err(DomainError::EmptyLabel));
        assert_eq!(
            normalize_domain("-a.example.com"),
            Err(DomainError::InvalidHyphen)
        );
        assert_eq!(
            normalize_domain("a-.example.com"),
            Err(DomainError::InvalidHyphen)
        );
        assert_eq!(
            normalize_domain("*.example.com"),
            Err(DomainError::InvalidCharacter)
        );
        assert_eq!(
            normalize_domain("exa mple.com"),
            Err(DomainError::InvalidCharacter)
        );
        assert_eq!(
            normalize_domain("пример.рф"),
            Err(DomainError::InvalidCharacter)
        );

        let over_label = "a".repeat(64);
        assert_eq!(
            normalize_domain(&over_label),
            Err(DomainError::LabelTooLong)
        );

        let over_domain = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(over_domain.len(), 254);
        assert_eq!(normalize_domain(&over_domain), Err(DomainError::TooLong));
    }
}
