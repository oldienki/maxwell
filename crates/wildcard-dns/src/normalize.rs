use std::borrow::Cow;

use crate::error::DomainError;

pub(crate) const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

const CLASS_INVALID: u8 = 0;
const CLASS_LOWER_OR_NUM: u8 = 1;
const CLASS_UPPER: u8 = 2;
const CLASS_HYPHEN: u8 = 3;
const CLASS_DOT: u8 = 4;

const DOMAIN_CHAR_CLASS: [u8; 256] = build_domain_lut();

const fn build_domain_lut() -> [u8; 256] {
    let mut table = [CLASS_INVALID; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        table[i] = if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' {
            CLASS_LOWER_OR_NUM
        } else if b.is_ascii_uppercase() {
            CLASS_UPPER
        } else if b == b'-' {
            CLASS_HYPHEN
        } else if b == b'.' {
            CLASS_DOT
        } else {
            CLASS_INVALID
        };
        i += 1;
    }
    table
}

/// Validates and normalizes an ASCII FQDN in a single pass.
///
/// Strips at most one trailing dot and lowercases ASCII uppercase bytes.
/// Returns `Cow::Borrowed` with zero heap allocation when `raw` is already normalized.
pub(crate) fn normalize_domain(raw: &str) -> Result<Cow<'_, str>, DomainError> {
    if raw.is_empty() {
        return Err(DomainError::Empty);
    }

    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return Err(DomainError::Empty);
    }
    if bytes.len() > MAX_DOMAIN_LEN {
        return Err(DomainError::TooLong);
    }

    let mut label_len = 0usize;
    let mut prev_byte = 0u8;
    let mut has_upper = false;

    for &b in bytes {
        match DOMAIN_CHAR_CLASS[usize::from(b)] {
            CLASS_LOWER_OR_NUM => {
                label_len += 1;
                if label_len > MAX_LABEL_LEN {
                    return Err(DomainError::LabelTooLong);
                }
            }
            CLASS_UPPER => {
                has_upper = true;
                label_len += 1;
                if label_len > MAX_LABEL_LEN {
                    return Err(DomainError::LabelTooLong);
                }
            }
            CLASS_HYPHEN => {
                if label_len == 0 {
                    return Err(DomainError::InvalidHyphen);
                }
                label_len += 1;
                if label_len > MAX_LABEL_LEN {
                    return Err(DomainError::LabelTooLong);
                }
            }
            CLASS_DOT => {
                if label_len == 0 {
                    return Err(DomainError::EmptyLabel);
                }
                if prev_byte == b'-' {
                    return Err(DomainError::InvalidHyphen);
                }
                label_len = 0;
            }
            _ => return Err(DomainError::InvalidCharacter),
        }
        prev_byte = b;
    }

    if label_len == 0 {
        return Err(DomainError::EmptyLabel);
    }
    if prev_byte == b'-' {
        return Err(DomainError::InvalidHyphen);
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
        assert_eq!(normalize_domain("a-b.c-d").unwrap().as_ref(), "a-b.c-d");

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
            normalize_domain("example.com-"),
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
