use crate::error::PatternError;
use crate::normalize::{MAX_DOMAIN_LEN, normalize_domain};

/// Compiled zero-allocation domain matcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompiledMatcher {
    /// `example.com`: matches `example.com` and all subdomains (`*.example.com`).
    Site(Box<str>),
    /// `.example.com`: matches only `example.com`.
    Exact(Box<str>),
    /// `*.example.com`: matches only subdomains (`a.example.com`, `a.b.example.com`).
    Subdomain(Box<str>),
    /// `*`: matches every valid normalized domain.
    MatchAll,
    /// `cdn.*`: matches domains starting with the literal prefix.
    Prefix(Box<str>),
    /// `*cdn.net`: matches domains ending with the literal suffix.
    Suffix(Box<str>),
    /// General wildcard pattern containing `*` and/or `?`.
    Glob(Box<str>),
}

/// Classification used by `PatternIndex` to route exact/site/subdomain patterns to O(1)/O(L) maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatternIndexKind<'a> {
    Exact(&'a str),
    Site(&'a str),
    Subdomain(&'a str),
    Wildcard,
}

/// Result of parsing and canonicalizing a pattern string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedPattern {
    pub(crate) normalized_text: Box<str>,
    pub(crate) matcher: CompiledMatcher,
}

impl CompiledMatcher {
    /// Parses, validates, and compiles a domain pattern.
    pub(crate) fn parse(raw: &str) -> Result<ParsedPattern, PatternError> {
        if raw.is_empty() {
            return Err(PatternError::Empty);
        }

        for &b in raw.as_bytes() {
            if !(b.is_ascii_alphanumeric()
                || b == b'-'
                || b == b'_'
                || b == b'.'
                || b == b'*'
                || b == b'?')
            {
                return Err(PatternError::InvalidCharacter);
            }
        }

        if raw.ends_with("*.") {
            return Err(PatternError::EmptyLabel);
        }

        let trimmed = raw.strip_suffix('.').unwrap_or(raw);
        if trimmed.is_empty() {
            return Err(PatternError::Empty);
        }
        if trimmed.ends_with('.')
            || trimmed
                .as_bytes()
                .array_windows::<2>()
                .any(|w| *w == *b"..")
        {
            return Err(PatternError::EmptyLabel);
        }

        if let Some(exact_raw) = trimmed.strip_prefix('.') {
            if exact_raw.contains('*') || exact_raw.contains('?') {
                return Err(PatternError::WildcardWithLeadingDot);
            }
            let norm = normalize_domain(exact_raw)?;
            let mut normalized_text = String::with_capacity(norm.len() + 1);
            normalized_text.push('.');
            normalized_text.push_str(&norm);
            return Ok(ParsedPattern {
                normalized_text: normalized_text.into_boxed_str(),
                matcher: CompiledMatcher::Exact(norm.into_owned().into_boxed_str()),
            });
        }

        let mut canonical = String::with_capacity(trimmed.len());
        let mut prev_star = false;
        for b in trimmed.bytes() {
            let lower = b.to_ascii_lowercase();
            if lower == b'*' {
                if !prev_star {
                    canonical.push('*');
                    prev_star = true;
                }
            } else {
                canonical.push(char::from(lower));
                prev_star = false;
            }
        }

        if canonical.len() > MAX_DOMAIN_LEN {
            return Err(PatternError::TooLong);
        }

        let has_wildcard = canonical.contains('*') || canonical.contains('?');
        if !has_wildcard {
            let norm = normalize_domain(&canonical)?;
            let owned: Box<str> = norm.into_owned().into_boxed_str();
            return Ok(ParsedPattern {
                normalized_text: owned.clone(),
                matcher: CompiledMatcher::Site(owned),
            });
        }

        if canonical == "*" {
            return Ok(ParsedPattern {
                normalized_text: "*".into(),
                matcher: CompiledMatcher::MatchAll,
            });
        }

        if let Some(rest) = canonical.strip_prefix("*.")
            && !rest.contains('*')
            && !rest.contains('?')
        {
            let norm = normalize_domain(rest)?;
            let normalized_text: Box<str> = format!("*.{norm}").into_boxed_str();
            return Ok(ParsedPattern {
                normalized_text,
                matcher: CompiledMatcher::Subdomain(norm.into_owned().into_boxed_str()),
            });
        }

        if let Some(prefix) = canonical.strip_suffix('*')
            && !prefix.contains('*')
            && !prefix.contains('?')
        {
            return Ok(ParsedPattern {
                normalized_text: canonical.clone().into_boxed_str(),
                matcher: CompiledMatcher::Prefix(prefix.into()),
            });
        }

        if let Some(suffix) = canonical.strip_prefix('*')
            && !suffix.contains('*')
            && !suffix.contains('?')
        {
            return Ok(ParsedPattern {
                normalized_text: canonical.clone().into_boxed_str(),
                matcher: CompiledMatcher::Suffix(suffix.into()),
            });
        }

        let boxed = canonical.into_boxed_str();
        Ok(ParsedPattern {
            normalized_text: boxed.clone(),
            matcher: CompiledMatcher::Glob(boxed),
        })
    }

    /// Classifies this matcher for structured indexing in `PatternIndex`.
    #[inline]
    pub(crate) fn index_kind(&self) -> PatternIndexKind<'_> {
        match self {
            CompiledMatcher::Exact(target) => PatternIndexKind::Exact(target),
            CompiledMatcher::Site(target) => PatternIndexKind::Site(target),
            CompiledMatcher::Subdomain(target) => PatternIndexKind::Subdomain(target),
            CompiledMatcher::MatchAll
            | CompiledMatcher::Prefix(_)
            | CompiledMatcher::Suffix(_)
            | CompiledMatcher::Glob(_) => PatternIndexKind::Wildcard,
        }
    }

    /// Evaluates the matcher against an already-normalized ASCII domain name.
    ///
    /// Performs zero locks and zero heap allocations.
    #[inline]
    pub(crate) fn matches_raw(&self, normalized_domain: &str) -> bool {
        match self {
            CompiledMatcher::Site(target) => {
                normalized_domain == target.as_ref()
                    || is_strict_subdomain(normalized_domain, target)
            }
            CompiledMatcher::Exact(target) => normalized_domain == target.as_ref(),
            CompiledMatcher::Subdomain(target) => is_strict_subdomain(normalized_domain, target),
            CompiledMatcher::MatchAll => true,
            CompiledMatcher::Prefix(prefix) => normalized_domain.starts_with(prefix.as_ref()),
            CompiledMatcher::Suffix(suffix) => normalized_domain.ends_with(suffix.as_ref()),
            CompiledMatcher::Glob(pat) => glob_match(pat.as_bytes(), normalized_domain.as_bytes()),
        }
    }
}

#[inline]
fn is_strict_subdomain(domain: &str, suffix: &str) -> bool {
    domain.len() > suffix.len()
        && domain.ends_with(suffix)
        && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
}

/// Iterative two-pointer wildcard glob matcher for `*` and `?` over ASCII bytes.
///
/// Runs in $O(N \cdot M)$ worst case ($N, M \le 253$) with zero recursion and zero allocations.
fn glob_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut match_ti) = (None::<usize>, 0usize);

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }

    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DomainError;

    #[test]
    fn site_exact_and_subdomain_semantics_are_distinct() {
        let site = CompiledMatcher::parse("EXAMPLE.COM.").unwrap();
        assert_eq!(site.normalized_text.as_ref(), "example.com");
        assert!(matches!(site.matcher, CompiledMatcher::Site(_)));
        assert!(site.matcher.matches_raw("example.com"));
        assert!(site.matcher.matches_raw("a.example.com"));
        assert!(site.matcher.matches_raw("a.b.example.com"));
        assert!(!site.matcher.matches_raw("myexample.com"));

        let exact = CompiledMatcher::parse(".EXAMPLE.COM.").unwrap();
        assert_eq!(exact.normalized_text.as_ref(), ".example.com");
        assert!(matches!(exact.matcher, CompiledMatcher::Exact(_)));
        assert!(exact.matcher.matches_raw("example.com"));
        assert!(!exact.matcher.matches_raw("a.example.com"));
        assert!(!exact.matcher.matches_raw("myexample.com"));

        let sub = CompiledMatcher::parse("*.EXAMPLE.COM.").unwrap();
        assert_eq!(sub.normalized_text.as_ref(), "*.example.com");
        assert!(matches!(sub.matcher, CompiledMatcher::Subdomain(_)));
        assert!(!sub.matcher.matches_raw("example.com"));
        assert!(sub.matcher.matches_raw("a.example.com"));
        assert!(sub.matcher.matches_raw("a.b.example.com"));
        assert!(!sub.matcher.matches_raw("myexample.com"));
    }

    #[test]
    fn match_all_prefix_suffix_and_glob_variants() {
        let all = CompiledMatcher::parse("***").unwrap();
        assert_eq!(all.normalized_text.as_ref(), "*");
        assert_eq!(all.matcher, CompiledMatcher::MatchAll);
        assert!(all.matcher.matches_raw("anything.example.com"));

        let prefix = CompiledMatcher::parse("CDN.**").unwrap();
        assert_eq!(prefix.normalized_text.as_ref(), "cdn.*");
        assert!(matches!(prefix.matcher, CompiledMatcher::Prefix(_)));
        assert!(prefix.matcher.matches_raw("cdn.example.com"));
        assert!(!prefix.matcher.matches_raw("mycdn.example.com"));

        let suffix = CompiledMatcher::parse("*CDN.NET").unwrap();
        assert_eq!(suffix.normalized_text.as_ref(), "*cdn.net");
        assert!(matches!(suffix.matcher, CompiledMatcher::Suffix(_)));
        assert!(suffix.matcher.matches_raw("cdn.net"));
        assert!(suffix.matcher.matches_raw("edge-cdn.net"));
        assert!(suffix.matcher.matches_raw("a.cdn.net"));
        assert!(!suffix.matcher.matches_raw("cdn.net.org"));

        let glob = CompiledMatcher::parse("api.**.v?.example.com").unwrap();
        assert_eq!(glob.normalized_text.as_ref(), "api.*.v?.example.com");
        assert!(matches!(glob.matcher, CompiledMatcher::Glob(_)));
        assert!(glob.matcher.matches_raw("api.eu.v1.example.com"));
        assert!(glob.matcher.matches_raw("api.us.east.v2.example.com"));
        assert!(!glob.matcher.matches_raw("api.eu.v10.example.com"));
        assert!(!glob.matcher.matches_raw("api.eu.v1.other.com"));
    }

    #[test]
    fn pathological_glob_finishes_without_backtracking_blowup() {
        // 30 "*a" groups followed by "b" against 200 'a's + 'c'
        let pat = format!("{}b", "*a".repeat(30));
        let parsed = CompiledMatcher::parse(&pat).unwrap();
        let input = format!("{}c", "a".repeat(200));
        assert!(!parsed.matcher.matches_raw(&input));
    }

    #[test]
    fn negative_cases_reject_invalid_patterns() {
        assert_eq!(CompiledMatcher::parse(""), Err(PatternError::Empty));
        assert_eq!(CompiledMatcher::parse("."), Err(PatternError::Empty));
        assert_eq!(CompiledMatcher::parse(".."), Err(PatternError::EmptyLabel));
        assert_eq!(
            CompiledMatcher::parse("example.com.."),
            Err(PatternError::EmptyLabel)
        );
        assert_eq!(
            CompiledMatcher::parse("a..*.com"),
            Err(PatternError::EmptyLabel)
        );
        assert_eq!(
            CompiledMatcher::parse(".*"),
            Err(PatternError::WildcardWithLeadingDot)
        );
        assert_eq!(
            CompiledMatcher::parse(".api.*.example.com"),
            Err(PatternError::WildcardWithLeadingDot)
        );
        assert_eq!(
            CompiledMatcher::parse(".v?.example.com"),
            Err(PatternError::WildcardWithLeadingDot)
        );
        assert_eq!(
            CompiledMatcher::parse("*.example.com "),
            Err(PatternError::InvalidCharacter)
        );
        assert_eq!(
            CompiledMatcher::parse("api/example.com"),
            Err(PatternError::InvalidCharacter)
        );
        assert_eq!(
            CompiledMatcher::parse("*-bad."),
            Ok(ParsedPattern {
                normalized_text: "*-bad".into(),
                matcher: CompiledMatcher::Suffix("-bad".into()),
            })
        );
        assert_eq!(
            CompiledMatcher::parse(".-bad.example.com"),
            Err(PatternError::InvalidDomain(DomainError::InvalidHyphen))
        );
        assert_eq!(
            CompiledMatcher::parse("*.-bad.example.com"),
            Err(PatternError::InvalidDomain(DomainError::InvalidHyphen))
        );
        assert_eq!(CompiledMatcher::parse("*."), Err(PatternError::EmptyLabel));

        let too_long_glob = format!("a*{}", "b".repeat(252));
        assert_eq!(too_long_glob.len(), 254);
        assert_eq!(
            CompiledMatcher::parse(&too_long_glob),
            Err(PatternError::TooLong)
        );
    }
}
