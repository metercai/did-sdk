//! Canonical Person nickname normalization and validation.
//!
//! A nickname is normalized exactly once, in this order:
//!
//! 1. Unicode NFKC compatibility normalization;
//! 2. Unicode default case folding;
//! 3. removal of leading/trailing ASCII spaces and collapse of runs of ASCII spaces;
//! 4. Unicode NFC composition.
//!
//! Only U+0020 is treated as whitespace during step 3. Tabs, newlines and other whitespace that
//! survives normalization are rejected rather than silently removed. The normalized form is what
//! [`CanonicalNickname::as_str`] returns. Input that normalizes to fewer than 2 or more than 32
//! Unicode scalar values is rejected, never truncated.
//!
//! Allowed scalars are Unicode letters (every script, including Chinese), combining marks that
//! extend a preceding letter or decimal digit, Unicode decimal digits (`Nd`), U+0020, and the
//! separators `-`, `_`, `·` and `'`. A run of combining marks may extend its base, but a mark
//! cannot start a nickname or follow a space/separator. Every other scalar (symbols, emoji,
//! control and format characters, zero-width joiners, bidi controls, newlines and punctuation
//! other than the listed separators) is rejected.
//!
//! This type canonicalizes Person nicknames for protocol use. A display nickname is a separate,
//! user-facing string and is intentionally not canonicalized by this type.

use std::fmt;
use std::str::FromStr;

use caseless::default_case_fold_str;
use thiserror::Error;
use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;

/// Minimum canonical nickname length, in Unicode scalar values.
pub const NICKNAME_MIN_SCALARS: usize = 2;
/// Maximum canonical nickname length, in Unicode scalar values.
pub const NICKNAME_MAX_SCALARS: usize = 32;

/// Nickname normalization or validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum NicknameError {
    /// The normalized nickname is outside the accepted length range.
    #[error(
        "nickname must contain {NICKNAME_MIN_SCALARS}..={NICKNAME_MAX_SCALARS} Unicode scalar values"
    )]
    LengthOutOfRange {
        /// Number of Unicode scalar values after normalization.
        scalars: usize,
    },
    /// The normalized nickname contains a character outside the allowed set.
    #[error("nickname contains a disallowed character at scalar index {index}")]
    DisallowedCharacter {
        /// Unicode scalar index of the first disallowed character.
        index: usize,
    },
    /// A combining mark does not extend a base character.
    #[error(
        "nickname contains a combining mark at scalar index {index} without a preceding base character"
    )]
    CombiningMarkWithoutBase {
        /// Unicode scalar index of the unbound combining mark.
        index: usize,
    },
}

impl NicknameError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::LengthOutOfRange { .. } => "nickname_length_out_of_range",
            Self::DisallowedCharacter { .. } => "nickname_disallowed_character",
            Self::CombiningMarkWithoutBase { .. } => "nickname_combining_mark_without_base",
        }
    }
}

/// A validated, canonical Person nickname.
///
/// Construct values only through [`CanonicalNickname::parse`] (or `str::parse`). The contained
/// string is already NFKC/case-folded/space-collapsed/NFC normalized.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CanonicalNickname(String);

impl CanonicalNickname {
    /// Normalizes and validates a nickname.
    pub fn parse(value: impl AsRef<str>) -> Result<Self, NicknameError> {
        let normalized = normalize(value.as_ref());
        let scalars = normalized.chars().count();
        if !(NICKNAME_MIN_SCALARS..=NICKNAME_MAX_SCALARS).contains(&scalars) {
            return Err(NicknameError::LengthOutOfRange { scalars });
        }

        // `in_base` is true while the current scalar continues a base character. A run of
        // combining marks may extend that base, but spaces and separators reset the run.
        let mut in_base = false;
        for (index, ch) in normalized.chars().enumerate() {
            match get_general_category(ch) {
                GeneralCategory::UppercaseLetter
                | GeneralCategory::LowercaseLetter
                | GeneralCategory::TitlecaseLetter
                | GeneralCategory::ModifierLetter
                | GeneralCategory::OtherLetter
                | GeneralCategory::DecimalNumber => in_base = true,
                GeneralCategory::NonspacingMark
                | GeneralCategory::SpacingMark
                | GeneralCategory::EnclosingMark => {
                    if !in_base {
                        return Err(NicknameError::CombiningMarkWithoutBase { index });
                    }
                }
                _ if matches!(ch, ' ' | '-' | '_' | '·' | '\'') => in_base = false,
                _ => return Err(NicknameError::DisallowedCharacter { index }),
            }
        }

        Ok(Self(normalized))
    }

    /// Borrows the canonical, normalized nickname.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalNickname {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AsRef<str> for CanonicalNickname {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for CanonicalNickname {
    type Err = NicknameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

/// Applies the fixed normalization pipeline without validating the resulting characters.
fn normalize(value: &str) -> String {
    let compatibility: String = value.nfkc().collect();
    let folded = default_case_fold_str(&compatibility);

    // Trim and collapse ASCII spaces only. Everything else is left for validation to reject.
    let mut collapsed = String::with_capacity(folded.len());
    let mut pending_space = false;
    let mut started = false;
    for ch in folded.chars() {
        if ch == ' ' {
            if started {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            collapsed.push(' ');
            pending_space = false;
        }
        collapsed.push(ch);
        started = true;
    }

    collapsed.nfc().collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    fn parse(value: &str) -> CanonicalNickname {
        CanonicalNickname::parse(value).unwrap()
    }

    #[test]
    fn normalizes_ascii_chinese_and_mixed_names() {
        assert_eq!(parse("Alice").as_str(), "alice");
        assert_eq!(parse("张三").as_str(), "张三");
        assert_eq!(parse("  Alice·王小明_2027  ").as_str(), "alice·王小明_2027");
        assert_eq!(parse("O'Brien").as_str(), "o'brien");
        assert_eq!(parse("李 小龍").as_str(), "李 小龍");
    }

    #[test]
    fn applies_nfkc_before_case_folding() {
        assert_eq!(parse("Ａｌｉｃｅ１２３").as_str(), "alice123");
        assert_eq!(parse("Ａｌｉｃｅ　王").as_str(), "alice 王");
        assert_eq!(parse("Straße").as_str(), "strasse");
        assert_eq!(parse("STRAẞE").as_str(), "strasse");
        assert_eq!(parse("ＧＲＯＳＳ"), parse("groß"));
    }

    #[test]
    fn trims_and_collapses_ascii_spaces_only() {
        assert_eq!(parse("  Alice   Smith  ").as_str(), "alice smith");
        assert_eq!(parse("a     b").as_str(), "a b");

        for value in [
            "Alice\tSmith",
            "Alice\nSmith",
            "Alice\rSmith",
            "Alice\u{000B}Smith",
        ] {
            assert!(
                matches!(
                    CanonicalNickname::parse(value),
                    Err(NicknameError::DisallowedCharacter { .. })
                ),
                "expected control whitespace to be rejected: {value:?}"
            );
        }

        assert!(matches!(
            CanonicalNickname::parse("   "),
            Err(NicknameError::LengthOutOfRange { scalars: 0 })
        ));
    }

    #[test]
    fn enforces_length_after_normalization_without_truncating() {
        assert!(matches!(
            CanonicalNickname::parse("a"),
            Err(NicknameError::LengthOutOfRange { scalars: 1 })
        ));
        assert_eq!(parse("ab").as_str(), "ab");
        assert_eq!(parse(&"a".repeat(32)).as_str(), "a".repeat(32));
        assert!(matches!(
            CanonicalNickname::parse("a".repeat(33)),
            Err(NicknameError::LengthOutOfRange { scalars: 33 })
        ));

        // 32 input scalars expand to 63 scalars under default case folding.
        let expanding = format!("a{}", "ß".repeat(31));
        assert!(matches!(
            CanonicalNickname::parse(expanding),
            Err(NicknameError::LengthOutOfRange { scalars: 63 })
        ));
    }

    #[test]
    fn rejects_symbols_controls_emoji_and_format_characters() {
        for value in [
            "alice!",
            "alice+",
            "alice😀",
            "alice\u{200B}bob",
            "alice\u{202E}bob",
            "alice\u{0007}bob",
            "alice€bob",
            "alice\u{2028}bob",
        ] {
            assert!(
                matches!(
                    CanonicalNickname::parse(value),
                    Err(NicknameError::DisallowedCharacter { .. })
                ),
                "expected disallowed character in {value:?}"
            );
        }
    }

    #[test]
    fn rejects_leading_and_unbound_combining_marks() {
        assert!(matches!(
            CanonicalNickname::parse("\u{0301}alice"),
            Err(NicknameError::CombiningMarkWithoutBase { index: 0 })
        ));
        assert!(matches!(
            CanonicalNickname::parse("a \u{0301}b"),
            Err(NicknameError::CombiningMarkWithoutBase { index: 2 })
        ));

        // A mark run extending a base character is accepted for scripts that need it.
        assert_eq!(parse("ที่").as_str(), "ที่");
        assert_eq!(parse("हिन्दी").as_str(), "हिन्दी");
        assert_eq!(parse("q\u{0301}\u{0308}").as_str(), "q\u{0301}\u{0308}");
    }

    #[test]
    fn parses_through_str_from_str_and_displays_canonically() {
        let nickname: CanonicalNickname = "  Ａｌｉｃｅ  ".parse().unwrap();
        assert_eq!(nickname.as_str(), "alice");
        assert_eq!(nickname.to_string(), "alice");
        assert_eq!(nickname.as_ref(), "alice");
    }
}
