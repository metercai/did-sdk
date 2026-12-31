//! Passphrase policy for new Profiles and exact-byte handling for existing data.
//!
//! A new Profile/collection passphrase is accepted only when all of the following hold:
//!
//! * every byte is ASCII visible (`U+0021..=U+007E`): no spaces, no other whitespace, no
//!   control characters and no Unicode;
//! * the raw byte length is 8..=256;
//! * at least 3 of the 4 classes (uppercase, lowercase, decimal digits, ASCII visible symbols)
//!   are present at every length;
//! * the passphrase contains no context token of at least 4 Unicode scalar values derived from
//!   the canonical nickname, display nickname or Person ID;
//! * zxcvbn 3.1.2 reports a score of 3 or 4 using those context tokens and common
//!   transformations as `user_inputs`.
//!
//! Input is never trimmed, case-converted or Unicode-normalized. A space or any other
//! disallowed byte is an error, not something to remove. Validation runs in this order:
//! length, character set, character classes, context similarity, then zxcvbn.
//!
//! Length 8 is only the minimum. The length, class and zxcvbn gates are independent: an 8-byte
//! value that satisfies the length and character-class rules can still be rejected with
//! [`PassphraseError::TooWeak`], and no length receives an exemption from the strength gate.
//!
//! Context tokens are formed by NFKC-normalizing and case-folding each context value, then
//! emitting the whole value, its reverse, every maximal alphanumeric run, the reverse of each
//! run, and the concatenation of all runs together with its reverse. A normalized (lowercase)
//! passphrase is rejected when it contains any token of at least
//! [`PASSPHRASE_CONTEXT_TOKEN_MIN_SCALARS`] scalar values. Case variants are covered by
//! zxcvbn's own lowercasing and l33t matching; reversal and separator-removal variants are
//! supplied explicitly.
//!
//! [`NewProfilePassphrase`] enforces this policy and is required by every new-creation API.
//! [`ExistingPassphrase`] accepts any bytes exactly as supplied and exists only to decrypt
//! existing data. There is no conversion between the two types and no flag that skips the new
//! creation policy.
//!
//! Both types keep their bytes in zeroizing memory, have no `Clone`, `Serialize` or
//! `Deserialize` implementation, and render a redacted `Debug`. Error values never contain the
//! passphrase. The raw bytes are exposed only inside the crate so the key schedule and QR codec
//! can consume them.

use std::fmt;

use caseless::default_case_fold_str;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::nickname::CanonicalNickname;

/// Minimum raw byte length of a new-Profile passphrase.
pub const NEW_PASSPHRASE_MIN_BYTES: usize = 8;
/// Maximum raw byte length of a new-Profile passphrase.
pub const NEW_PASSPHRASE_MAX_BYTES: usize = 256;
/// Number of character classes required for a new-Profile passphrase at every length.
pub const NEW_PASSPHRASE_MIN_CLASSES: u8 = 3;
/// Minimum zxcvbn score required for a new-Profile passphrase.
pub const NEW_PASSPHRASE_MIN_ZXCVBN_SCORE: u8 = 3;
/// Minimum length, in Unicode scalar values, of a context token that triggers rejection.
pub const PASSPHRASE_CONTEXT_TOKEN_MIN_SCALARS: usize = 4;

/// New-Profile passphrase policy failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PassphraseError {
    /// The raw byte length is outside the accepted range.
    #[error("new passphrase must be {NEW_PASSPHRASE_MIN_BYTES}..={NEW_PASSPHRASE_MAX_BYTES} bytes")]
    LengthOutOfRange {
        /// Raw byte length of the supplied passphrase.
        actual: usize,
    },
    /// A byte is outside ASCII visible `U+0021..=U+007E`.
    #[error("new passphrase contains a character outside U+0021..=U+007E at byte index {index}")]
    InvalidCharacter {
        /// Byte index of the first disallowed byte.
        index: usize,
    },
    /// Fewer than the required number of character classes were present.
    #[error(
        "new passphrase contains {classes} character classes; at least {NEW_PASSPHRASE_MIN_CLASSES} are required"
    )]
    InsufficientCharacterClasses {
        /// Number of character classes found.
        classes: u8,
    },
    /// The passphrase contains a nickname/Person ID context token.
    #[error(
        "new passphrase contains a context token of at least {PASSPHRASE_CONTEXT_TOKEN_MIN_SCALARS} characters"
    )]
    ContextSimilar,
    /// zxcvbn rated the passphrase below the required score.
    #[error(
        "new passphrase is too weak: zxcvbn score {score} is below {NEW_PASSPHRASE_MIN_ZXCVBN_SCORE}"
    )]
    TooWeak {
        /// zxcvbn score from 0 to 4.
        score: u8,
    },
}

impl PassphraseError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::LengthOutOfRange { .. } => "passphrase_length_out_of_range",
            Self::InvalidCharacter { .. } => "passphrase_invalid_character",
            Self::InsufficientCharacterClasses { .. } => {
                "passphrase_insufficient_character_classes"
            }
            Self::ContextSimilar => "passphrase_context_similar",
            Self::TooWeak { .. } => "passphrase_too_weak",
        }
    }
}

/// Identity context used to evaluate passphrase similarity and zxcvbn `user_inputs`.
///
/// The canonical nickname is mandatory. A display nickname and a Person ID are optional. The
/// context is only used while validating a new passphrase and is never stored inside either
/// passphrase type.
#[derive(Debug, Clone)]
pub struct PassphraseContext {
    canonical_nickname: CanonicalNickname,
    display_nickname: Option<String>,
    person_id: Option<String>,
}

impl PassphraseContext {
    /// Creates context with a canonical nickname.
    #[must_use]
    pub fn new(canonical_nickname: CanonicalNickname) -> Self {
        Self {
            canonical_nickname,
            display_nickname: None,
            person_id: None,
        }
    }

    /// Adds a user-facing display nickname to the strength context.
    #[must_use]
    pub fn with_display_nickname(mut self, display_nickname: impl Into<String>) -> Self {
        self.display_nickname = Some(display_nickname.into());
        self
    }

    /// Adds the Person ID to the strength context.
    #[must_use]
    pub fn with_person_id(mut self, person_id: impl Into<String>) -> Self {
        self.person_id = Some(person_id.into());
        self
    }

    /// Canonical nickname in scope.
    #[must_use]
    pub fn canonical_nickname(&self) -> &CanonicalNickname {
        &self.canonical_nickname
    }

    /// Display nickname in scope, if supplied.
    #[must_use]
    pub fn display_nickname(&self) -> Option<&str> {
        self.display_nickname.as_deref()
    }

    /// Person ID in scope, if supplied.
    #[must_use]
    pub fn person_id(&self) -> Option<&str> {
        self.person_id.as_deref()
    }
}

/// Validated passphrase for creating a new Profile, collection or QR recovery output.
///
/// This type cannot be constructed from invalid input, cannot be cloned or serialized, and
/// never renders its bytes through `Debug`.
pub struct NewProfilePassphrase(Zeroizing<Vec<u8>>);

impl NewProfilePassphrase {
    /// Validates a passphrase against the new-Profile policy and copies it into zeroizing memory.
    ///
    /// The input is used exactly as supplied. No trimming, case conversion or normalization is
    /// performed.
    pub fn new(
        passphrase: impl AsRef<str>,
        context: &PassphraseContext,
    ) -> Result<Self, PassphraseError> {
        let passphrase = passphrase.as_ref();
        let raw = passphrase.as_bytes();

        let actual = raw.len();
        if !(NEW_PASSPHRASE_MIN_BYTES..=NEW_PASSPHRASE_MAX_BYTES).contains(&actual) {
            return Err(PassphraseError::LengthOutOfRange { actual });
        }
        if let Some((index, _)) = raw
            .iter()
            .enumerate()
            .find(|(_, byte)| !(0x21..=0x7E).contains(*byte))
        {
            return Err(PassphraseError::InvalidCharacter { index });
        }

        let classes = character_classes(raw);
        if classes < NEW_PASSPHRASE_MIN_CLASSES {
            return Err(PassphraseError::InsufficientCharacterClasses { classes });
        }

        let forms = context_forms(context);
        let lowercase = Zeroizing::new(passphrase.to_ascii_lowercase());
        if contains_context_token(lowercase.as_str(), &forms) {
            return Err(PassphraseError::ContextSimilar);
        }

        // zxcvbn lowercases `user_inputs` and applies its l33t matcher, so the case-folded
        // forms above are sufficient; it does not need separate uppercase spellings.
        let user_inputs: Vec<&str> = forms.iter().map(String::as_str).collect();
        let score = u8::from(zxcvbn::zxcvbn(passphrase, &user_inputs).score());
        if score < NEW_PASSPHRASE_MIN_ZXCVBN_SCORE {
            return Err(PassphraseError::TooWeak { score });
        }

        Ok(Self(Zeroizing::new(raw.to_vec())))
    }
}

impl fmt::Debug for NewProfilePassphrase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewProfilePassphrase")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Passphrase for opening existing data, used as exact raw bytes.
///
/// This type deliberately applies no length, character-set, strength or context policy. It
/// cannot satisfy a `NewProfilePassphrase` parameter, so callers cannot accidentally use an
/// existing-data passphrase for a new-creation operation.
pub struct ExistingPassphrase(Zeroizing<Vec<u8>>);

impl ExistingPassphrase {
    /// Copies arbitrary raw bytes into zeroizing memory without trimming or normalization.
    ///
    /// Empty strings, whitespace, Unicode and short passphrases are accepted. This constructor
    /// exists for reading data created under an older or weaker policy.
    pub fn new(passphrase: impl AsRef<[u8]>) -> Self {
        Self(Zeroizing::new(passphrase.as_ref().to_vec()))
    }
}

impl fmt::Debug for ExistingPassphrase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExistingPassphrase")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Crate-internal access to the exact passphrase bytes.
///
/// The trait is crate-private, so it is effectively sealed: downstream crates can neither
/// implement it nor call it. The public creation API accepts only the two typed passphrases.
pub(crate) trait PassphraseBytes {
    /// Exact raw passphrase bytes, without trimming or normalization.
    fn as_bytes(&self) -> &[u8];
}

impl PassphraseBytes for NewProfilePassphrase {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl PassphraseBytes for ExistingPassphrase {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

fn character_classes(bytes: &[u8]) -> u8 {
    let mut uppercase = false;
    let mut lowercase = false;
    let mut digits = false;
    let mut symbols = false;
    for &byte in bytes {
        if byte.is_ascii_uppercase() {
            uppercase = true;
        } else if byte.is_ascii_lowercase() {
            lowercase = true;
        } else if byte.is_ascii_digit() {
            digits = true;
        } else if (0x21..=0x7E).contains(&byte) {
            symbols = true;
        }
    }
    u8::from(uppercase) + u8::from(lowercase) + u8::from(digits) + u8::from(symbols)
}

/// Best-effort strength-comparison normalization for context values.
fn comparison_casefold(value: &str) -> String {
    let compatibility: String = value.nfkc().collect();
    default_case_fold_str(&compatibility)
}

fn push_form(forms: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !forms.iter().any(|existing| existing == value) {
        forms.push(value.to_owned());
    }
}

fn add_context_forms(source: &str, forms: &mut Vec<String>) {
    let normalized = comparison_casefold(source);
    if normalized.is_empty() {
        return;
    }

    push_form(forms, &normalized);
    let reversed: String = normalized.chars().rev().collect();
    push_form(forms, &reversed);

    let mut components = Vec::new();
    let mut current = String::new();
    for ch in normalized.chars() {
        if ch.is_alphanumeric() {
            current.push(ch);
        } else if !current.is_empty() {
            components.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        components.push(current);
    }

    for component in &components {
        push_form(forms, component);
        let reversed: String = component.chars().rev().collect();
        push_form(forms, &reversed);
    }

    if components.len() > 1 {
        let joined = components.concat();
        push_form(forms, &joined);
        let reversed: String = joined.chars().rev().collect();
        push_form(forms, &reversed);
    }
}

fn context_forms(context: &PassphraseContext) -> Vec<String> {
    let mut forms = Vec::new();
    add_context_forms(context.canonical_nickname.as_str(), &mut forms);
    if let Some(display_nickname) = context.display_nickname() {
        add_context_forms(display_nickname, &mut forms);
    }
    if let Some(person_id) = context.person_id() {
        add_context_forms(person_id, &mut forms);
    }
    forms
}

fn contains_context_token(lowercase_passphrase: &str, forms: &[String]) -> bool {
    forms.iter().any(|form| {
        form.chars().count() >= PASSPHRASE_CONTEXT_TOKEN_MIN_SCALARS
            && lowercase_passphrase.contains(form.as_str())
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    const EIGHT_BYTE_THREE_CLASSES: &str = "wN4qT8xR";
    const STRONG_16_THREE_CLASSES: &str = "wN4qT8xR2vK7mP9z";
    const STRONG_64_THREE_CLASSES: &str =
        "wN4qT8xR2vK7mP9zB6nH3sD5fG8jL2qW9eT4yU7iO1pA6sF3hJ5kC0vM7nB2xQ8z";
    const EIGHT_BYTE_FOUR_CLASSES: &str = "wN4@qT8#";
    const STRONG_16_FOUR_CLASSES: &str = "wN4@qT8#xR2!vK7$";

    fn context(nickname: &str) -> PassphraseContext {
        PassphraseContext::new(CanonicalNickname::parse(nickname).unwrap())
    }

    fn generated_passphrase(seed: u64, length: usize) -> String {
        const ALPHABET: &[u8] =
            b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+[]{}";
        let mut state = seed;
        let mut output = String::with_capacity(length);
        for _ in 0..length {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let index = ((state >> 32) as usize) % ALPHABET.len();
            output.push(char::from(ALPHABET[index]));
        }
        output
    }

    #[test]
    fn accepts_strong_ascii_passphrases_with_three_or_four_classes() {
        let context = context("wing");
        for value in [
            STRONG_16_THREE_CLASSES,
            STRONG_64_THREE_CLASSES,
            STRONG_16_FOUR_CLASSES,
        ] {
            let passphrase = NewProfilePassphrase::new(value, &context).unwrap();
            assert_eq!(PassphraseBytes::as_bytes(&passphrase), value.as_bytes());
        }
        assert_eq!(character_classes(STRONG_16_THREE_CLASSES.as_bytes()), 3);
        assert_eq!(character_classes(STRONG_16_FOUR_CLASSES.as_bytes()), 4);
    }

    #[test]
    fn accepts_zxcvbn_scores_three_and_four() {
        let context = context("wing");
        let forms = context_forms(&context);
        let user_inputs: Vec<&str> = forms.iter().map(String::as_str).collect();

        let score_three = "TestMeNow!";
        assert_eq!(character_classes(score_three.as_bytes()), 3);
        assert_eq!(
            zxcvbn::zxcvbn(score_three, &user_inputs).score(),
            zxcvbn::Score::Three
        );
        NewProfilePassphrase::new(score_three, &context).unwrap();

        assert_eq!(
            zxcvbn::zxcvbn(STRONG_16_FOUR_CLASSES, &user_inputs).score(),
            zxcvbn::Score::Four
        );
        NewProfilePassphrase::new(STRONG_16_FOUR_CLASSES, &context).unwrap();
    }

    #[test]
    fn eight_byte_floor_does_not_bypass_the_strength_gate() {
        let context = context("wing");
        for value in [EIGHT_BYTE_THREE_CLASSES, EIGHT_BYTE_FOUR_CLASSES] {
            assert_eq!(value.len(), 8);
            assert!(character_classes(value.as_bytes()) >= NEW_PASSPHRASE_MIN_CLASSES);
            assert_eq!(
                NewProfilePassphrase::new(value, &context).unwrap_err(),
                PassphraseError::TooWeak { score: 2 },
                "input {value:?}"
            );
        }

        // At the same length, a two-class value fails the earlier class gate.
        assert_eq!(
            NewProfilePassphrase::new("Abcdefgh", &context).unwrap_err(),
            PassphraseError::InsufficientCharacterClasses { classes: 2 }
        );
    }

    #[test]
    fn enforces_byte_length_boundaries() {
        let context = context("wing");
        assert!(matches!(
            NewProfilePassphrase::new("", &context),
            Err(PassphraseError::LengthOutOfRange { actual: 0 })
        ));
        assert!(matches!(
            NewProfilePassphrase::new("Aa1!xY7", &context),
            Err(PassphraseError::LengthOutOfRange { actual: 7 })
        ));

        for value in [
            STRONG_16_FOUR_CLASSES.to_owned(),
            STRONG_64_THREE_CLASSES.to_owned(),
            generated_passphrase(0x5EED_1234, 256),
        ] {
            NewProfilePassphrase::new(&value, &context).unwrap();
            assert!([16, 64, 256].contains(&value.len()));
        }

        let too_long = format!("{}A", "Aa1!".repeat(64));
        assert_eq!(too_long.len(), 257);
        assert!(matches!(
            NewProfilePassphrase::new(too_long, &context),
            Err(PassphraseError::LengthOutOfRange { actual: 257 })
        ));
    }

    #[test]
    fn enforces_class_threshold_at_every_length() {
        let context = context("wing");
        for value in [
            "Abcdefgh",
            "Abcdefghijklmnop",
            "AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGhIjKl",
        ] {
            assert_eq!(character_classes(value.as_bytes()), 2);
            assert_eq!(
                NewProfilePassphrase::new(value, &context).unwrap_err(),
                PassphraseError::InsufficientCharacterClasses { classes: 2 }
            );
        }

        for value in [STRONG_16_THREE_CLASSES, STRONG_64_THREE_CLASSES] {
            assert_eq!(character_classes(value.as_bytes()), 3);
            NewProfilePassphrase::new(value, &context).unwrap();
        }
    }

    #[test]
    fn rejects_spaces_whitespace_unicode_and_other_non_visible_ascii() {
        let context = context("wing");
        let cases: [(&str, usize); 8] = [
            (" Aa1!xY7m", 0),
            ("Aa1!xY7m ", 8),
            ("Aa1!xY7 m", 7),
            ("Aa1!xY7\tm", 7),
            ("Aa1!xY7\nm", 7),
            ("Aa1!xY7\u{00A0}m", 7),
            ("Aa1!xY7密码", 7),
            ("Ａa1!xY7m", 0),
        ];
        for (value, index) in cases {
            assert_eq!(
                NewProfilePassphrase::new(value, &context).unwrap_err(),
                PassphraseError::InvalidCharacter { index },
                "input {value:?}"
            );
        }
        assert!(matches!(
            NewProfilePassphrase::new("Aa1!xY7\u{007F}m", &context),
            Err(PassphraseError::InvalidCharacter { index: 7 })
        ));
        assert!(matches!(
            NewProfilePassphrase::new("Aa1!xY7\u{0000}m", &context),
            Err(PassphraseError::InvalidCharacter { index: 7 })
        ));
    }

    #[test]
    fn never_trims_or_normalizes_valid_input() {
        let context = context("wing");
        let passphrase = NewProfilePassphrase::new(STRONG_16_FOUR_CLASSES, &context).unwrap();
        assert_eq!(
            PassphraseBytes::as_bytes(&passphrase),
            STRONG_16_FOUR_CLASSES.as_bytes()
        );

        // A trailing space is rejected rather than trimmed into an accepted value.
        let with_space = format!("{STRONG_16_FOUR_CLASSES} ");
        assert!(matches!(
            NewProfilePassphrase::new(with_space, &context),
            Err(PassphraseError::InvalidCharacter { index: 16 })
        ));
    }

    #[test]
    fn rejects_common_passwords_using_zxcvbn() {
        let context = context("wing");
        for value in ["Password1!", "P@ssw0rd", "Qwerty123!"] {
            let error = NewProfilePassphrase::new(value, &context).unwrap_err();
            assert!(
                matches!(error, PassphraseError::TooWeak { score } if score < NEW_PASSPHRASE_MIN_ZXCVBN_SCORE),
                "expected weak failure for {value:?}, got {error:?}"
            );
            assert_eq!(error.code(), "passphrase_too_weak");
        }
    }

    #[test]
    fn rejects_context_tokens_from_nickname_display_name_and_person_id() {
        let alice = context("Alice");
        for value in ["Alice!2027xY7m", "X7m!ecila#Q2v"] {
            assert_eq!(
                NewProfilePassphrase::new(value, &alice).unwrap_err(),
                PassphraseError::ContextSimilar,
                "input {value:?}"
            );
        }

        let display = context("wing").with_display_nickname("Alice Smith");
        assert_eq!(
            NewProfilePassphrase::new("X7m!smith#Q2v", &display).unwrap_err(),
            PassphraseError::ContextSimilar
        );

        let person_id = "person:0123456789abcdef0123456789abcdef";
        let person = context("wing").with_person_id(person_id);
        let containing_id = format!("X7m!{person_id}#Q2v");
        assert_eq!(
            NewProfilePassphrase::new(containing_id, &person).unwrap_err(),
            PassphraseError::ContextSimilar
        );

        let spaced = context("Alice Smith");
        assert_eq!(
            NewProfilePassphrase::new("X7m!alicesmith#Q2", &spaced).unwrap_err(),
            PassphraseError::ContextSimilar
        );
    }

    #[test]
    fn explicit_similarity_ignores_context_tokens_shorter_than_four_scalars() {
        let short = context("Al");
        let forms = context_forms(&short);
        assert!(!contains_context_token("x7m!al#q2v", &forms));

        let alice = context("Alice");
        let forms = context_forms(&alice);
        assert!(contains_context_token("x7m!alice#q2v", &forms));
    }

    #[test]
    fn existing_passphrase_accepts_arbitrary_exact_bytes() {
        let cases: &[&[u8]] = &[
            b"",
            b"short",
            b"  Aa1!xY7  ",
            b"\t\n ",
            b"\x00\xFF\x80",
            "密码".as_bytes(),
            "ＡＡ".as_bytes(),
        ];
        for raw in cases {
            let existing = ExistingPassphrase::new(raw);
            assert_eq!(PassphraseBytes::as_bytes(&existing), *raw);
        }

        // The same short value would be rejected by the new-Profile constructor.
        assert!(NewProfilePassphrase::new("short", &context("wing")).is_err());
        let _ = ExistingPassphrase::new("short");
    }

    #[test]
    fn debug_is_redacted_and_errors_do_not_echo_the_secret() {
        let context = context("wing");
        let secret = STRONG_16_FOUR_CLASSES;
        let new = NewProfilePassphrase::new(secret, &context).unwrap();
        let debug = format!("{new:?}");
        assert!(debug.contains("redacted"));
        assert!(!debug.contains(secret));
        assert!(!debug.contains("wN4"));

        let existing = ExistingPassphrase::new("AnotherSecret9!xY7");
        let debug = format!("{existing:?}");
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("AnotherSecret"));

        let error =
            NewProfilePassphrase::new(format!("{STRONG_16_FOUR_CLASSES} "), &context).unwrap_err();
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(STRONG_16_FOUR_CLASSES));
    }

    #[test]
    fn context_exposes_canonical_and_optional_fields() {
        let alice = context("Alice")
            .with_display_nickname("Alice Smith")
            .with_person_id("person:abc");
        assert_eq!(alice.canonical_nickname().as_str(), "alice");
        assert_eq!(alice.display_nickname(), Some("Alice Smith"));
        assert_eq!(alice.person_id(), Some("person:abc"));
        assert_eq!(context("wing").display_nickname(), None);
    }
}
