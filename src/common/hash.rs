//! Checks on the text form of a hash.

/// True for a SHA-256 digest in text: 64 characters, digits and lower-case
/// `a` to `f`. Upper case is refused.
#[must_use]
pub fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_64_digits_and_lower_case_letters() {
        assert!(is_lower_sha256_hex(&"0123456789abcdef".repeat(4)));
        assert!(is_lower_sha256_hex(&"a".repeat(64)));
    }

    #[test]
    fn refuses_63_and_65_characters_and_the_empty_text() {
        assert!(!is_lower_sha256_hex(&"a".repeat(63)));
        assert!(!is_lower_sha256_hex(&"a".repeat(65)));
        assert!(!is_lower_sha256_hex(""));
    }

    #[test]
    fn refuses_upper_case_and_letters_outside_a_to_f() {
        assert!(!is_lower_sha256_hex(&format!("A{}", "a".repeat(63))));
        assert!(!is_lower_sha256_hex(&format!("g{}", "a".repeat(63))));
        // Two bytes in the first character: 64 bytes, still not hex.
        assert!(!is_lower_sha256_hex(&format!("é{}", "a".repeat(62))));
    }
}
