// SPDX-License-Identifier: Apache-2.0
//! Byte limits on text that never split a UTF-8 character. `String::truncate` and `&s[..n]` panic when the cut is
//! inside a character, and the release build aborts on a panic: a reason, a health detail or an id from outside the
//! agent must be cut here, not by bytes.

/// The longest prefix of `s` of at most `max` bytes that ends on a character boundary; `s` itself when it is not
/// longer. A borrow, no allocation.
pub fn prefix(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

/// Cut `s` in place to at most `max` bytes, back to the last character boundary; no marker.
pub fn clip_to(s: &mut String, max: usize) {
    let n = prefix(s, max).len();
    s.truncate(n);
}

#[cfg(test)]
mod tests {
    use super::{clip_to, prefix};

    fn clipped(s: &str, max: usize) -> String {
        let mut s = s.to_string();
        clip_to(&mut s, max);
        s
    }

    /// Shorter or equal text is left as is; ASCII is cut at the limit exactly.
    #[test]
    fn ascii_and_short_text() {
        assert_eq!(clipped("", 200), "");
        assert_eq!(clipped("abc", 200), "abc");
        assert_eq!(clipped(&"a".repeat(200), 200), "a".repeat(200));
        assert_eq!(clipped(&"a".repeat(201), 200), "a".repeat(200));
        assert_eq!(clipped("abc", 0), "");
    }

    /// A 2-byte character at bytes 199-200 of a 200-byte limit (Reboot, Rollback): cut before it.
    #[test]
    fn two_byte_char_across_the_limit() {
        let s = format!("{}é{}", "a".repeat(199), "b".repeat(10));
        assert!(!s.is_char_boundary(200));
        assert_eq!(clipped(&s, 200), "a".repeat(199));
        // non-Latin text, every second byte a boundary: at most the limit, never more
        let r = format!("x{}", "я".repeat(150));
        let c = clipped(&r, 200);
        assert_eq!(c.len(), 199);
        assert!(c.ends_with('я'));
    }

    /// A 4-byte character across byte 256 (a health detail) and U+FFFD of lossy decoding at byte 255.
    #[test]
    fn four_byte_char_and_replacement_char_across_the_limit() {
        let s = format!("{}\u{1F600}tail", "a".repeat(254));
        assert_eq!(clipped(&s, 256), "a".repeat(254));
        let mut raw = vec![b'a'; 255];
        raw.extend_from_slice(&[0xff, b'z', b'z']);
        let lossy = String::from_utf8_lossy(&raw).into_owned();
        assert!(!lossy.is_char_boundary(256));
        assert_eq!(clipped(&lossy, 256), "a".repeat(255));
    }

    /// The 8-byte id prefix of foilctl: a multi-byte character at byte 7 or 8 is not split; short ids are whole.
    #[test]
    fn id_prefix_on_a_char_boundary() {
        assert_eq!(prefix("0123456789abcdef0123456789abcdef", 8), "01234567");
        assert_eq!(prefix("1234567é89", 8), "1234567"); // é at bytes 7-8
        assert_eq!(prefix("123456é789", 8), "123456é"); // é at bytes 6-7, ends at 8
        assert_eq!(prefix("123456\u{20AC}9", 8), "123456"); // a 3-byte character at bytes 6-8
        assert_eq!(prefix("abc", 8), "abc");
        assert_eq!(prefix("", 8), "");
    }
}
