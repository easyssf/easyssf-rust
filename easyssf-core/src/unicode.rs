//! Text that is not Unicode. A JSON document may hold an escaped surrogate without its pair,
//! `"\uD800"` (RFC 8259, section 8.2). A Rust `String` cannot hold one, and `serde_json` refuses
//! a document with one as a whole. What is here tells such a document from one that is malformed
//! otherwise, makes one readable whose other members are wanted all the same, a poll response,
//! and makes text fit for a database.

use std::borrow::Cow;

/// Whether a JSON document holds an escaped surrogate without its pair (RFC 8259, section 8.2):
/// `\uD800` that is not followed by the escape of a low surrogate, or `\uDC00` that does not
/// follow the escape of a high one. The document is not parsed: a backslash is only part of a
/// string in JSON (RFC 8259, section 7), so every escape is looked at.
pub fn has_unpaired_surrogate_escape(json: &str) -> bool {
    let bytes = json.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            index += 1;
            continue;
        }
        match escaped_code_unit(bytes, index) {
            Some(unit) if is_high_surrogate(unit) => {
                if !escaped_code_unit(bytes, index + 6).is_some_and(is_low_surrogate) {
                    return true;
                }
                index += 12;
            }
            Some(unit) if is_low_surrogate(unit) => return true,
            Some(_) => index += 6,
            // another escape, `\\` among them: the character after the backslash is part of it
            None => index += 2,
        }
    }
    false
}

/// The UTF-16 code unit of the escape `\uXXXX` that starts at the index, `None` if there is none.
fn escaped_code_unit(bytes: &[u8], index: usize) -> Option<u16> {
    let escape = bytes.get(index..index + 6)?;
    if escape[0] != b'\\' || escape[1] != b'u' {
        return None;
    }
    let digits = std::str::from_utf8(&escape[2..]).ok()?;
    if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(digits, 16).ok()
}

fn is_high_surrogate(unit: u16) -> bool {
    (0xD800..=0xDBFF).contains(&unit)
}

fn is_low_surrogate(unit: u16) -> bool {
    (0xDC00..=0xDFFF).contains(&unit)
}

/// Stands for an escaped surrogate without its pair in text that was read from a JSON document
/// [made readable](readable_json): the noncharacter U+FDD0, the four hexadecimal digits of the
/// surrogate, and the noncharacter U+FDD1.
const PROTECTED_START: char = '\u{FDD0}';
const PROTECTED_END: char = '\u{FDD1}';

/// Makes a JSON document readable that holds escaped surrogates without their pair, which
/// `serde_json` refuses as a whole: each such escape is replaced by a sequence that stands for
/// it and is Unicode, see [`is_protected`]. A poll response lists SETs by their `jti` (RFC 8936,
/// section 2.4), and one `jti` that is not Unicode would otherwise make the SETs next to it
/// unreadable too. [`json_string`] writes the text back as it came.
///
/// Returns `None` if the document has no such escape, so that it is read as it is, and if it
/// holds the noncharacter U+FDD0 itself, as a character or as an escape: the replacement could
/// not be told from what was there.
pub fn readable_json(json: &str) -> Option<String> {
    if !has_unpaired_surrogate_escape(json) || json.contains(PROTECTED_START) || json.to_lowercase().contains("\\ufdd0")
    {
        return None;
    }
    let bytes = json.as_bytes();
    let mut readable = String::with_capacity(json.len() + 16);
    let mut index = 0;
    let mut copied = 0;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            index += 1;
            continue;
        }
        match escaped_code_unit(bytes, index) {
            Some(unit)
                if is_high_surrogate(unit) && escaped_code_unit(bytes, index + 6).is_some_and(is_low_surrogate) =>
            {
                index += 12;
            }
            Some(unit) if is_high_surrogate(unit) || is_low_surrogate(unit) => {
                readable.push_str(&json[copied..index]);
                readable.push(PROTECTED_START);
                readable.push_str(&format!("{unit:04X}"));
                readable.push(PROTECTED_END);
                index += 6;
                copied = index;
            }
            Some(_) => index += 6,
            None => index += 2,
        }
    }
    readable.push_str(&json[copied.min(json.len())..]);
    Some(readable)
}

/// Whether text that was read from a document [made readable](readable_json) stands for text
/// that is not Unicode: it holds what an escaped surrogate without its pair was replaced by.
pub fn is_protected(text: &str) -> bool {
    protected_at(text).is_some()
}

/// The text as a JSON string, with quotes. For text that [stands for](is_protected) text that is
/// not Unicode, the surrogates without their pair are written as the escapes they came as,
/// `\uD800`, if `as_received` says that the text is of a document that was
/// [made readable](readable_json); any other text is written as it is.
pub fn json_string(text: &str, as_received: bool) -> String {
    let mut json = serde_json::Value::String(text.to_owned()).to_string();
    if !as_received {
        return json;
    }
    while let Some((start, unit)) = protected_at(&json) {
        let end = start + PROTECTED_START.len_utf8() + 4 + PROTECTED_END.len_utf8();
        json.replace_range(start..end, &format!("\\u{unit}"));
    }
    json
}

/// Where the text holds what stands for an escaped surrogate, with its four digits.
fn protected_at(text: &str) -> Option<(usize, &str)> {
    let mut from = 0;
    while let Some(found) = text[from..].find(PROTECTED_START) {
        let start = from + found;
        let digits_at = start + PROTECTED_START.len_utf8();
        if let Some(digits) = text.get(digits_at..digits_at + 4)
            && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
            && text[digits_at + 4..].starts_with(PROTECTED_END)
        {
            return Some((start, digits));
        }
        from = digits_at;
    }
    None
}

/// Makes text for a person, a log message or the description of an error, fit for a database:
/// U+0000, which is Unicode but which PostgreSQL takes in no text column, and what
/// [stands for](is_protected) a surrogate without its pair become U+FFFD, the replacement
/// character. Not for an identifier, which would be another one afterwards.
pub fn storable(text: &str) -> Cow<'_, str> {
    if !text.contains('\0') && !is_protected(text) {
        return Cow::Borrowed(text);
    }
    let mut storable = text.replace('\0', "\u{FFFD}");
    while let Some((start, _)) = protected_at(&storable) {
        let end = start + PROTECTED_START.len_utf8() + 4 + PROTECTED_END.len_utf8();
        storable.replace_range(start..end, "\u{FFFD}");
    }
    Cow::Owned(storable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_an_escaped_surrogate_without_its_pair() {
        for json in [
            r#"{"jti":"\uD800"}"#,
            r#"{"jti":"\ud800"}"#,
            r#"{"jti":"a\uDBFFb"}"#,
            r#"{"jti":"\uDC00"}"#,
            r#"{"jti":"\uD800A"}"#,
            r#"{"jti":"\uD800𐀀"}"#,
            r#"{"jti":"\uDC00\uD800"}"#,
            r#"{"\uD800":1}"#,
            r#"{"jti":"\\\uD800"}"#,
        ] {
            assert!(has_unpaired_surrogate_escape(json), "{json}");
        }
    }

    #[test]
    fn text_that_is_unicode_holds_none() {
        for json in [
            r#"{"jti":"plain"}"#,
            r#"{"jti":"😀"}"#,
            r#"{"jti":"😀 and é"}"#,
            // a backslash that is escaped, followed by text that only looks like an escape
            r#"{"jti":"\\uD800"}"#,
            r#"{"jti":"\\\\uD800"}"#,
            r#"{"jti":"\"😀\""}"#,
            r#"{"jti":"\u0000"}"#,
            "",
            "\\",
            r#"{"jti":"\uD8"#,
        ] {
            assert!(!has_unpaired_surrogate_escape(json), "{json}");
        }
    }

    #[test]
    fn document_with_text_that_is_not_unicode_is_made_readable_and_written_back_as_it_came() {
        let document = r#"{"sets":{"a\uD800b":"x","ok":"y","\uDC00":"z","pair\uD83D\uDE00":"\\uD800"}}"#;
        assert!(serde_json::from_str::<serde_json::Value>(document).is_err());
        let readable = readable_json(document).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&readable).unwrap();
        let keys: Vec<&String> = parsed["sets"].as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 4);
        assert!(is_protected(keys[0]) && is_protected(keys[2]));
        assert!(!is_protected(keys[1]) && !is_protected(keys[3]));
        assert_eq!(json_string(keys[0], true), r#""a\uD800b""#);
        assert_eq!(json_string(keys[2], true), r#""\uDC00""#);
        assert_eq!(json_string(keys[1], true), r#""ok""#);
        assert_eq!(keys[3].as_str(), "pair\u{1F600}");
        // an escaped backslash before text that looks like an escape is that text
        assert_eq!(parsed["sets"][keys[3].as_str()], "\\uD800");
        // text of another document is written as it is, whatever it looks like
        assert_ne!(json_string(keys[0], false), r#""a\uD800b""#);
        // for a person and a database
        assert_eq!(storable(keys[0]), "a\u{FFFD}b");
    }

    #[test]
    fn document_is_left_as_it_is_where_nothing_or_too_much_is_to_replace() {
        assert_eq!(readable_json(r#"{"sets":{"plain":"x"}}"#), None);
        assert_eq!(readable_json(r#"{"sets":{"\uD83D\uDE00":"x"}}"#), None);
        // the replacement could not be told from what was there
        assert_eq!(readable_json("{\"a\\uD800\":\"\u{FDD0}\"}"), None);
        assert_eq!(readable_json(r#"{"a\uD800":"\uFDD0"}"#), None);
        assert_eq!(readable_json(r#"{"a\uD800":"\ufdd0"}"#), None);
        assert!(!is_protected("\u{FDD0}12\u{FDD1}"));
        assert!(!is_protected("\u{FDD0}"));
    }

    #[test]
    fn text_for_a_database_has_no_nul() {
        assert_eq!(storable("order-\0-1"), "order-\u{FFFD}-1");
        assert!(matches!(storable("plain"), Cow::Borrowed("plain")));
    }
}
