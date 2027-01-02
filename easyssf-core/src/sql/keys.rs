//! What rows are looked up by.

use sha2::{Digest, Sha256};

/// Keys for the columns a store looks rows up by: the SHA-256 of what a key stands for, in
/// lower-case hex, which compares the same under every collation and has one length whatever
/// the text is. An issuer is a URL of any length, and the default collations of MySQL and MariaDB
/// take `A` for `a`, which a `jti` or the name of a receiver must not be. The `SsfJdbcKeys` of
/// the Java library.
pub struct SsfSqlKeys;

impl SsfSqlKeys {
    /// The key of several parts, each with its length, so that no two lists of parts make the
    /// same key.
    pub fn of(parts: &[&str]) -> String {
        let mut digest = Sha256::new();
        for part in parts {
            digest.update(format!("{}:", part.len()));
            digest.update(part);
        }
        digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_tells_its_parts_and_their_case_apart() {
        assert_eq!(SsfSqlKeys::of(&["a", "bc"]).len(), 64);
        assert_ne!(SsfSqlKeys::of(&["a", "bc"]), SsfSqlKeys::of(&["ab", "c"]));
        assert_ne!(SsfSqlKeys::of(&["order-A"]), SsfSqlKeys::of(&["order-a"]));
        assert_eq!(SsfSqlKeys::of(&["order-A"]), SsfSqlKeys::of(&["order-A"]));
    }
}
