//! What the scripts of a schema are read with.

use std::time::Duration;

/// Reads the SQL scripts of a schema, the one a new database gets and the numbered migrations:
/// splits them into statements, gives the names in them the prefix of an installation, and tells
/// which variant of a script a database takes. The `SsfJdbcScripts` of the Java library.
pub struct SsfSqlScripts;

impl SsfSqlScripts {
    /// The prefix the scripts name their tables with, and the default of an installation.
    pub const DEFAULT_TABLE_PREFIX: &'static str = "EASYSSF_";

    /// The table prefix, checked: letters, digits, `_` and `.` only.
    pub fn valid_prefix(table_prefix: &str) -> Result<&str, String> {
        if table_prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            Ok(table_prefix)
        } else {
            Err("The table prefix may only consist of letters, digits, '_' and '.'".to_owned())
        }
    }

    /// The name of the table that says which migrations a database has seen, under the prefix:
    /// a receiver and a transmitter in the same database, under the same prefix, each have
    /// their own rows there, by their component, and neither applies a migration of the other.
    ///
    /// # Panics
    ///
    /// If the prefix is not valid, see [`valid_prefix`](Self::valid_prefix).
    pub fn schema_version_table(table_prefix: &str) -> String {
        format!(
            "{}SCHEMA_VERSION",
            Self::valid_prefix(table_prefix).unwrap_or_else(|e| panic!("{e}"))
        )
    }

    /// The name the variant of a script carries for a database: `postgresql`, `mysql`, `mariadb`,
    /// `oracle`, `sqlserver` or `h2` by what the name of the database holds; `unknown` for any
    /// other, SQLite among them.
    pub fn database(database_product_name: Option<&str>) -> &'static str {
        let name = database_product_name.unwrap_or_default().to_lowercase();
        if name.contains("sql server") {
            return "sqlserver";
        }
        ["oracle", "postgresql", "mariadb", "mysql", "h2"]
            .into_iter()
            .find(|known| name.contains(known))
            .unwrap_or("unknown")
    }

    /// How long other instances wait for a script that takes long: its comment line
    /// `-- patience: PT30M`, an ISO 8601 duration of hours, minutes and seconds.
    pub fn patience(script: &str) -> Option<Duration> {
        let value = script
            .lines()
            .find_map(|line| line.strip_prefix("--")?.trim().strip_prefix("patience:"))?
            .trim();
        let mut rest = value.strip_prefix("PT")?;
        let mut seconds = 0u64;
        while !rest.is_empty() {
            let digits = rest.find(|c: char| !c.is_ascii_digit())?;
            let amount: u64 = rest[..digits].parse().ok()?;
            seconds += amount
                * match rest.as_bytes()[digits] {
                    b'H' => 3600,
                    b'M' => 60,
                    b'S' => 1,
                    _ => return None,
                };
            rest = &rest[digits + 1..];
        }
        Some(Duration::from_secs(seconds))
    }

    /// Gives the names in a statement of a script the prefix of an installation. A script names
    /// everything with the default prefix; a prefix may carry a schema (`ssf.EASYSSF_`), which a
    /// table takes and the name of a constraint or an index does not: PostgreSQL and others
    /// refuse a qualified name there, and an index is in the schema of its table anyway. Such a
    /// name gets the prefix with `_` in place of the dot, which keeps it apart from the same
    /// name in another schema where the database wants that.
    pub fn with_prefix(statement: &str, default_prefix: &str, table_prefix: &str) -> String {
        if default_prefix.is_empty() {
            return statement.to_owned();
        }
        let name_prefix = table_prefix.replace('.', "_");
        let upper = statement.to_ascii_uppercase();
        let default_upper = default_prefix.to_ascii_uppercase();
        let mut prefixed = String::with_capacity(statement.len());
        let mut from = 0;
        while let Some(found) = upper[from..].find(&default_upper) {
            let at = from + found;
            prefixed.push_str(&statement[from..at]);
            // the name of a constraint or an index: CONSTRAINT <name>, INDEX [IF [NOT] EXISTS] <name>
            let before = &upper[..at];
            let mut words = before.split_whitespace().rev().peekable();
            if words.peek() == Some(&"EXISTS") {
                words.next();
                if words.peek() == Some(&"NOT") {
                    words.next();
                }
                if words.peek() == Some(&"IF") {
                    words.next();
                }
            }
            let names = before.ends_with(char::is_whitespace) && matches!(words.next(), Some("CONSTRAINT" | "INDEX"));
            prefixed.push_str(if names { &name_prefix } else { table_prefix });
            from = at + default_prefix.len();
        }
        prefixed.push_str(&statement[from..]);
        prefixed
    }

    /// Splits a script, a schema or a migration, into its statements:
    /// comments removed, separated at `;`, whitespace normalised.
    pub fn statements(script: &str) -> Vec<String> {
        let without_comments: String = script
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .map(|line| format!("{line}\n"))
            .collect();
        without_comments
            .split(';')
            .map(|statement| statement.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|statement| !statement.is_empty())
            .collect()
    }
}
