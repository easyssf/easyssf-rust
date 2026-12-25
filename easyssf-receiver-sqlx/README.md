# easyssf-receiver-sqlx

The database stores of the easyssf receiver on [sqlx](https://crates.io/crates/sqlx): processed
SETs, revocations and the acknowledgements a poller owes, in the three tables the Java and .NET
libraries use (`EASYSSF_PROCESSED_SET`, `EASYSSF_REVOCATION`, `EASYSSF_POLL_ACK`), so that
applications of any of the three can share one database. SQLite, PostgreSQL, MySQL and MariaDB
behind features (`mysql` serves both); the schema and migration scripts are those of the Java
library. On MySQL and MariaDB the tables need `sql/schema-mysql.sql` or `sql/schema-mariadb.sql` on
top, so that a `jti` is not taken for one that differs in case: the stores create new tables that
way and refuse an existing one that compares inexactly.

```toml
[dependencies]
easyssf-receiver-sqlx = { version = "0.9.0", features = ["postgres"] }
```

Part of [easyssf-rust](https://github.com/easyssf/easyssf-rust), the port of [easyssf for Java](https://github.com/easyssf/easyssf).
The [README of the repository](https://github.com/easyssf/easyssf-rust#sharing-state-between-instances) explains the stores. Apache-2.0.
