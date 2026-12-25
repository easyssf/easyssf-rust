-- MariaDB only, to run after schema.sql and on the tables of an installation that exists: the identifiers the tables
-- keep are compared exactly, a jti is case-sensitive (RFC 7519, section 4.1.7). The default collation of MariaDB,
-- utf8mb4_uca1400_ai_ci or utf8mb4_general_ci before 11.5, compares without regard to case or accents, so two SETs
-- whose jti differ only in that would share a row, and the second would be skipped as a duplicate. utf8mb4_nopad_bin
-- compares by code point and does not ignore trailing spaces (MariaDB 10.2 or newer). The statements rebuild the
-- tables; the stores refuse to start on a table without them.

ALTER TABLE EASYSSF_PROCESSED_SET
    MODIFY ISSUER VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin NOT NULL,
    MODIFY JTI VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin NOT NULL;

ALTER TABLE EASYSSF_REVOCATION
    MODIFY ISSUER VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin NOT NULL,
    MODIFY ID VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin NOT NULL;

ALTER TABLE EASYSSF_POLL_ACK
    MODIFY ISSUER VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin NOT NULL,
    MODIFY JTI VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin NOT NULL,
    MODIFY ERROR_DESCRIPTION VARCHAR(1024) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin;
