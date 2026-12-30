-- easyssf receiver, schema version 2, for MariaDB: the identifiers the tables keep are compared exactly, see schema-mariadb.sql
-- for why. The statements rebuild the tables, which takes as long as the tables are large.
-- The nodes that wait for the one that runs them wait this long:
-- patience: PT30M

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
