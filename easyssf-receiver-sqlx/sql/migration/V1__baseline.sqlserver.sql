-- easyssf receiver, schema version 1, for Microsoft SQL Server: the tables of the stores. Text is NVARCHAR, which keeps
-- all of Unicode. The identifiers (ISSUER, JTI, ID) have a binary collation, as the default one takes A for a, and
-- hold a character more than elsewhere: the stores write each with '|' behind it, as SQL Server compares text
-- without its trailing spaces in every collation, and "a" and "a " would be one key. The primary keys are not
-- clustered: a clustered key may be 900 bytes long, which two identifiers exceed.
-- A migration is never changed once it is released; schema-sqlserver.sql is the schema all of them lead to.

CREATE TABLE EASYSSF_PROCESSED_SET (
    ISSUER NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    JTI NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    STATE NVARCHAR(16) NOT NULL,
    STATE_CHANGED_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_PROCESSED_SET_PK PRIMARY KEY NONCLUSTERED (ISSUER, JTI)
);
CREATE INDEX EASYSSF_PROCESSED_SET_IX1 ON EASYSSF_PROCESSED_SET (STATE_CHANGED_AT);

CREATE TABLE EASYSSF_REVOCATION (
    KIND NVARCHAR(16) NOT NULL,
    ISSUER NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    ID NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    REVOKED_AT BIGINT NOT NULL,
    EXPIRES_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_REVOCATION_PK PRIMARY KEY NONCLUSTERED (KIND, ISSUER, ID)
);
CREATE INDEX EASYSSF_REVOCATION_IX1 ON EASYSSF_REVOCATION (EXPIRES_AT);

CREATE TABLE EASYSSF_POLL_ACK (
    ISSUER NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    JTI NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    ERROR_CODE NVARCHAR(64),
    ERROR_DESCRIPTION NVARCHAR(1024),
    RECORDED_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_POLL_ACK_PK PRIMARY KEY NONCLUSTERED (ISSUER, JTI)
);
CREATE INDEX EASYSSF_POLL_ACK_IX1 ON EASYSSF_POLL_ACK (RECORDED_AT);
