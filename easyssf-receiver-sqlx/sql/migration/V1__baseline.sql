-- easyssf receiver, schema version 1: the tables as release 0.9.0 has them, where the schema got its versions.
-- JdbcSsfSchema.migrate applies the numbered scripts and notes them in EASYSSF_SCHEMA_VERSION, as the component 'receiver'. Tables of an
-- earlier release are brought here by V0_1_0 to V0_4_0 next to this file, or by migrate itself; a database that ran
-- those has what this script creates and skips it.
-- A script is never changed once it is released; schema.sql is what all of them lead to.

CREATE TABLE EASYSSF_PROCESSED_SET (
    ISSUER VARCHAR(255) NOT NULL,
    JTI VARCHAR(255) NOT NULL,
    STATE VARCHAR(16) NOT NULL,
    STATE_CHANGED_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_PROCESSED_SET_PK PRIMARY KEY (ISSUER, JTI)
);
CREATE INDEX EASYSSF_PROCESSED_SET_IX1 ON EASYSSF_PROCESSED_SET (STATE_CHANGED_AT);

-- revoked sessions (KIND 'SESSION') and subjects (KIND 'SUBJECT') of an issuer, see JdbcSsfTokenRevocationStore
CREATE TABLE EASYSSF_REVOCATION (
    KIND VARCHAR(16) NOT NULL,
    ISSUER VARCHAR(255) NOT NULL,
    ID VARCHAR(255) NOT NULL,
    REVOKED_AT BIGINT NOT NULL,
    EXPIRES_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_REVOCATION_PK PRIMARY KEY (KIND, ISSUER, ID)
);
CREATE INDEX EASYSSF_REVOCATION_IX1 ON EASYSSF_REVOCATION (EXPIRES_AT);

-- acknowledgements and error reports a poller owes its transmitter until a poll request carried them,
-- see JdbcSsfPollAckStore (ERROR_CODE NULL: acknowledgement)
CREATE TABLE EASYSSF_POLL_ACK (
    ISSUER VARCHAR(255) NOT NULL,
    JTI VARCHAR(255) NOT NULL,
    ERROR_CODE VARCHAR(64),
    ERROR_DESCRIPTION VARCHAR(1024),
    RECORDED_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_POLL_ACK_PK PRIMARY KEY (ISSUER, JTI)
);
CREATE INDEX EASYSSF_POLL_ACK_IX1 ON EASYSSF_POLL_ACK (RECORDED_AT);
