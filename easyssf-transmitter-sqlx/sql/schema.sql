-- The tables of the JDBC stores of the transmitter, for PostgreSQL, MySQL, MariaDB and H2 alike. The names start with
-- EASYSSF_; an installation with another prefix replaces it in this script and tells the stores.
--
-- Everything that is looked up is looked up by a column ending in _KEY, the SHA-256 of what it stands for in lower-case
-- hex: an issuer is a URL of any length, and the default collations of MySQL and MariaDB take 'A' for 'a', which a jti
-- or a receiver name must not be (RFC 7519, section 4.1.7). The readable columns next to them are for whoever looks at
-- the tables.
--
-- Times are milliseconds since the epoch in the outbox, where entries are ordered by them, and seconds for streams.

CREATE TABLE EASYSSF_OUTBOX (
    ID              VARCHAR(36)   NOT NULL,
    KIND            VARCHAR(64)   NOT NULL,
    ISSUER_KEY      CHAR(64)      NOT NULL,
    ISSUER          VARCHAR(2048) NOT NULL,
    OWNER_KEY       CHAR(64)      NOT NULL,
    OWNER_NAME      VARCHAR(1024) NOT NULL,
    CONTAINER       VARCHAR(255),
    DEDUP_KEY       CHAR(64)      NOT NULL,
    CORRELATION_ID  VARCHAR(1024) NOT NULL,
    ENTRY_TYPE      VARCHAR(1024) NOT NULL,
    STATUS          VARCHAR(16)   NOT NULL,
    PAYLOAD         TEXT          NOT NULL,
    METADATA        TEXT,
    ATTEMPTS        INT           NOT NULL,
    NEXT_ATTEMPT_AT BIGINT        NOT NULL,
    LAST_ERROR      VARCHAR(2048),
    DEAD_LETTER_CAUSE VARCHAR(32),
    CREATED_AT      BIGINT        NOT NULL,
    SETTLED_AT      BIGINT,
    CLAIM_TOKEN     VARCHAR(36),
    CLAIMED_UNTIL   BIGINT,
    CONSTRAINT EASYSSF_OUTBOX_PK PRIMARY KEY (ID),
    CONSTRAINT EASYSSF_OUTBOX_DEDUP UNIQUE (DEDUP_KEY)
);

-- what a drainer claims: the due entries of a kind, oldest first
CREATE INDEX EASYSSF_OUTBOX_DUE ON EASYSSF_OUTBOX (KIND, STATUS, NEXT_ATTEMPT_AT);

-- what a receiver fetches, and what is held, released and discarded with its stream
CREATE INDEX EASYSSF_OUTBOX_OWNER ON EASYSSF_OUTBOX (KIND, OWNER_KEY, STATUS, CREATED_AT);

-- what was settled long enough ago to be removed, which every tick of a drainer asks for
CREATE INDEX EASYSSF_OUTBOX_SETTLED ON EASYSSF_OUTBOX (KIND, STATUS, SETTLED_AT);

-- what a drainer and the metrics of one transmitter among several ask for: the entries of its issuer
CREATE INDEX EASYSSF_OUTBOX_ISSUER ON EASYSSF_OUTBOX (KIND, ISSUER_KEY, STATUS, NEXT_ATTEMPT_AT);

CREATE TABLE EASYSSF_LOCK (
    NAME_KEY     CHAR(64)      NOT NULL,
    NAME         VARCHAR(2048) NOT NULL,
    HOLDER       VARCHAR(64)   NOT NULL,
    LOCKED_UNTIL BIGINT        NOT NULL,
    CONSTRAINT EASYSSF_LOCK_PK PRIMARY KEY (NAME_KEY)
);

CREATE TABLE EASYSSF_STREAM (
    ISSUER_KEY    CHAR(64)      NOT NULL,
    STREAM_ID     VARCHAR(255)  NOT NULL,
    ISSUER        VARCHAR(2048) NOT NULL,
    RECEIVER_KEY  CHAR(64)      NOT NULL,
    RECEIVER      VARCHAR(1024) NOT NULL,
    STATUS        VARCHAR(16),
    STATUS_REASON VARCHAR(2048),
    CONFIGURATION TEXT          NOT NULL,
    REQUEST       TEXT          NOT NULL,
    ATTRIBUTES    TEXT,
    CREATED_AT    BIGINT,
    UPDATED_AT    BIGINT,
    LAST_ACTIVITY_AT BIGINT,
    GENERATION    BIGINT,
    CONSTRAINT EASYSSF_STREAM_PK PRIMARY KEY (ISSUER_KEY, STREAM_ID)
);

CREATE INDEX EASYSSF_STREAM_RECEIVER ON EASYSSF_STREAM (ISSUER_KEY, RECEIVER_KEY);

CREATE TABLE EASYSSF_STREAM_SUBJECT (
    ISSUER_KEY  CHAR(64)     NOT NULL,
    SUBJECT_KEY CHAR(64)     NOT NULL,
    STREAM_ID   VARCHAR(255) NOT NULL,
    KIND        VARCHAR(16)  NOT NULL,
    SUBJECT     TEXT         NOT NULL,
    CONSTRAINT EASYSSF_STREAM_SUBJECT_PK PRIMARY KEY (ISSUER_KEY, SUBJECT_KEY, STREAM_ID)
);

CREATE INDEX EASYSSF_STREAM_SUBJECT_STREAM ON EASYSSF_STREAM_SUBJECT (ISSUER_KEY, STREAM_ID);

-- what the transmitter knows of a receiver, as JSON; a client is one receiver of a transmitter
CREATE TABLE EASYSSF_RECEIVER (
    ISSUER_KEY   CHAR(64)      NOT NULL,
    NAME_KEY     CHAR(64)      NOT NULL,
    ISSUER       VARCHAR(2048) NOT NULL,
    NAME         VARCHAR(1024) NOT NULL,
    CLIENT_KEY   CHAR(64),
    REGISTRATION TEXT          NOT NULL,
    CONSTRAINT EASYSSF_RECEIVER_PK PRIMARY KEY (ISSUER_KEY, NAME_KEY),
    CONSTRAINT EASYSSF_RECEIVER_CLIENT UNIQUE (ISSUER_KEY, CLIENT_KEY)
);
