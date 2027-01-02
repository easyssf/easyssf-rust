-- easyssf transmitter, schema version 4: an index for the entries of one issuer. A transmitter among several in one
-- database, one per tenant for instance, asks for its own entries only: how many there are of each status, for its
-- metrics and its health, and which are due. No index had the issuer, so every entry of the kind was read for it.

CREATE INDEX EASYSSF_OUTBOX_ISSUER ON EASYSSF_OUTBOX (KIND, ISSUER_KEY, STATUS, NEXT_ATTEMPT_AT);
