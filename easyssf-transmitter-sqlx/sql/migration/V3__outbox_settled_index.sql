-- easyssf transmitter, schema version 3: an index for the entries that were settled long enough ago to be
-- removed. Every tick of a drainer asks for them, and read every delivered entry of its kind to find them.

CREATE INDEX EASYSSF_OUTBOX_SETTLED ON EASYSSF_OUTBOX (KIND, STATUS, SETTLED_AT);
