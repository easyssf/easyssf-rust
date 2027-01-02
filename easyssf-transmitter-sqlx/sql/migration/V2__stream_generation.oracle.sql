-- easyssf transmitter, schema version 2: how often a stream was disabled. A SET is queued with the generation
-- of the stream its publisher read; one of an earlier generation than its stream has is not delivered.

ALTER TABLE EASYSSF_STREAM ADD GENERATION NUMBER(19);
