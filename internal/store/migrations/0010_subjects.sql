-- What a call acts on, as a hash, when the config's subjects name the
-- arguments that say so: finds earlier attempts on the same thing, to warn
-- an approver, even when other arguments differ. Approvals also keep the
-- arguments' names, to say in the warning. Older rows have none, and their
-- audit hashes don't change: an empty subject isn't part of the hash.
ALTER TABLE audit_entries ADD COLUMN subject_hash text NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN subject_args text NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN subject_hash text NOT NULL DEFAULT '';
CREATE INDEX audit_entries_subject ON audit_entries (subject_hash, time DESC) WHERE subject_hash <> '';
