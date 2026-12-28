-- What a call acts on, as a hash, when the config's targets name the
-- arguments that say so: finds earlier attempts on the same thing, to warn
-- an approver, even when other arguments differ. Approvals also keep the
-- arguments' names, to say in the warning. Older rows have none, and their
-- audit hashes don't change: an empty target isn't part of the hash.
ALTER TABLE audit_entries ADD COLUMN target_hash text NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN target_args text NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN target_hash text NOT NULL DEFAULT '';
CREATE INDEX audit_entries_target ON audit_entries (target_hash, time DESC) WHERE target_hash <> '';
