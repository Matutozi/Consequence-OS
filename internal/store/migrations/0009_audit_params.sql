-- Finds earlier attempts at the same call, to warn an approver when one of
-- them may already have happened. (0008 is taken on staging.)
CREATE INDEX audit_entries_params ON audit_entries (params_hash, time DESC);
