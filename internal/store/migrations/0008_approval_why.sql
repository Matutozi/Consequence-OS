-- Approvals keep why the policy asked, when a size decided it, such as
-- "ids has 250 items, over the limit of 20", to show the approver. Audit
-- entries don't: it is derived from the arguments, which the log never holds.
ALTER TABLE approvals ADD COLUMN why text NOT NULL DEFAULT '';
