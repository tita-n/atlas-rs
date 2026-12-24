ALTER TABLE approvals ADD COLUMN consumed_at INTEGER;

CREATE INDEX idx_approvals_action_status ON approvals(action, status);

CREATE UNIQUE INDEX idx_grants_active_unique
ON grants(scope, action)
WHERE revoked_at IS NULL;
