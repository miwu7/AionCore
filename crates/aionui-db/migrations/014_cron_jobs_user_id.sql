-- Add owner isolation to cron jobs.
ALTER TABLE cron_jobs ADD COLUMN user_id TEXT NOT NULL DEFAULT 'system_default_user';

UPDATE cron_jobs
SET user_id = COALESCE(
    (
        SELECT conversations.user_id
        FROM conversations
        WHERE conversations.id = cron_jobs.conversation_id
    ),
    user_id
);

CREATE INDEX IF NOT EXISTS idx_cron_jobs_user_id ON cron_jobs(user_id);
CREATE INDEX IF NOT EXISTS idx_cron_jobs_user_created ON cron_jobs(user_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_cron_jobs_user_conversation ON cron_jobs(user_id, conversation_id);
