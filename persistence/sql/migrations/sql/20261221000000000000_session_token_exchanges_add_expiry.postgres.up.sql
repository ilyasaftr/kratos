ALTER TABLE "session_token_exchanges" ADD COLUMN IF NOT EXISTS "expires_at" timestamp NULL;
ALTER TABLE "session_token_exchanges" ADD COLUMN IF NOT EXISTS "consumed_at" timestamp NULL;
-- Codes issued before expiry existed are expired immediately (fail closed);
-- they are transient, so affected users restart the login flow.
UPDATE "session_token_exchanges" SET "expires_at" = "created_at" WHERE "expires_at" IS NULL;
