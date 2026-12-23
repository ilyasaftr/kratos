-- CNSA-2.0-aligned: session/logout/exchange tokens and one-time codes
-- are stored as SHA-512 / HMAC-SHA-512 hex digests (128 chars).
ALTER TABLE "sessions" ALTER COLUMN "token" TYPE VARCHAR(128);
ALTER TABLE "sessions" ALTER COLUMN "logout_token" TYPE VARCHAR(128);
ALTER TABLE "session_token_exchanges" ALTER COLUMN "init_code" TYPE VARCHAR(128);
ALTER TABLE "session_token_exchanges" ALTER COLUMN "return_to_code" TYPE VARCHAR(128);
ALTER TABLE "identity_recovery_codes" ALTER COLUMN "code" TYPE VARCHAR(128);
ALTER TABLE "identity_verification_codes" ALTER COLUMN "code_hmac" TYPE VARCHAR(128);
ALTER TABLE "identity_login_codes" ALTER COLUMN "code" TYPE VARCHAR(128);
ALTER TABLE "identity_registration_codes" ALTER COLUMN "code" TYPE VARCHAR(128);
ALTER TABLE "identity_recovery_tokens" ALTER COLUMN "token" TYPE VARCHAR(128);
ALTER TABLE "identity_verification_tokens" ALTER COLUMN "token" TYPE VARCHAR(128);
