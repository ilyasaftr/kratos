-- CNSA-2.0-aligned: session/logout/exchange tokens and one-time codes
-- are stored as SHA-512 / HMAC-SHA-512 hex digests (128 chars).
ALTER TABLE `sessions` MODIFY COLUMN `token` VARCHAR(128);
ALTER TABLE `sessions` MODIFY COLUMN `logout_token` VARCHAR(128);
ALTER TABLE `session_token_exchanges` MODIFY COLUMN `init_code` VARCHAR(128);
ALTER TABLE `session_token_exchanges` MODIFY COLUMN `return_to_code` VARCHAR(128);
ALTER TABLE `identity_recovery_codes` MODIFY COLUMN `code` VARCHAR(128);
ALTER TABLE `identity_verification_codes` MODIFY COLUMN `code_hmac` VARCHAR(128);
ALTER TABLE `identity_login_codes` MODIFY COLUMN `code` VARCHAR(128);
ALTER TABLE `identity_registration_codes` MODIFY COLUMN `code` VARCHAR(128);
ALTER TABLE `identity_recovery_tokens` MODIFY COLUMN `token` VARCHAR(128);
ALTER TABLE `identity_verification_tokens` MODIFY COLUMN `token` VARCHAR(128);
