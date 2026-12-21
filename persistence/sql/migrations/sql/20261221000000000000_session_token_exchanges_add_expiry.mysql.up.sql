ALTER TABLE `session_token_exchanges` ADD COLUMN `expires_at` timestamp NULL;
ALTER TABLE `session_token_exchanges` ADD COLUMN `consumed_at` timestamp NULL;
UPDATE `session_token_exchanges` SET `expires_at` = `created_at` WHERE `expires_at` IS NULL;
