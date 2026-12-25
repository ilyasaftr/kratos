DROP TABLE IF EXISTS "used_nonces";
ALTER TABLE "selfservice_login_flows" DROP COLUMN IF EXISTS "id_token_nonce_hash";
ALTER TABLE "selfservice_registration_flows" DROP COLUMN IF EXISTS "id_token_nonce_hash";
