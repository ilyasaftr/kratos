-- Server-issued ID token nonces for native flows
-- (feature_flags.oidc_server_issued_id_token_nonce, default off):
-- the SHA-512 hex hash of the issued nonce on the flow, and the
-- used_nonces replay table recording redeemed nonces.
ALTER TABLE `selfservice_login_flows` ADD COLUMN `id_token_nonce_hash` VARCHAR(128) NULL;
ALTER TABLE `selfservice_registration_flows` ADD COLUMN `id_token_nonce_hash` VARCHAR(128) NULL;

CREATE TABLE used_nonces (
    id CHAR(36) NOT NULL PRIMARY KEY,
    nid CHAR(36) NOT NULL,
    nonce_hash VARCHAR(128) NOT NULL,
    provider_id VARCHAR(255) NOT NULL,
    expires_at timestamp NOT NULL,
    created_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT used_nonces_networks_id_fk FOREIGN KEY (nid) REFERENCES networks (id) ON UPDATE RESTRICT ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE UNIQUE INDEX used_nonces_nid_nonce_hash_idx ON used_nonces (nid, nonce_hash);
CREATE INDEX used_nonces_nid_expires_at_idx ON used_nonces (nid, expires_at);
