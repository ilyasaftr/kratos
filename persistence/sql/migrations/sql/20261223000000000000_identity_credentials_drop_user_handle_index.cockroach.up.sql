-- The config-level user_handle is gone (handles are stored per credential)
-- and no query filters on it any more, so its index is dead weight.
DROP INDEX IF EXISTS identity_credentials_config_user_handle_idx;
