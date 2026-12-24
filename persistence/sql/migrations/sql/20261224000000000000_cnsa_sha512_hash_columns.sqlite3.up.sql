-- CNSA-2.0-aligned: session/logout/exchange tokens and one-time codes
-- are stored as SHA-512 / HMAC-SHA-512 hex digests (128 chars).
-- SQLite ignores VARCHAR lengths; nothing to do.
SELECT 1;
