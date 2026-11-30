CREATE TABLE IF NOT EXISTS users (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	login         TEXT NOT NULL UNIQUE,
	argon2_salt   BLOB NOT NULL CHECK (typeof(argon2_salt) = 'blob' AND length(argon2_salt) = 16),
	auth_key_hash BLOB NOT NULL CHECK (typeof(auth_key_hash) = 'blob' AND length(auth_key_hash) > 0),
	session_version INTEGER NOT NULL DEFAULT 0,
	created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_keys (
	key_id        BLOB PRIMARY KEY CHECK (typeof(key_id) = 'blob' AND length(key_id) = 16),
	user_id       INTEGER NOT NULL REFERENCES users(id),
	identity_pub  BLOB NOT NULL CHECK (typeof(identity_pub) = 'blob' AND length(identity_pub) = 32),
	enc_pub       BLOB NOT NULL CHECK (typeof(enc_pub) = 'blob' AND length(enc_pub) = 32),
	enc_pub_sig   BLOB NOT NULL CHECK (typeof(enc_pub_sig) = 'blob' AND length(enc_pub_sig) = 64),
	status        TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DEPRECATED', 'ARCHIVED', 'COMPROMISED')),
	created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_id      INTEGER NOT NULL REFERENCES users(id),
	blob_path     TEXT NOT NULL CHECK (length(blob_path) > 0),
	size_bytes    INTEGER NOT NULL CHECK (typeof(size_bytes) = 'integer' AND size_bytes >= 0),
	kek_key_id    BLOB NOT NULL CHECK (typeof(kek_key_id) = 'blob' AND length(kek_key_id) = 16),
	created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS file_access (
	file_id          INTEGER NOT NULL REFERENCES files(id),
	user_id          INTEGER NOT NULL REFERENCES users(id),
	recipient_key_id BLOB NOT NULL REFERENCES user_keys(key_id) CHECK (typeof(recipient_key_id) = 'blob' AND length(recipient_key_id) = 16),
	ephemeral_pub    BLOB NOT NULL CHECK (typeof(ephemeral_pub) = 'blob' AND length(ephemeral_pub) = 32),
	wrap_nonce       BLOB NOT NULL CHECK (typeof(wrap_nonce) = 'blob' AND length(wrap_nonce) = 12),
	cipher_dek       BLOB NOT NULL CHECK (typeof(cipher_dek) = 'blob' AND length(cipher_dek) = 48),
	signature        BLOB NOT NULL CHECK (typeof(signature) = 'blob' AND length(signature) = 64),
	sender_key_id    BLOB NOT NULL REFERENCES user_keys(key_id) CHECK (typeof(sender_key_id) = 'blob' AND length(sender_key_id) = 16),
	PRIMARY KEY (file_id, user_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS one_active_key
	ON user_keys(user_id) WHERE status = 'ACTIVE';
