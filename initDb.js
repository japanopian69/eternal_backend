// config/initDb.js  —  run once: node config/initDb.js
require('dotenv').config();
const pool = require('./db');

const schema = `
-- ── Extensions ──────────────────────────────────────────────────────────────
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ── Users ────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
  id            UUID          PRIMARY KEY DEFAULT uuid_generate_v4(),
  username      VARCHAR(20)   NOT NULL,
  password_hash TEXT          NOT NULL,
  created_at    TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
  updated_at    TIMESTAMPTZ   NOT NULL DEFAULT NOW(),

  CONSTRAINT users_username_unique UNIQUE (LOWER(username)),
  CONSTRAINT users_username_length CHECK (char_length(username) BETWEEN 3 AND 20),
  CONSTRAINT users_username_chars  CHECK (username ~ '^[a-z0-9_]+$')
);

-- ── Refresh Tokens ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id          UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
  user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  TEXT        NOT NULL UNIQUE,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked     BOOLEAN     NOT NULL DEFAULT FALSE,
  user_agent  TEXT,
  ip_address  INET
);

-- ── Login Attempts (rate limiting in DB) ─────────────────────────────────────
CREATE TABLE IF NOT EXISTS login_attempts (
  id           SERIAL      PRIMARY KEY,
  username     VARCHAR(20) NOT NULL,
  ip_address   INET,
  attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  success      BOOLEAN     NOT NULL DEFAULT FALSE
);

-- ── Indexes ──────────────────────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_users_username        ON users (LOWER(username));
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user   ON refresh_tokens (user_id);
CREATE INDEX IF NOT EXISTS idx_login_attempts_user   ON login_attempts (username, attempted_at);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip     ON login_attempts (ip_address, attempted_at);

-- ── Auto-update updated_at ───────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN NEW.updated_at = NOW(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS users_updated_at ON users;
CREATE TRIGGER users_updated_at
  BEFORE UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION update_updated_at();
`;

(async () => {
  try {
    await pool.query(schema);
    console.log('✅  Database schema initialised successfully');
  } catch (err) {
    console.error('❌  Schema init failed:', err.message);
  } finally {
    await pool.end();
  }
})();
