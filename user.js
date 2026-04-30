// models/user.js
const pool = require('../config/db');

const User = {
  // ── Find by username (case-insensitive) ───────────────────────────────────
  async findByUsername(username) {
    const { rows } = await pool.query(
      `SELECT * FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1`,
      [username]
    );
    return rows[0] || null;
  },

  // ── Find by ID ────────────────────────────────────────────────────────────
  async findById(id) {
    const { rows } = await pool.query(
      `SELECT id, username, created_at FROM users WHERE id = $1 LIMIT 1`,
      [id]
    );
    return rows[0] || null;
  },

  // ── Check if username exists ──────────────────────────────────────────────
  async usernameExists(username) {
    const { rows } = await pool.query(
      `SELECT 1 FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1`,
      [username]
    );
    return rows.length > 0;
  },

  // ── Create new user ───────────────────────────────────────────────────────
  async create(username, passwordHash) {
    const { rows } = await pool.query(
      `INSERT INTO users (username, password_hash)
       VALUES (LOWER($1), $2)
       RETURNING id, username, created_at`,
      [username, passwordHash]
    );
    return rows[0];
  },

  // ── Refresh token operations ──────────────────────────────────────────────
  async saveRefreshToken(userId, tokenHash, expiresAt, ip, userAgent) {
    await pool.query(
      `INSERT INTO refresh_tokens (user_id, token_hash, expires_at, ip_address, user_agent)
       VALUES ($1, $2, $3, $4, $5)`,
      [userId, tokenHash, expiresAt, ip, userAgent]
    );
  },

  async findRefreshToken(tokenHash) {
    const { rows } = await pool.query(
      `SELECT rt.*, u.username FROM refresh_tokens rt
       JOIN users u ON u.id = rt.user_id
       WHERE rt.token_hash = $1
         AND rt.revoked = FALSE
         AND rt.expires_at > NOW()
       LIMIT 1`,
      [tokenHash]
    );
    return rows[0] || null;
  },

  async revokeRefreshToken(tokenHash) {
    await pool.query(
      `UPDATE refresh_tokens SET revoked = TRUE WHERE token_hash = $1`,
      [tokenHash]
    );
  },

  async revokeAllUserTokens(userId) {
    await pool.query(
      `UPDATE refresh_tokens SET revoked = TRUE WHERE user_id = $1`,
      [userId]
    );
  },

  // ── Login attempt tracking ────────────────────────────────────────────────
  async recordAttempt(username, ip, success) {
    await pool.query(
      `INSERT INTO login_attempts (username, ip_address, success)
       VALUES (LOWER($1), $2, $3)`,
      [username, ip, success]
    );
  },

  async getRecentFailedAttempts(username, ip, windowMs) {
    const since = new Date(Date.now() - windowMs).toISOString();
    const { rows } = await pool.query(
      `SELECT COUNT(*) AS count FROM login_attempts
       WHERE (LOWER(username) = LOWER($1) OR ip_address = $2::inet)
         AND success = FALSE
         AND attempted_at > $3`,
      [username, ip, since]
    );
    return parseInt(rows[0].count);
  },

  // ── Cleanup expired tokens ────────────────────────────────────────────────
  async cleanupExpiredTokens() {
    await pool.query(
      `DELETE FROM refresh_tokens WHERE expires_at < NOW() OR revoked = TRUE`
    );
  },
};

module.exports = User;
