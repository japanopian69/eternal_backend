// controllers/authController.js
const bcrypt       = require('bcrypt');
const jwt          = require('jsonwebtoken');
const crypto       = require('crypto');
const User         = require('../models/user');

const BCRYPT_ROUNDS = 12;
const MAX_FAILED    = parseInt(process.env.LOGIN_LIMIT_MAX) || 5;
const WIN_MS        = parseInt(process.env.LOGIN_LIMIT_WINDOW_MS) || 15 * 60 * 1000;

// ── Helpers ────────────────────────────────────────────────────────────────

function generateTokens(userId, username) {
  const accessToken = jwt.sign(
    { sub: userId, username },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: process.env.JWT_ACCESS_EXPIRES || '30m' }
  );

  const refreshToken = crypto.randomBytes(64).toString('hex');

  return { accessToken, refreshToken };
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function getIp(req) {
  return (
    req.headers['x-forwarded-for']?.split(',')[0].trim() ||
    req.socket?.remoteAddress ||
    'unknown'
  );
}

// ── POST /auth/signup ──────────────────────────────────────────────────────
async function signup(req, res) {
  const { username, password } = req.body;

  try {
    // Check uniqueness (DB constraint also enforces this — double defence)
    const exists = await User.usernameExists(username);
    if (exists) {
      return res.status(409).json({ error: 'Username already taken' });
    }

    // Hash password with bcrypt (cost factor 12)
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const user         = await User.create(username, passwordHash);

    // Issue tokens
    const { accessToken, refreshToken } = generateTokens(user.id, user.username);

    const refreshExpiry = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 days
    await User.saveRefreshToken(
      user.id,
      hashToken(refreshToken),
      refreshExpiry,
      getIp(req),
      req.headers['user-agent']
    );

    // Set refresh token as HttpOnly cookie
    res.cookie('refreshToken', refreshToken, {
      httpOnly: true,
      secure:   process.env.NODE_ENV === 'production',
      sameSite: 'Strict',
      maxAge:   7 * 24 * 60 * 60 * 1000,
    });

    return res.status(201).json({
      message:     'Account created successfully',
      accessToken,
      user: { id: user.id, username: user.username },
    });
  } catch (err) {
    // Catch unique constraint violation from PostgreSQL
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Username already taken' });
    }
    console.error('Signup error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

// ── POST /auth/login ───────────────────────────────────────────────────────
async function login(req, res) {
  const { username, password } = req.body;
  const ip = getIp(req);

  try {
    // DB-level rate limit check (in addition to express-rate-limit)
    const recentFails = await User.getRecentFailedAttempts(username, ip, WIN_MS);
    if (recentFails >= MAX_FAILED) {
      return res.status(429).json({
        error: 'Too many failed attempts. Try again in 15 minutes.',
        code:  'RATE_LIMITED',
      });
    }

    const user = await User.findByUsername(username);

    // Use bcrypt.compare regardless — prevent timing attacks via dummy compare
    const dummyHash = '$2b$12$invalidhashfillerthatislong.enoughforabcrypt.compare';
    const isValid   = user
      ? await bcrypt.compare(password, user.password_hash)
      : await bcrypt.compare(password, dummyHash).then(() => false);

    if (!user || !isValid) {
      await User.recordAttempt(username, ip, false);
      // Generic message — never reveal which field is wrong
      return res.status(401).json({ error: 'Invalid username or password' });
    }

    // Success — clear attempt history, issue tokens
    await User.recordAttempt(username, ip, true);

    const { accessToken, refreshToken } = generateTokens(user.id, user.username);

    const refreshExpiry = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    await User.saveRefreshToken(
      user.id,
      hashToken(refreshToken),
      refreshExpiry,
      ip,
      req.headers['user-agent']
    );

    res.cookie('refreshToken', refreshToken, {
      httpOnly: true,
      secure:   process.env.NODE_ENV === 'production',
      sameSite: 'Strict',
      maxAge:   7 * 24 * 60 * 60 * 1000,
    });

    return res.status(200).json({
      message:     'Logged in successfully',
      accessToken,
      user: { id: user.id, username: user.username },
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

// ── POST /auth/refresh ─────────────────────────────────────────────────────
async function refresh(req, res) {
  const token = req.cookies?.refreshToken || req.body?.refreshToken;

  if (!token) {
    return res.status(401).json({ error: 'Refresh token required' });
  }

  try {
    const stored = await User.findRefreshToken(hashToken(token));

    if (!stored) {
      return res.status(401).json({ error: 'Invalid or expired refresh token' });
    }

    // Rotate: revoke old, issue new (prevents token reuse)
    await User.revokeRefreshToken(hashToken(token));

    const { accessToken, refreshToken: newRefreshToken } = generateTokens(
      stored.user_id,
      stored.username
    );

    const refreshExpiry = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    await User.saveRefreshToken(
      stored.user_id,
      hashToken(newRefreshToken),
      refreshExpiry,
      getIp(req),
      req.headers['user-agent']
    );

    res.cookie('refreshToken', newRefreshToken, {
      httpOnly: true,
      secure:   process.env.NODE_ENV === 'production',
      sameSite: 'Strict',
      maxAge:   7 * 24 * 60 * 60 * 1000,
    });

    return res.status(200).json({ accessToken });
  } catch (err) {
    console.error('Refresh error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

// ── POST /auth/logout ──────────────────────────────────────────────────────
async function logout(req, res) {
  const token = req.cookies?.refreshToken;

  try {
    if (token) {
      await User.revokeRefreshToken(hashToken(token));
    }

    res.clearCookie('refreshToken', {
      httpOnly: true,
      secure:   process.env.NODE_ENV === 'production',
      sameSite: 'Strict',
    });

    return res.status(200).json({ message: 'Logged out successfully' });
  } catch (err) {
    console.error('Logout error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

// ── POST /auth/logout-all  (revoke every device) ───────────────────────────
async function logoutAll(req, res) {
  try {
    await User.revokeAllUserTokens(req.user.sub);
    res.clearCookie('refreshToken');
    return res.status(200).json({ message: 'Logged out from all devices' });
  } catch (err) {
    console.error('LogoutAll error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

// ── GET /auth/check-username/:username ────────────────────────────────────
async function checkUsername(req, res) {
  const username = req.params.username?.toLowerCase().trim();

  if (!username || username.length < 3 || username.length > 20) {
    return res.status(200).json({ available: false, reason: 'Invalid username' });
  }

  if (!/^[a-z0-9_]+$/.test(username)) {
    return res.status(200).json({ available: false, reason: 'Invalid characters' });
  }

  try {
    const exists = await User.usernameExists(username);
    return res.status(200).json({ available: !exists });
  } catch (err) {
    return res.status(500).json({ error: 'Internal server error' });
  }
}

module.exports = { signup, login, refresh, logout, logoutAll, checkUsername };
