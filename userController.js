// controllers/userController.js
const User = require('../models/user');

// ── GET /user/me ──────────────────────────────────────────────────────────
async function getMe(req, res) {
  try {
    const user = await User.findById(req.user.sub);
    if (!user) return res.status(404).json({ error: 'User not found' });
    return res.status(200).json({ user });
  } catch (err) {
    console.error('GetMe error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

module.exports = { getMe };
