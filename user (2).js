// routes/user.js
const express    = require('express');
const router     = express.Router();
const controller = require('../controllers/userController');
const { requireAuth } = require('../middleware/auth');

// All user routes are protected
router.get('/me', requireAuth, controller.getMe);

module.exports = router;
