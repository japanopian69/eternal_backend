// routes/auth.js
const express    = require('express');
const router     = express.Router();
const controller = require('../controllers/authController');
const { validateSignup, validateLogin } = require('../middleware/validate');
const { loginLimiter, signupLimiter }   = require('../middleware/rateLimiter');
const { requireAuth }                   = require('../middleware/auth');

// Public routes
router.post('/signup',           signupLimiter, validateSignup, controller.signup);
router.post('/login',            loginLimiter,  validateLogin,  controller.login);
router.post('/refresh',                                          controller.refresh);
router.post('/logout',                                           controller.logout);
router.get ('/check-username/:username',                         controller.checkUsername);

// Protected routes (require valid access token)
router.post('/logout-all', requireAuth, controller.logoutAll);

module.exports = router;
