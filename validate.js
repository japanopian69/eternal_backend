// middleware/validate.js
const Joi = require('joi');

const RESERVED_USERNAMES = [
  'admin','root','system','moderator','superuser',
  'null','undefined','support','help','test','api',
  'login','signup','logout','me','user','users',
];

const COMMON_PASSWORDS = [
  'password','12345678','123456789','qwerty123','iloveyou',
  'admin123','letmein1','welcome1','monkey123','dragon123',
  'sunshine','princess','football','qwertyuiop','passw0rd',
  'password1','abc12345','Password1','Welcome1!','11111111',
];

// ── Schemas ────────────────────────────────────────────────────────────────

const signupSchema = Joi.object({
  username: Joi.string()
    .min(3).max(20)
    .pattern(/^[a-z0-9_]+$/)
    .lowercase()
    .invalid(...RESERVED_USERNAMES)
    .required()
    .messages({
      'string.min':       'Username must be at least 3 characters',
      'string.max':       'Username must be at most 20 characters',
      'string.pattern.base': 'Username may only contain lowercase letters, numbers, and underscores',
      'any.invalid':      'This username is reserved',
      'any.required':     'Username is required',
    }),

  password: Joi.string()
    .min(8).max(128)
    .pattern(/[A-Z]/, 'uppercase')
    .pattern(/[a-z]/, 'lowercase')
    .pattern(/[0-9]/, 'number')
    .pattern(/[^A-Za-z0-9]/, 'special')
    .invalid(...COMMON_PASSWORDS)
    .required()
    .messages({
      'string.min':              'Password must be at least 8 characters',
      'string.pattern.name':     'Password must include at least one {#name} character',
      'any.invalid':             'Password is too common — choose something unique',
      'any.required':            'Password is required',
    }),

  confirmPassword: Joi.string()
    .valid(Joi.ref('password'))
    .required()
    .messages({
      'any.only':    'Passwords do not match',
      'any.required':'Confirm password is required',
    }),
});

const loginSchema = Joi.object({
  username: Joi.string().min(1).max(20).lowercase().required()
    .messages({ 'any.required': 'Username is required' }),
  password: Joi.string().min(1).max(128).required()
    .messages({ 'any.required': 'Password is required' }),
});

const refreshSchema = Joi.object({
  refreshToken: Joi.string().required()
    .messages({ 'any.required': 'Refresh token is required' }),
});

// ── Middleware factory ─────────────────────────────────────────────────────
function validate(schema) {
  return (req, res, next) => {
    const { error, value } = schema.validate(req.body, { abortEarly: false, stripUnknown: true });
    if (error) {
      const errors = error.details.map(d => d.message);
      return res.status(422).json({ error: errors[0], errors });
    }
    req.body = value; // Use sanitised/coerced values
    next();
  };
}

module.exports = {
  validateSignup:  validate(signupSchema),
  validateLogin:   validate(loginSchema),
  validateRefresh: validate(refreshSchema),
};
