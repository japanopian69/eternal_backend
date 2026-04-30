# 🌹 Eternal — Backend API

Secure auth backend for the Eternal couples app.  
**Stack:** Node.js · Express · PostgreSQL · bcrypt · JWT

---

## Quick Start

### 1. Prerequisites
- Node.js ≥ 18
- PostgreSQL ≥ 14 running locally

### 2. Install
```bash
cd eternal-backend
npm install
```

### 3. Configure environment
```bash
cp .env.example .env
# Edit .env — fill in your DB credentials and generate JWT secrets:
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

### 4. Create the database
```sql
-- In psql:
CREATE DATABASE eternal_db;
```

### 5. Initialise schema
```bash
npm run db:init
```

### 6. Run
```bash
npm run dev      # development (nodemon)
npm start        # production
```

---

## API Endpoints

### Auth

| Method | Route | Auth | Description |
|--------|-------|------|-------------|
| POST | `/api/auth/signup` | — | Create account |
| POST | `/api/auth/login` | — | Login |
| POST | `/api/auth/refresh` | cookie | Refresh access token |
| POST | `/api/auth/logout` | cookie | Logout (revoke token) |
| POST | `/api/auth/logout-all` | Bearer | Logout all devices |
| GET  | `/api/auth/check-username/:username` | — | Real-time availability |

### User (protected)

| Method | Route | Auth | Description |
|--------|-------|------|-------------|
| GET | `/api/user/me` | Bearer | Get own profile |

### Health

| Method | Route | Description |
|--------|-------|-------------|
| GET | `/health` | Server health check |

---

## Request / Response Examples

### POST /api/auth/signup
```json
// Request
{
  "username": "arjun_priya",
  "password": "MySecret@99",
  "confirmPassword": "MySecret@99"
}

// Response 201
{
  "message": "Account created successfully",
  "accessToken": "<jwt>",
  "user": { "id": "uuid", "username": "arjun_priya" }
}
```

### POST /api/auth/login
```json
// Request
{
  "username": "arjun_priya",
  "password": "MySecret@99"
}

// Response 200
{
  "message": "Logged in successfully",
  "accessToken": "<jwt>",
  "user": { "id": "uuid", "username": "arjun_priya" }
}

// Error 401
{ "error": "Invalid username or password" }

// Error 429 (rate limited)
{ "error": "Too many failed attempts. Try again in 15 minutes." }
```

### POST /api/auth/refresh
Refresh token is read from `refreshToken` HttpOnly cookie automatically.
```json
// Response 200
{ "accessToken": "<new_jwt>" }
```

### GET /api/auth/check-username/arjun_priya
```json
// Response 200
{ "available": true }
```

---

## Security Features

| Feature | Implementation |
|---------|---------------|
| Password hashing | bcrypt, cost factor 12 |
| Access tokens | JWT, 30-minute expiry |
| Refresh tokens | Opaque token, SHA-256 hashed in DB, 7-day expiry, rotated on use |
| Rate limiting | express-rate-limit (global + per-route) + DB-level tracking |
| Brute-force protection | 5 failed attempts → 15-min lockout per IP + username |
| Timing attack prevention | Dummy bcrypt.compare on unknown usernames |
| CORS | Strict allowlist |
| Security headers | Helmet.js |
| Input validation | Joi schemas with sanitisation |
| Cookie security | HttpOnly, Secure (prod), SameSite=Strict |
| SQL injection | Parameterised queries (pg) |
| Payload limit | 10kb max body |

---

## Connect to the Frontend

In `eternal_auth.html`, replace the `doSignup` / `doLogin` calls to hit the API:

```javascript
const API = 'http://localhost:5000/api';

async function doLogin() {
  const res = await fetch(`${API}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include', // send/receive cookies
    body: JSON.stringify({ username, password }),
  });
  const data = await res.json();
  if (!res.ok) { setError('li-err', data.error); return; }
  // Store accessToken in memory (NOT localStorage for security)
  window.__accessToken = data.accessToken;
  // ... proceed to app
}
```

Store the `accessToken` **in memory** (a JS variable), never in `localStorage`.  
The `refreshToken` lives in the HttpOnly cookie — your JS never touches it.

---

## Production Checklist
- [ ] Set `NODE_ENV=production`
- [ ] Use HTTPS (nginx reverse proxy + Let's Encrypt)
- [ ] Set strong `JWT_ACCESS_SECRET` and `JWT_REFRESH_SECRET`
- [ ] Set correct `ALLOWED_ORIGINS`
- [ ] Use a managed PostgreSQL instance (e.g. Supabase, Railway, RDS)
- [ ] Add `cookie-parser` package (`npm install cookie-parser`)
- [ ] Set up log aggregation (e.g. Pino + Datadog)
