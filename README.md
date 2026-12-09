# SpendWise

**Version:** `v3.1.0` · **Live Demo:** https://spendwise-production-krishna09.up.railway.app

SpendWise is a security-hardened personal finance web app for tracking **Indian Rupee (`₹` / INR)** income, expenses, and budgets. All money values are stored in SQLite as exact integer **paise** (eliminating floating-point drift) and synced across devices behind server-side sessions and CSRF protection.

---

## Features

- **Black & Grey Glass Design (`v3.1.0`):** Single black-and-grey theme with liquid-glass buttons (blurred translucent body, specular rim, pointer-following highlight), frosted mobile top bar and bottom nav, and scroll-based reveals for cards and transaction rows. Keeps tabular numerals (`Intl.NumberFormat('en-IN')`), Indian currency-note category swatches, accessible focus outlines, and a fade-only `prefers-reduced-motion` path.
- **Email OTP Auth & Quick Setup:** Registration asks for a unique **Email ID** verified with a 6-digit OTP; sign-in uses User ID + Password followed by Email OTP (`BREVO_API_KEY`, `RESEND_API_KEY`, or `SMTP_*`, with console preview in local dev). Legacy accounts without an email can sign in once and verify an email ID right away. **Forgot user ID?** on the sign-in screen recovers a user ID via an image CAPTCHA plus a 6-digit code sent to the account's verified email. Includes the 4-step INR onboarding wizard and duplicate-safe legacy `spendwise_v2` import.
- **Read-Only Overview Dashboard:** Current-period 4-tile KPI strip (`Balance`, `Income`, `Spent`, `Left` / `Over by`), daily spending pace headline, ruler budget bar with a `Today` elapsed-time marker, 5 newest period transactions linking to **Transactions**, and top-6 category bars.
- **Transactions, Budgets & Reports:** Full CRUD via slide-over/bottom-sheet drawer, parameterized SQL search (`q`, type, category, date range, sorting, LIKE wildcard escaping), overall & per-category limits, period charts (Weekly / Monthly / Yearly), and CSV export.

---

## Tech Stack

- **Backend:** Node.js (`>=22.5.0`), Express (`^4.21.2`), `node:sqlite` (`DatabaseSync`), `express-session` backed by SQLite, `bcryptjs` (`SALT_ROUNDS = 12`), `nodemailer` (`^10.6.2`) + Brevo/Resend HTTPS APIs
- **Frontend:** Zero-build HTML/CSS/vanilla JS (`public/index.html`, `public/app.js`)
- **Testing:** Built-in `node --test` integration & security suite (`test/api.test.js`)

---

## Security & Data Integrity

- **Exact Paise Storage:** All limits, balances, and transactions are validated and persisted as integer paise (`MAX_PAISE = 1e12`), rejecting >2 decimal places.
- **Strict CSP & Safe DOM Rendering:** `script-src 'self'` with zero inline `<script>` tags or `on*` handlers; UI updates exclusively via `document.createElement` / `textContent` / `replaceChildren` (no `innerHTML`).
- **Session, OTP & CSRF Controls:** `HttpOnly`, `SameSite=Strict`, environment-aware `Secure` cookies (`sw.sid`), CSRF tokens held in JS memory and validated via `crypto.timingSafeEqual`, plus HMAC-SHA256 salted 6-digit OTP challenges (`5`-attempt lockout, `30s` resend cooldown, session binding, fail-closed `503` in production if unconfigured).
- **User ID Recovery Controls:** Self-hosted SVG CAPTCHA (glyphs drawn as strokes, never as text; single-use; `5`-minute TTL), identical responses and padded timing for unknown emails to prevent account enumeration, session-bound recovery state (no schema change), `5`-attempt code lockout, and no sign-in on recovery.
- **SQL & Input Hardening:** Parameterized SQLite queries, strict identifier allowlists for sorting, text sanitization stripping HTML tags/control characters, prototype-key guards, spreadsheet CSV formula-injection neutralization (`csvCell()`), and rate limiting on `/api` and `/api/auth/*`.

---

## Local Setup

Requires **Node.js `>=22.5.0`**.

```bash
npm install
npm start
```

Open `http://localhost:3000`.

### Scripts

| Command | Purpose |
| :--- | :--- |
| `npm start` | Start Express + SQLite server on `PORT` (default `3000`) |
| `npm run dev` | Start server with `node --watch` for development |
| `npm test` | Run API, migration, paise math, and security tests (`test/api.test.js`) |

---

## Environment Variables

See `.env.example` for defaults:

| Variable | Description |
| :--- | :--- |
| `PORT` | HTTP listen port (default `3000`; Railway injects automatically) |
| `NODE_ENV` | Set to `production` to enable strict HTTPS enforcement and secure cookies |
| `SESSION_SECRET` | Random secret (`>= 32` chars); auto-generated into `.session-secret` in `DATA_DIR` if omitted |
| `TRUST_PROXY` | Set to `1` behind a single reverse proxy (such as Railway) |
| `DATA_DIR` | Directory for `spendwise.db` and `.session-secret` (defaults to `RAILWAY_VOLUME_MOUNT_PATH` or project root) |
| `DB_PATH` | Optional explicit path to the SQLite database file |
| `BREVO_API_KEY` / `EMAIL_FROM` | Brevo HTTPS transactional email API key + verified sender (recommended on Railway; no custom domain required) |
| `RESEND_API_KEY` / `EMAIL_FROM` | Alternative Resend HTTPS API credentials for sending 6-digit Email OTP codes |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` | Optional SMTP transport via `nodemailer` if not using Brevo/Resend (local dev logs OTP to terminal when omitted) |

---

## Deployment (Docker & Railway)

- Built with `Dockerfile` (`node:24-alpine`) and `entrypoint.sh` (ensures volume directory permissions before dropping privileges to `node`).
- Healthcheck endpoint: `GET /health` returns `{ "ok": true }` (exempt from HTTPS redirect for internal platform probes).
- Mount a persistent volume at `/data` on Railway; `RAILWAY_VOLUME_MOUNT_PATH` keeps `/data/spendwise.db` intact across deploys and UI updates.

---

## Changelog

### `v3.1.0`
- **Black & Grey Liquid-Glass UI:** Replaced the light/dark ledger themes with one black-and-grey theme, liquid-glass buttons, a frosted mobile top bar and bottom nav that firm up on scroll, and scroll-triggered reveals for below-the-fold cards and rows (with a fade-only reduced-motion path).
- **Forgot User ID:** New sign-in flow (`GET /api/auth/captcha`, `POST /api/auth/forgot-username/request`, `/verify`, `/cancel`) that checks an image CAPTCHA, emails a 6-digit code to the account's verified address, and shows the user ID only after the code is verified. Unknown emails get the same response, and recovery never signs the visitor in.

### `v3.0`
- **Email OTP Authentication:** Required verified Email ID on account creation (`POST /api/auth/register` + `/api/auth/otp/verify`) and added 2-step 6-digit Email OTP verification on sign-in, backed by the `email_otps` SQLite challenge table (`10`-minute TTL, `5`-attempt lockout, `30s` resend cooldown, session binding).
- **Multi-Provider Email Delivery:** Added HTTPS email delivery via **Brevo** (`BREVO_API_KEY`) and **Resend** (`RESEND_API_KEY`), SMTP fallback via `nodemailer` (`SMTP_*`), and non-production terminal OTP previews.
- **Legacy Account Migration & Security:** Existing accounts without a verified email can sign in with password and verify an Email ID in-app or from Settings; hardened `exportCSV()` (`csvCell()`) against spreadsheet formula injection (CWE-1236).

### `v2.1.0`
- Redesigned Login and Overview UI in `public/index.html` and `public/app.js` with light/dark `prefers-color-scheme` tokens, currency-note category swatches, a daily spending pace ruler with `Today` marker, right slide-over / mobile bottom-sheet transaction drawer, skeleton loading states, and updated error/accessibility behavior.

### `v2.0.0`
- Initial INR-only SQLite + Express architecture, strict CSP frontend, CSRF & session hardening, Docker/Railway setup, and security test suite.
