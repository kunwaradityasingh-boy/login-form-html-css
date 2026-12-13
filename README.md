# 🔐 Full-Stack Authentication App

A 100% free, zero-dependency, security-hardened authentication application built with **HTML5 / CSS3 / Vanilla JS** on the frontend and a **Python + SQLite** backend.

---

## ✨ Implemented Features

### Level 1 — Hardened Frontend
- **Multi-View Auth Flow:** Login, Register, Forgot Password, Set New Password (`?reset_token=...`), and Authenticated Session views.
- **Zero External Icon CDN:** Inline SVGs eliminate third-party icon CDN supply-chain risks.
- **Strict CSP & Input Bounds:** Content Security Policy meta & HTTP headers, `maxlength` input limits, Caps Lock indicator, password strength meter, Show/Hide toggles, and accessible `role="alert"` validation.

### Level 2 — Free Real Backend Authentication (Python + SQLite)
- **Zero Paid Services:** Uses Python standard library (`http.server`, `sqlite3`, `hashlib.scrypt`, `secrets`, `hmac`) — `$0` cost, no credit card, no external packages required.
- **Server-Side Security:**
  - Salted **`scrypt`** password hashing + constant-time verification (`hmac.compare_digest`).
  - Parameterized SQLite queries (SQL injection safe) storing SHA-256 hashes of session & reset tokens.
  - **`HttpOnly; SameSite=Lax`** session cookies + **`X-CSRF-Token`** validation on logout.
  - Server-side 5-attempt brute-force lockout (`429 Too Many Requests`).
  - Static file allowlist blocking access to `server/`, `data/`, `.env`, and `tests/`.
  - Password reset invalidates all existing active sessions.

---

## 🧪 Pre-Seeded Demo Account

- **Email:** `demo@example.com`
- **Password:** `Demo@1234`
- Or click **Use Demo Account** on the Login screen, or register a brand-new user stored in `data/auth.db`.

---

## 📂 Project Structure

```text
login-form-html-css/
├── assets/
│   └── image.jpg
├── css/
│   └── style.css
├── js/
│   └── main.js
├── server/
│   ├── __init__.py
│   ├── app.py
│   ├── config.py
│   └── db.py
│   └── security.py
├── tests/
│   └── test_auth_api.py
├── .editorconfig
├── .env.example
├── .gitignore
├── _headers
├── app.py
├── index.html
├── README.md
└── vercel.json
```

---

## 🚀 Running Locally

1. Start the backend + frontend server:
   ```bash
   python app.py
   ```
2. Open `http://127.0.0.1:8000` in your browser.
3. Run the automated API & security test suite:
   ```bash
   python -m unittest discover -s tests -v
   ```

---

## 👨‍💻 Author

**Kunwar Aditya Singh**
