# 🔐 Production-Hardened Authentication UI

A security-focused, accessible, and responsive authentication UI built with semantic HTML5, modern CSS3, and Vanilla JavaScript (zero third-party runtime dependencies).

---

## ✨ Level 1 Features (Implemented)

- **Multi-View Auth Flow:** Login, Create Account (Register), Forgot Password, and Signed-In Session views.
- **Zero External Icon CDN:** Inline SVGs eliminate third-party icon CDN supply-chain risks and work offline.
- **Strict CSP & Security Headers:** Meta CSP + `Referrer-Policy` in `index.html`, plus production HTTP header configs (`_headers` and `vercel.json`) for Clickjacking (`frame-ancestors 'none'`, `X-Frame-Options: DENY`), `X-Content-Type-Options: nosniff`, `Permissions-Policy`, and HSTS.
- **Salted Password Hashing (Demo):** Uses Web Crypto API (`PBKDF2-SHA256`, 100,000 iterations, 16-byte random salt) with constant-time hash comparison (and iterated SHA-256 fallback for `file://` contexts).
- **Brute-Force Guard & Anti-Enumeration:** Generic login error messages, 5-attempt lockout with a 30-second countdown timer, and generic password-reset responses.
- **Session Lifecycle & Multi-Tab Sync:** 15-minute `sessionStorage` tab sessions (or 24-hour `localStorage` when "Remember me" is checked), live expiry countdown, and cross-tab sign-out sync.
- **Accessibility & UX:** `.sr-only` labels, `aria-invalid`, `role="alert"` inline errors, Caps Lock warning, password strength meter, Show/Hide toggles, `maxlength` input bounds, and `prefers-reduced-motion` support.

---

## 🧪 Demo Account

- **Email:** `demo@example.com`
- **Password:** `Demo@1234`
- Or click **Use Demo Account** on the Login screen, or register a new local demo user.

> **Production Note:** Client-side hashing and Web Storage are for Level 1 frontend demonstration only. **Level 2** connects this UI to a real backend / auth provider (Firebase Auth, Supabase, or Node.js + `HttpOnly` cookies).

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
├── _headers
├── .editorconfig
├── .gitignore
├── index.html
├── README.md
└── vercel.json
```

---

## 🚀 Running Locally

Serve the project over HTTP (recommended so Web Crypto `PBKDF2` runs in a secure `localhost` context):

```bash
python -m http.server 8000
```

Then open `http://localhost:8000` in your browser.

---

## 👨‍💻 Author

**Kunwar Aditya Singh**
