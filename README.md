# 🔐 FinTrack — Secure Auth + Expense & Budget Tracker

A 100% free, zero-dependency, security-hardened full-stack web application built with **HTML5 / CSS3 / Vanilla JS** and a **Python + SQLite** backend.

---

## ✨ Implemented Levels

### Level 1 — Hardened Auth Frontend
- Multi-view Auth flow (Login, Register, Forgot Password, Set New Password via `?reset_token=...`).
- Zero external icon CDN (inline SVGs), strict Content Security Policy (CSP), `maxlength` bounds, Caps Lock warning, password strength meter, and accessible `role="alert"` inline validation.

### Level 2 — Free Real Backend Authentication (Python + SQLite)
- Salted **`scrypt`** password hashing (`hashlib.scrypt`) + constant-time verification (`hmac.compare_digest`).
- Parameterized SQLite queries storing SHA-256 hashes of session & password-reset tokens.
- **`HttpOnly; SameSite=Lax`** session cookies + **`X-CSRF-Token`** verification.
- Server-side 5-attempt brute-force lockout (`429 Too Many Requests`).

### Level 3 & 4 — FinTech Pro: Smart Expense & Budget Tracker (`FinTrack`)
- **Integer Minor-Unit Precision:** All monetary values stored in integer paise (`amount_paise`) using `Decimal` parsing to prevent floating-point rounding bugs.
- **Strict Tenant Isolation (IDOR Prevention):** Every transaction, summary, budget, savings goal, recurring bill, and CSV import/export query is scoped strictly by the authenticated `user_id`.
- **Interactive Analytics & Tools:**
  - Monthly Income / Expense / Net Balance / **Savings Rate** KPI cards.
  - Monthly Budget limit progress bar (75% warning and 100% over-budget alerts).
  - **6-Month Income vs Expense SVG Bar Chart** + Category Spending breakdown.
  - **Edit Transaction** (`PUT /api/finance/transactions/<id>`), Search & Filter Ledger, **Savings Goals** (`+ ₹500` quick contribute), and **Recurring Bills** (1-click bill logging).
  - **CSV Export & Bulk CSV Import** (formula-injection protected, 200-row cap) + **Printable Monthly PDF Report** (`@media print`).

### Level 5 — SaaS Productivity: `TaskBoard` (Mini-Jira / Task & Bug Tracker)
- **Workspace Switcher:** Seamless switching between `FinTrack` and `TaskBoard` inside the same authenticated session.
- **3-Column Kanban Board:** `To Do` → `In Progress` → `Done` with quick-move actions, issue types (`task`, `bug`, `feature`), priority badges (`low`, `medium`, `high`, `critical`), due dates, and search/filter controls.
- **Activity Audit Log:** Automatic chronological audit trail (`created`, `moved`, `updated`, `deleted`) strictly isolated per user.

---

## 🧪 Pre-Seeded Demo Account

- **Email:** `demo@example.com`
- **Password:** `Demo@1234`
- Pre-loaded with sample monthly transactions and a budget so you can explore the dashboard immediately, or register your own private account.

---

## 📂 Project Structure

```text
login-form-html-css/
├── assets/
│   └── image.jpg
├── css/
│   └── style.css
├── js/
│   ├── dashboard.js
│   ├── main.js
│   └── taskboard.js
├── server/
│   ├── __init__.py
│   ├── app.py
│   ├── config.py
│   ├── db.py
│   ├── finance.py
│   ├── security.py
│   └── tasks.py
├── tests/
│   ├── test_auth_api.py
│   ├── test_finance_api.py
│   └── test_tasks_api.py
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

## 🚀 Running Locally & Testing

1. Start the application server:
   ```bash
   python app.py
   ```
2. Open `http://127.0.0.1:8000` in your browser.
3. Run all automated security & API tests:
   ```bash
   python -m unittest discover -s tests -v
   ```

---

## 👨‍💻 Author

**Kunwar Aditya Singh**
