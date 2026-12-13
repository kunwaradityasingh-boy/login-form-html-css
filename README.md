# 🔐 Responsive Authentication UI

A production-structured, accessible authentication UI built with semantic HTML5, modern CSS3, and Vanilla JavaScript. Supports **Login**, **Create Account (Register)**, **Forgot Password**, and a **Demo Session** state.

---

## ✨ Features

- **Multi-View Auth Flow:** Seamless switching between Login, Register, Forgot Password, and Signed-In Session views.
- **Client-Side Validation:** Accessible inline error messages (`role="alert"`, `aria-invalid`) with blur + live post-touch validation.
- **Password UX:** Show/Hide password toggles and a real-time password strength meter on registration.
- **Async Feedback:** Loading spinner states, disabled submit protection, and `aria-live` status banners.
- **Demo Persistence:** "Remember me" username persistence and demo registration/session state via `localStorage` (UI demonstration only).
- **Responsive & Accessible:** Glassmorphic design with `@supports` backdrop fallback, mobile breakpoints, `:focus-visible` outlines, and `prefers-reduced-motion` support.

---

## 🛠 Tech Stack

- HTML5 (Semantic landmarks & ARIA)
- CSS3 (Custom properties, Flexbox, Glassmorphism, Media queries)
- Vanilla JavaScript (ES6+, zero external runtime dependencies)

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
├── .editorconfig
├── .gitignore
├── index.html
└── README.md
```

---

## 🚀 Running Locally

Open `index.html` directly in your browser, or serve it locally with any static server (e.g. VS Code Live Server or `python -m http.server 8000`).

> **Security Note:** Client-side validation and `localStorage` persistence are for UI demonstration only. For real user authentication, connect a backend or managed provider (such as Firebase Auth or Supabase Auth) over HTTPS.

---

## 👨‍💻 Author

**Kunwar Aditya Singh**
