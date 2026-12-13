"use strict";

(() => {
  const STORAGE_KEYS = {
    rememberedIdentifier: "auth_remembered_identifier",
    demoUsers: "auth_demo_users",
    demoSession: "auth_demo_session",
    loginGuard: "auth_login_guard",
  };

  const SECURITY_CONFIG = {
    pbkdf2Iterations: 100000,
    maxFailedAttempts: 5,
    lockoutMs: 30 * 1000,
    sessionTtlMs: 15 * 60 * 1000,
    rememberedSessionTtlMs: 24 * 60 * 60 * 1000,
  };

  const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  const USERNAME_REGEX = /^[a-zA-Z0-9._-]{3,30}$/;

  const statusBanner = document.getElementById("form-status");
  const views = {
    login: document.getElementById("login-view"),
    register: document.getElementById("register-view"),
    forgot: document.getElementById("forgot-view"),
    session: document.getElementById("session-view"),
  };

  const loginForm = document.getElementById("login-form");
  const registerForm = document.getElementById("register-form");
  const forgotForm = document.getElementById("forgot-form");

  const loginIdentifier = document.getElementById("login-identifier");
  const loginPassword = document.getElementById("login-password");
  const loginCapsWarning = document.getElementById("login-caps-warning");
  const loginSubmitBtn = document.getElementById("login-submit-btn");
  const rememberCheckbox = document.getElementById("remember-me");
  const fillDemoBtn = document.getElementById("fill-demo-btn");

  const registerUsername = document.getElementById("register-username");
  const registerEmail = document.getElementById("register-email");
  const registerPassword = document.getElementById("register-password");
  const registerCapsWarning = document.getElementById("register-caps-warning");
  const registerConfirm = document.getElementById("register-confirm");
  const registerTerms = document.getElementById("register-terms");

  const forgotEmail = document.getElementById("forgot-email");

  const strengthMeter = document.getElementById("strength-meter");
  const strengthFill = document.getElementById("strength-fill");
  const strengthText = document.getElementById("password-strength-text");

  const sessionUserEl = document.getElementById("session-user");
  const sessionExpiryEl = document.getElementById("session-expiry");
  const logoutBtn = document.getElementById("logout-btn");

  let lockoutIntervalId = null;
  let sessionIntervalId = null;
  let isSubmitting = false;

  /** Safely read JSON from a Web Storage backend. */
  function readStorage(key, fallback = null, storage = window.localStorage) {
    try {
      const raw = storage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  /** Safely write JSON to a Web Storage backend. */
  function writeStorage(key, value, storage = window.localStorage) {
    try {
      storage.setItem(key, JSON.stringify(value));
    } catch {
      // Ignore storage quota or private-mode restrictions.
    }
  }

  function removeStorage(key, storage = window.localStorage) {
    try {
      storage.removeItem(key);
    } catch {
      // Ignore storage restrictions.
    }
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function generateSaltHex(byteLength = 16) {
    const bytes = new Uint8Array(byteLength);
    window.crypto.getRandomValues(bytes);
    return bytesToHex(bytes);
  }

  /** Constant-time string comparison to avoid timing leaks. */
  function constantTimeEqual(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) {
      diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
  }

  /** Compact pure-JS SHA-256 fallback only when crypto.subtle is unavailable (e.g. file://). */
  function sha256FallbackHex(ascii) {
    const rightRotate = (value, amount) =>
      (value >>> amount) | (value << (32 - amount));
    const maxWord = 2 ** 32;
    const words = [];
    const asciiBitLength = ascii.length * 8;
    let hash = (sha256FallbackHex.h = sha256FallbackHex.h || []);
    const k = (sha256FallbackHex.k = sha256FallbackHex.k || []);
    let primeCounter = k.length;
    const isComposite = {};

    for (let candidate = 2; primeCounter < 64; candidate += 1) {
      if (!isComposite[candidate]) {
        for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (Math.sqrt(candidate) * maxWord) | 0;
        k[primeCounter] = (Math.cbrt(candidate) * maxWord) | 0;
        primeCounter += 1;
      }
    }

    let padded = ascii + "\x80";
    while ((padded.length % 64) - 56) padded += "\x00";
    for (let i = 0; i < padded.length; i += 1) {
      const j = padded.charCodeAt(i);
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength | 0;

    const state = hash.slice(0, 8);
    for (let j = 0; j < words.length; ) {
      const w = words.slice(j, (j += 16));
      const oldState = state.slice(0);
      for (let i = 0; i < 64; i += 1) {
        const w15 = w[i - 15];
        const w2 = w[i - 2];
        const a = state[0];
        const e = state[4];
        const temp1 =
          state[7] +
          (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
          ((e & state[5]) ^ (~e & state[6])) +
          k[i] +
          (w[i] =
            i < 16
              ? w[i]
              : (w[i - 16] +
                  (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                  w[i - 7] +
                  (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                0);
        const temp2 =
          (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
          ((a & state[1]) ^ (a & state[2]) ^ (state[1] & state[2]));
        state.unshift((temp1 + temp2) | 0);
        state.pop();
        state[4] = (state[4] + temp1) | 0;
      }
      for (let i = 0; i < 8; i += 1) state[i] = (state[i] + oldState[i]) | 0;
    }

    let result = "";
    for (let i = 0; i < 8; i += 1) {
      for (let j = 3; j + 1; j -= 1) {
        const b = (state[i] >> (j * 8)) & 255;
        result += b.toString(16).padStart(2, "0");
      }
    }
    return result;
  }

  /** Hash password with PBKDF2-SHA256 via Web Crypto API (or salted SHA-256 fallback). */
  async function derivePasswordHash(password, saltHex, algoHint = null) {
    const canUseSubtle = Boolean(window.crypto && window.crypto.subtle);
    const useSubtle =
      algoHint === "pbkdf2-sha256"
        ? canUseSubtle
        : algoHint === "sha256-iter"
          ? false
          : canUseSubtle;

    if (useSubtle) {
      const enc = new TextEncoder();
      const keyMaterial = await window.crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
      );
      const bits = await window.crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt: hexToBytes(saltHex),
          iterations: SECURITY_CONFIG.pbkdf2Iterations,
          hash: "SHA-256",
        },
        keyMaterial,
        256
      );
      return {
        algo: "pbkdf2-sha256",
        hash: bytesToHex(new Uint8Array(bits)),
      };
    }

    let digest = `${saltHex}:${password}`;
    for (let i = 0; i < 500; i += 1) {
      digest = sha256FallbackHex(`${saltHex}:${digest}`);
    }
    return { algo: "sha256-iter", hash: digest };
  }

  /** Show or hide the global status banner. */
  function showStatus(message, type = "success") {
    statusBanner.textContent = message;
    statusBanner.className = `status-banner is-${type}`;
    statusBanner.hidden = false;
  }

  function clearStatus() {
    statusBanner.textContent = "";
    statusBanner.className = "status-banner";
    statusBanner.hidden = true;
  }

  function setFieldError(input, message) {
    const errorEl = document.getElementById(`${input.id}-error`);
    const group = input.closest(".field-group, .terms-row");

    if (errorEl) errorEl.textContent = message;
    if (group) group.classList.toggle("is-invalid", Boolean(message));
    input.setAttribute("aria-invalid", message ? "true" : "false");
  }

  function clearFormErrors(form) {
    form.querySelectorAll("input").forEach((input) => setFieldError(input, ""));
  }

  /** Reset all password inputs and visibility buttons when switching views. */
  function clearSensitiveInputs() {
    document
      .querySelectorAll('input[name="password"], input[name="confirmPassword"]')
      .forEach((input) => {
        input.value = "";
        input.type = "password";
      });

    document.querySelectorAll(".toggle-password").forEach((btn) => {
      btn.classList.remove("is-visible");
      btn.setAttribute("aria-pressed", "false");
      btn.setAttribute("aria-label", "Show password");
    });

    loginCapsWarning.hidden = true;
    registerCapsWarning.hidden = true;
    updateStrengthMeter("");
  }

  function setLoading(form, isLoading) {
    const btn = form.querySelector('button[type="submit"]');
    if (!btn) return;
    btn.disabled = isLoading;
    btn.classList.toggle("is-loading", isLoading);
  }

  function evaluatePasswordStrength(password) {
    if (!password) return null;

    let score = 0;
    if (password.length >= 8) score += 1;
    if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
    if (/\d/.test(password)) score += 1;
    if (/[^a-zA-Z0-9]/.test(password)) score += 1;

    const levels = [
      { level: "weak", label: "Weak" },
      { level: "weak", label: "Weak" },
      { level: "fair", label: "Fair" },
      { level: "good", label: "Good" },
      { level: "strong", label: "Strong" },
    ];
    return levels[score];
  }

  function updateStrengthMeter(password) {
    const result = evaluatePasswordStrength(password);
    if (!result) {
      strengthMeter.hidden = true;
      strengthFill.removeAttribute("data-level");
      strengthText.textContent = "";
      return;
    }

    strengthMeter.hidden = false;
    strengthFill.setAttribute("data-level", result.level);
    strengthText.textContent = result.label;
  }

  const validators = {
    loginIdentifier(value) {
      const trimmed = value.trim();
      if (!trimmed) return "Please enter your username or email.";
      if (trimmed.includes("@") && !EMAIL_REGEX.test(trimmed)) {
        return "Please enter a valid email address.";
      }
      if (!trimmed.includes("@") && trimmed.length < 3) {
        return "Username must be at least 3 characters.";
      }
      return "";
    },

    loginPassword(value) {
      if (!value) return "Please enter your password.";
      if (value.length < 6) return "Password must be at least 6 characters.";
      return "";
    },

    registerUsername(value) {
      const trimmed = value.trim();
      if (!trimmed) return "Please choose a username.";
      if (!USERNAME_REGEX.test(trimmed)) {
        return "Use 3–30 characters (letters, numbers, ., _, -).";
      }
      return "";
    },

    email(value) {
      const trimmed = value.trim();
      if (!trimmed) return "Please enter your email address.";
      if (!EMAIL_REGEX.test(trimmed)) {
        return "Please enter a valid email address.";
      }
      return "";
    },

    registerPassword(value) {
      if (!value) return "Please create a password.";
      if (value.length < 8) return "Password must be at least 8 characters.";
      if (!/[A-Z]/.test(value) || !/\d/.test(value)) {
        return "Include at least 1 uppercase letter and 1 number.";
      }
      return "";
    },

    registerConfirm(value) {
      if (!value) return "Please confirm your password.";
      if (value !== registerPassword.value) return "Passwords do not match.";
      return "";
    },

    terms(checked) {
      return checked ? "" : "You must agree to continue.";
    },
  };

  function validateField(input, validatorFn, useChecked = false) {
    const rawValue = useChecked ? input.checked : input.value;
    const error = validatorFn(rawValue);
    setFieldError(input, error);
    return !error;
  }

  function bindLiveValidation(input, validatorFn, useChecked = false) {
    const eventName = useChecked ? "change" : "input";

    input.addEventListener("blur", () => {
      if (input.value || input.dataset.touched === "true") {
        input.dataset.touched = "true";
        validateField(input, validatorFn, useChecked);
      }
    });

    input.addEventListener(eventName, () => {
      if (input.dataset.touched === "true" || useChecked) {
        validateField(input, validatorFn, useChecked);
      }
    });
  }

  function bindCapsLockIndicator(input, warningEl) {
    const updateCaps = (event) => {
      if (typeof event.getModifierState === "function") {
        warningEl.hidden = !event.getModifierState("CapsLock");
      }
    };
    input.addEventListener("keydown", updateCaps);
    input.addEventListener("keyup", updateCaps);
    input.addEventListener("blur", () => {
      warningEl.hidden = true;
    });
  }

  function switchView(targetView, { preserveStatus = false } = {}) {
    if (!views[targetView]) return;

    if (!preserveStatus) clearStatus();

    Object.entries(views).forEach(([name, section]) => {
      section.hidden = name !== targetView;
    });

    const titles = {
      login: "Sign In | My Auth App",
      register: "Create Account | My Auth App",
      forgot: "Reset Password | My Auth App",
      session: "Dashboard | My Auth App",
    };
    document.title = titles[targetView];

    if (targetView !== "session") {
      const firstInput = views[targetView].querySelector("input");
      if (firstInput) firstInput.focus();
    }
  }

  function initPasswordToggles() {
    document.querySelectorAll(".toggle-password").forEach((button) => {
      button.addEventListener("click", () => {
        const target = document.getElementById(button.dataset.target);
        if (!target) return;

        const show = target.type === "password";
        target.type = show ? "text" : "password";
        button.classList.toggle("is-visible", show);
        button.setAttribute("aria-pressed", String(show));
        button.setAttribute("aria-label", show ? "Hide password" : "Show password");
      });
    });
  }

  /** Brute-force lockout guard helpers. */
  function getLockoutRemainingMs() {
    const guard = readStorage(STORAGE_KEYS.loginGuard, null);
    if (!guard || !guard.lockedUntil) return 0;
    const remaining = guard.lockedUntil - Date.now();
    if (remaining <= 0) {
      removeStorage(STORAGE_KEYS.loginGuard);
      return 0;
    }
    return remaining;
  }

  function updateLockoutUi() {
    const remainingMs = getLockoutRemainingMs();
    if (remainingMs <= 0) {
      if (lockoutIntervalId) {
        window.clearInterval(lockoutIntervalId);
        lockoutIntervalId = null;
      }
      loginSubmitBtn.disabled = false;
      return false;
    }

    const seconds = Math.ceil(remainingMs / 1000);
    loginSubmitBtn.disabled = true;
    showStatus(
      `Too many failed attempts. Try again in ${seconds}s.`,
      "error"
    );
    return true;
  }

  function startLockoutCountdown() {
    if (lockoutIntervalId) window.clearInterval(lockoutIntervalId);
    updateLockoutUi();
    lockoutIntervalId = window.setInterval(() => {
      const active = updateLockoutUi();
      if (!active) clearStatus();
    }, 1000);
  }

  function recordFailedAttempt() {
    const guard = readStorage(STORAGE_KEYS.loginGuard, { count: 0 });
    const nextCount = (guard.count || 0) + 1;

    if (nextCount >= SECURITY_CONFIG.maxFailedAttempts) {
      writeStorage(STORAGE_KEYS.loginGuard, {
        count: 0,
        lockedUntil: Date.now() + SECURITY_CONFIG.lockoutMs,
      });
      startLockoutCountdown();
      return true;
    }

    writeStorage(STORAGE_KEYS.loginGuard, { count: nextCount, lockedUntil: 0 });
    return false;
  }

  /** Session management helpers (sessionStorage vs localStorage + TTL). */
  function saveSession(session) {
    clearSessionStorage();
    const target = session.remember
      ? window.localStorage
      : window.sessionStorage;
    writeStorage(STORAGE_KEYS.demoSession, session, target);
  }

  function clearSessionStorage() {
    removeStorage(STORAGE_KEYS.demoSession, window.localStorage);
    removeStorage(STORAGE_KEYS.demoSession, window.sessionStorage);
  }

  function loadActiveSession() {
    const local = readStorage(STORAGE_KEYS.demoSession, null, window.localStorage);
    const temp = readStorage(STORAGE_KEYS.demoSession, null, window.sessionStorage);
    const session = local || temp;

    if (!session || !session.expiresAt || Date.now() > session.expiresAt) {
      if (session) clearSessionStorage();
      return null;
    }
    return session;
  }

  function formatRemainingTime(ms) {
    const totalSeconds = Math.max(0, Math.floor(ms / 1000));
    const minutes = Math.floor(totalSeconds / 60);
    const seconds = totalSeconds % 60;
    if (minutes >= 60) {
      const hours = Math.floor(minutes / 60);
      return `${hours}h ${minutes % 60}m`;
    }
    return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
  }

  function stopSessionTimer() {
    if (sessionIntervalId) {
      window.clearInterval(sessionIntervalId);
      sessionIntervalId = null;
    }
  }

  function signOut({ message = "You have been signed out.", type = "success" } = {}) {
    stopSessionTimer();
    clearSessionStorage();
    clearSensitiveInputs();
    showStatus(message, type);
    switchView("login", { preserveStatus: true });
  }

  function renderSession(session) {
    stopSessionTimer();
    sessionUserEl.textContent = `Signed in as ${session.displayName}`;

    const refreshExpiry = () => {
      const remaining = session.expiresAt - Date.now();
      if (remaining <= 0) {
        signOut({
          message: "Session expired for your security. Please sign in again.",
          type: "error",
        });
        return;
      }
      const mode = session.remember ? "Persistent" : "Tab Session";
      sessionExpiryEl.textContent = `${mode} · Expires in ${formatRemainingTime(remaining)}`;
    };

    refreshExpiry();
    sessionIntervalId = window.setInterval(refreshExpiry, 1000);
    switchView("session", { preserveStatus: true });
  }

  /** Pre-seed one clearly documented demo user with salted PBKDF2 hash. */
  async function ensureDemoUserSeeded() {
    const users = readStorage(STORAGE_KEYS.demoUsers, []);
    const hasDemo = users.some((u) => u.email === "demo@example.com");
    if (hasDemo) return;

    const salt = generateSaltHex();
    const { algo, hash } = await derivePasswordHash("Demo@1234", salt);
    users.push({
      username: "demo_user",
      email: "demo@example.com",
      salt,
      hash,
      algo,
    });
    writeStorage(STORAGE_KEYS.demoUsers, users);
  }

  function wait(ms) {
    return new Promise((resolve) => window.setTimeout(resolve, ms));
  }

  async function handleLoginSubmit(event) {
    event.preventDefault();
    if (isSubmitting || updateLockoutUi()) return;
    clearStatus();

    loginIdentifier.dataset.touched = "true";
    loginPassword.dataset.touched = "true";

    const isIdValid = validateField(loginIdentifier, validators.loginIdentifier);
    const isPwValid = validateField(loginPassword, validators.loginPassword);
    if (!isIdValid || !isPwValid) return;

    isSubmitting = true;
    setLoading(loginForm, true);

    try {
      await ensureDemoUserSeeded();
      await wait(450);

      const identifier = loginIdentifier.value.trim();
      const normalized = identifier.toLowerCase();
      const users = readStorage(STORAGE_KEYS.demoUsers, []);
      const matchedUser = users.find(
        (user) =>
          user.username.toLowerCase() === normalized ||
          user.email.toLowerCase() === normalized
      );

      let isAuthenticated = false;
      if (matchedUser && matchedUser.salt && matchedUser.hash) {
        const derived = await derivePasswordHash(
          loginPassword.value,
          matchedUser.salt,
          matchedUser.algo
        );
        isAuthenticated = constantTimeEqual(derived.hash, matchedUser.hash);
      }

      if (!isAuthenticated) {
        const locked = recordFailedAttempt();
        if (!locked) {
          showStatus("Invalid username/email or password.", "error");
        }
        loginPassword.value = "";
        loginPassword.focus();
        return;
      }

      removeStorage(STORAGE_KEYS.loginGuard);

      if (rememberCheckbox.checked) {
        writeStorage(STORAGE_KEYS.rememberedIdentifier, identifier);
      } else {
        removeStorage(STORAGE_KEYS.rememberedIdentifier);
      }

      const ttl = rememberCheckbox.checked
        ? SECURITY_CONFIG.rememberedSessionTtlMs
        : SECURITY_CONFIG.sessionTtlMs;

      const session = {
        displayName: `${matchedUser.username} (${matchedUser.email})`,
        remember: rememberCheckbox.checked,
        expiresAt: Date.now() + ttl,
      };

      saveSession(session);
      clearSensitiveInputs();
      showStatus("Login successful!", "success");
      renderSession(session);
    } finally {
      setLoading(loginForm, false);
      isSubmitting = false;
      updateLockoutUi();
    }
  }

  async function handleRegisterSubmit(event) {
    event.preventDefault();
    if (isSubmitting) return;
    clearStatus();

    [registerUsername, registerEmail, registerPassword, registerConfirm].forEach(
      (el) => {
        el.dataset.touched = "true";
      }
    );

    const checks = [
      validateField(registerUsername, validators.registerUsername),
      validateField(registerEmail, validators.email),
      validateField(registerPassword, validators.registerPassword),
      validateField(registerConfirm, validators.registerConfirm),
      validateField(registerTerms, validators.terms, true),
    ];
    if (checks.some((valid) => !valid)) return;

    isSubmitting = true;
    setLoading(registerForm, true);

    try {
      await ensureDemoUserSeeded();
      await wait(550);

      const username = registerUsername.value.trim();
      const email = registerEmail.value.trim().toLowerCase();
      const users = readStorage(STORAGE_KEYS.demoUsers, []);

      const alreadyExists = users.some(
        (user) =>
          user.email.toLowerCase() === email ||
          user.username.toLowerCase() === username.toLowerCase()
      );

      if (alreadyExists) {
        showStatus(
          "Could not create account with those details. Please try a different username or email.",
          "error"
        );
        return;
      }

      const salt = generateSaltHex();
      const { algo, hash } = await derivePasswordHash(
        registerPassword.value,
        salt
      );

      users.push({ username, email, salt, hash, algo });
      writeStorage(STORAGE_KEYS.demoUsers, users);

      registerForm.reset();
      clearFormErrors(registerForm);
      clearSensitiveInputs();
      loginIdentifier.value = email;
      showStatus("Account created securely! You can now sign in.", "success");
      switchView("login", { preserveStatus: true });
    } finally {
      setLoading(registerForm, false);
      isSubmitting = false;
    }
  }

  async function handleForgotSubmit(event) {
    event.preventDefault();
    if (isSubmitting) return;
    clearStatus();

    forgotEmail.dataset.touched = "true";
    if (!validateField(forgotEmail, validators.email)) return;

    isSubmitting = true;
    setLoading(forgotForm, true);

    try {
      await wait(450);
      const email = forgotEmail.value.trim();
      forgotForm.reset();
      clearFormErrors(forgotForm);
      showStatus(
        `If an account exists for ${email}, a reset link has been sent (demo).`,
        "success"
      );
      switchView("login", { preserveStatus: true });
    } finally {
      setLoading(forgotForm, false);
      isSubmitting = false;
    }
  }

  function init() {
    initPasswordToggles();
    ensureDemoUserSeeded();

    document.querySelectorAll("[data-switch-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        clearFormErrors(loginForm);
        clearFormErrors(registerForm);
        clearFormErrors(forgotForm);
        clearSensitiveInputs();
        switchView(btn.dataset.switchView);
        updateLockoutUi();
      });
    });

    fillDemoBtn.addEventListener("click", () => {
      loginIdentifier.value = "demo@example.com";
      loginPassword.value = "Demo@1234";
      clearFormErrors(loginForm);
      clearStatus();
      loginPassword.focus();
    });

    bindLiveValidation(loginIdentifier, validators.loginIdentifier);
    bindLiveValidation(loginPassword, validators.loginPassword);
    bindLiveValidation(registerUsername, validators.registerUsername);
    bindLiveValidation(registerEmail, validators.email);
    bindLiveValidation(registerPassword, validators.registerPassword);
    bindLiveValidation(registerConfirm, validators.registerConfirm);
    bindLiveValidation(registerTerms, validators.terms, true);
    bindLiveValidation(forgotEmail, validators.email);

    bindCapsLockIndicator(loginPassword, loginCapsWarning);
    bindCapsLockIndicator(registerPassword, registerCapsWarning);

    registerPassword.addEventListener("input", () => {
      updateStrengthMeter(registerPassword.value);
      if (registerConfirm.dataset.touched === "true" || registerConfirm.value) {
        validateField(registerConfirm, validators.registerConfirm);
      }
    });

    loginForm.addEventListener("submit", handleLoginSubmit);
    registerForm.addEventListener("submit", handleRegisterSubmit);
    forgotForm.addEventListener("submit", handleForgotSubmit);

    logoutBtn.addEventListener("click", () => signOut());

    window.addEventListener("storage", (event) => {
      if (event.key === STORAGE_KEYS.demoSession && !event.newValue) {
        if (!views.session.hidden) {
          signOut({ message: "Signed out in another tab.", type: "success" });
        }
      }
    });

    const remembered = readStorage(STORAGE_KEYS.rememberedIdentifier, "");
    if (remembered) {
      loginIdentifier.value = remembered;
      rememberCheckbox.checked = true;
    }

    if (getLockoutRemainingMs() > 0) {
      startLockoutCountdown();
    }

    const activeSession = loadActiveSession();
    if (activeSession) {
      renderSession(activeSession);
    }
  }

  init();
})();
