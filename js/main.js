"use strict";

(() => {
  const STORAGE_KEYS = {
    rememberedIdentifier: "auth_remembered_identifier",
    logoutSync: "auth_logout_sync",
  };

  const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  const USERNAME_REGEX = /^[a-zA-Z0-9._-]{3,30}$/;

  const authShell = document.getElementById("auth-shell");
  const statusBanner = document.getElementById("form-status");
  const views = {
    login: document.getElementById("login-view"),
    mfa: document.getElementById("mfa-view"),
    mobileOtp: document.getElementById("mobile-otp-view"),
    register: document.getElementById("register-view"),
    forgot: document.getElementById("forgot-view"),
    reset: document.getElementById("reset-view"),
    session: document.getElementById("dashboard-view"),
  };

  const mobileOtpIssuer = document.getElementById("mobile-otp-issuer");
  const mobileOtpAccount = document.getElementById("mobile-otp-account");
  const mobileOtpRing = document.getElementById("mobile-otp-ring");
  const mobileOtpSeconds = document.getElementById("mobile-otp-seconds");
  const mobileOtpCode = document.getElementById("mobile-otp-code");
  const mobileOtpCopyBtn = document.getElementById("mobile-otp-copy");
  const mobileOtpCloseBtn = document.getElementById("mobile-otp-close");
  const userRoleBadge = document.getElementById("user-role-badge");

  const loginForm = document.getElementById("login-form");
  const mfaForm = document.getElementById("mfa-form");
  const registerForm = document.getElementById("register-form");
  const forgotForm = document.getElementById("forgot-form");
  const resetForm = document.getElementById("reset-form");

  const mfaCodeInput = document.getElementById("mfa-code");

  const loginIdentifier = document.getElementById("login-identifier");
  const loginPassword = document.getElementById("login-password");
  const loginCapsWarning = document.getElementById("login-caps-warning");
  const loginSubmitBtn = document.getElementById("login-submit-btn");
  const rememberCheckbox = document.getElementById("remember-me");
  const loginTerms = document.getElementById("login-terms");
  const demoBox = document.getElementById("demo-box");
  const fillDemoBtn = document.getElementById("fill-demo-btn");
  const legalDialog = document.getElementById("legal-dialog");
  const legalCloseBtn = document.getElementById("legal-close-btn");

  const registerUsername = document.getElementById("register-username");
  const registerEmail = document.getElementById("register-email");
  const registerPassword = document.getElementById("register-password");
  const registerCapsWarning = document.getElementById("register-caps-warning");
  const registerConfirm = document.getElementById("register-confirm");
  const registerTerms = document.getElementById("register-terms");

  const forgotEmail = document.getElementById("forgot-email");

  const resetPassword = document.getElementById("reset-password");
  const resetCapsWarning = document.getElementById("reset-caps-warning");
  const resetConfirm = document.getElementById("reset-confirm");

  const strengthMeter = document.getElementById("strength-meter");
  const strengthFill = document.getElementById("strength-fill");
  const strengthText = document.getElementById("password-strength-text");

  const sessionUserEl = document.getElementById("session-user");
  const sessionExpiryEl = document.getElementById("session-expiry");
  const logoutBtn = document.getElementById("logout-btn");

  const IDLE_LOGOUT_MS = 5 * 60 * 1000;
  let csrfToken = "";
  let pendingResetToken = "";
  let pendingMfaToken = "";
  let lockoutIntervalId = null;
  let lockoutUntilMs = 0;
  let sessionIntervalId = null;
  let lastActivityMs = Date.now();
  let mobileOtpIntervalId = null;
  let activeMobileSecret = "";
  let activeMobileCodeRaw = "";
  let isSubmitting = false;

  const MOBILE_RING_CIRCUMFERENCE = 2 * Math.PI * 34;

  function base32ToBytes(b32) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const cleaned = String(b32 || "")
      .toUpperCase()
      .replace(/=+$/g, "")
      .replace(/\s+/g, "");
    let bits = 0;
    let value = 0;
    const out = [];
    for (let i = 0; i < cleaned.length; i += 1) {
      const idx = alphabet.indexOf(cleaned[i]);
      if (idx === -1) return null;
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        out.push((value >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return new Uint8Array(out);
  }

  async function computeClientTotpCode(secretB32) {
    if (!window.crypto || !window.crypto.subtle) return "------";
    const keyBytes = base32ToBytes(secretB32);
    if (!keyBytes || !keyBytes.length) return "------";

    const counter = new Uint8Array(8);
    const step = Math.floor(Date.now() / 1000 / 30);
    new DataView(counter.buffer).setUint32(4, step, false);

    const cryptoKey = await window.crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "HMAC", hash: "SHA-1" },
      false,
      ["sign"]
    );
    const sig = new Uint8Array(
      await window.crypto.subtle.sign("HMAC", cryptoKey, counter)
    );
    const offset = sig[sig.length - 1] & 0x0f;
    const binary =
      ((sig[offset] & 0x7f) << 24) |
      ((sig[offset + 1] & 0xff) << 16) |
      ((sig[offset + 2] & 0xff) << 8) |
      (sig[offset + 3] & 0xff);
    return String(binary % 1000000).padStart(6, "0");
  }

  function stopMobileOtpLoop() {
    if (mobileOtpIntervalId) {
      window.clearInterval(mobileOtpIntervalId);
      mobileOtpIntervalId = null;
    }
    activeMobileSecret = "";
    activeMobileCodeRaw = "";
  }

  function startMobileOtpView(secret, accountLabel) {
    stopMobileOtpLoop();
    activeMobileSecret = secret;
    if (mobileOtpIssuer) mobileOtpIssuer.textContent = "FinTrack 2FA";
    if (mobileOtpAccount) {
      mobileOtpAccount.textContent = accountLabel
        ? `Account: ${accountLabel} · Enter this 6-digit code in Security Center.`
        : "Enter this 6-digit code to finish 2FA setup on your workspace.";
    }
    switchView("mobileOtp");

    const tick = async () => {
      if (!activeMobileSecret) return;
      const nowSec = Math.floor(Date.now() / 1000);
      const remaining = 30 - (nowSec % 30);
      if (mobileOtpSeconds) mobileOtpSeconds.textContent = `${remaining}s`;
      if (mobileOtpRing) {
        const dashOffset = MOBILE_RING_CIRCUMFERENCE * (1 - remaining / 30);
        mobileOtpRing.style.strokeDasharray = MOBILE_RING_CIRCUMFERENCE.toFixed(2);
        mobileOtpRing.style.strokeDashoffset = dashOffset.toFixed(2);
      }
      try {
        const code = await computeClientTotpCode(activeMobileSecret);
        activeMobileCodeRaw = code;
        if (mobileOtpCode) {
          mobileOtpCode.textContent =
            code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
        }
      } catch {
        if (mobileOtpCode) mobileOtpCode.textContent = "Error";
      }
    };

    tick();
    mobileOtpIntervalId = window.setInterval(tick, 1000);
  }

  function readStorage(key, fallback = "") {
    try {
      const value = window.localStorage.getItem(key);
      return value !== null ? value : fallback;
    } catch {
      return fallback;
    }
  }

  function writeStorage(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch {
      // Ignore storage quota or private-mode restrictions.
    }
  }

  function removeStorage(key) {
    try {
      window.localStorage.removeItem(key);
    } catch {
      // Ignore storage restrictions.
    }
  }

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
    resetCapsWarning.hidden = true;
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

    strongPassword(value) {
      if (!value) return "Please create a password.";
      if (value.length < 8) return "Password must be at least 8 characters.";
      if (!/[A-Z]/.test(value) || !/\d/.test(value)) {
        return "Include at least 1 uppercase letter and 1 number.";
      }
      return "";
    },

    confirmWith(primaryInput) {
      return (value) => {
        if (!value) return "Please confirm your password.";
        if (value !== primaryInput.value) return "Passwords do not match.";
        return "";
      };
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

    const isDashboard = targetView === "session";
    authShell.hidden = isDashboard;

    Object.entries(views).forEach(([name, section]) => {
      section.hidden = name !== targetView;
    });

    const titles = {
      login: "Sign In | Workspace OS",
      mfa: "Two-Factor Verification | Workspace OS",
      mobileOtp: "Live 2FA Code | Workspace OS",
      register: "Create Account | Workspace OS",
      forgot: "Reset Password | Workspace OS",
      reset: "Set New Password | Workspace OS",
      session: "FinTrack | Workspace OS",
    };
    document.title = titles[targetView];

    if (!isDashboard) {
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

  /** Call backend JSON API with HttpOnly cookies and CSRF header. */
  async function apiRequest(url, { method = "GET", body = null } = {}) {
    if (window.location.protocol === "file:") {
      throw new Error(
        "Backend API unavailable over file://. Start the server with: python app.py"
      );
    }

    const headers = {};
    if (body !== null) {
      headers["Content-Type"] = "application/json";
    }
    if (method !== "GET" && csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }

    const response = await window.fetch(url, {
      method,
      credentials: "same-origin",
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });

    const contentType = response.headers.get("content-type") || "";
    if (!contentType.includes("application/json")) {
      throw new Error(
        "Backend server not detected on this port. Run `python app.py` and open http://127.0.0.1:8000"
      );
    }

    const data = await response.json().catch(() => ({}));
    return { ok: response.ok, status: response.status, data };
  }

  function stopLockoutTimer() {
    if (lockoutIntervalId) {
      window.clearInterval(lockoutIntervalId);
      lockoutIntervalId = null;
    }
    lockoutUntilMs = 0;
    loginSubmitBtn.disabled = false;
  }

  function startLockoutCountdown(seconds) {
    stopLockoutTimer();
    lockoutUntilMs = Date.now() + seconds * 1000;

    const tick = () => {
      const remaining = Math.ceil((lockoutUntilMs - Date.now()) / 1000);
      if (remaining <= 0) {
        stopLockoutTimer();
        clearStatus();
        return;
      }
      loginSubmitBtn.disabled = true;
      showStatus(
        `Too many failed attempts. Try again in ${remaining}s.`,
        "error"
      );
    };

    tick();
    lockoutIntervalId = window.setInterval(tick, 1000);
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

  function renderSession(user, session) {
    stopSessionTimer();
    lastActivityMs = Date.now();
    sessionUserEl.textContent = `${user.username} (${user.email})`;
    if (userRoleBadge) {
      userRoleBadge.hidden = !user.isAdmin;
    }

    const refreshExpiry = () => {
      const remaining = session.expiresAt - Date.now();
      const idleElapsed = Date.now() - lastActivityMs;
      if (idleElapsed >= IDLE_LOGOUT_MS) {
        handleLogout({
          broadcast: true,
          reason: "Signed out automatically after 5 minutes of inactivity.",
        });
        return;
      }
      if (remaining <= 0) {
        stopSessionTimer();
        csrfToken = "";
        clearSensitiveInputs();
        window.dispatchEvent(new CustomEvent("auth:signedout"));
        showStatus(
          "Session expired after 5 minutes for your security. Please sign in again.",
          "error"
        );
        switchView("login", { preserveStatus: true });
        return;
      }
      const mode = session.remember ? "Persistent" : "5m Session";
      const displayMs = session.remember ? Math.min(remaining, IDLE_LOGOUT_MS - idleElapsed) : remaining;
      sessionExpiryEl.textContent = `${mode} · ${formatRemainingTime(displayMs)}`;
    };

    refreshExpiry();
    sessionIntervalId = window.setInterval(refreshExpiry, 1000);
    switchView("session", { preserveStatus: true });
    window.dispatchEvent(
      new CustomEvent("auth:authenticated", { detail: { user, session } })
    );
  }

  async function handleLoginSubmit(event) {
    event.preventDefault();
    if (isSubmitting || lockoutUntilMs > Date.now()) return;
    clearStatus();

    loginIdentifier.dataset.touched = "true";
    loginPassword.dataset.touched = "true";
    if (loginTerms) loginTerms.dataset.touched = "true";

    const isIdValid = validateField(loginIdentifier, validators.loginIdentifier);
    const isPwValid = validateField(loginPassword, validators.loginPassword);
    const isTermsValid = loginTerms ? validateField(loginTerms, validators.terms, true) : true;
    if (!isIdValid || !isPwValid || !isTermsValid) return;

    isSubmitting = true;
    setLoading(loginForm, true);

    try {
      const { ok, status, data } = await apiRequest("/api/auth/login", {
        method: "POST",
        body: {
          identifier: loginIdentifier.value.trim(),
          password: loginPassword.value,
          rememberMe: rememberCheckbox.checked,
          terms: loginTerms ? loginTerms.checked : true,
        },
      });

      if (!ok) {
        if (status === 429 && data.retryAfterSeconds) {
          startLockoutCountdown(Number(data.retryAfterSeconds));
        } else {
          showStatus(
            data.error || "Invalid username/email or password.",
            "error"
          );
        }
        loginPassword.value = "";
        loginPassword.focus();
        return;
      }

      stopLockoutTimer();

      if (data.mfaRequired && data.challengeToken) {
        pendingMfaToken = data.challengeToken;
        clearSensitiveInputs();
        mfaCodeInput.value = "";
        showStatus(
          data.message || "Enter your 6-digit authenticator code.",
          "success"
        );
        switchView("mfa", { preserveStatus: true });
        return;
      }

      csrfToken = data.csrfToken || "";

      if (rememberCheckbox.checked) {
        writeStorage(STORAGE_KEYS.rememberedIdentifier, loginIdentifier.value.trim());
      } else {
        removeStorage(STORAGE_KEYS.rememberedIdentifier);
      }

      clearSensitiveInputs();
      showStatus(data.message || "Login successful!", "success");
      renderSession(data.user, data.session);
    } catch (err) {
      showStatus(err.message || "Unable to reach authentication server.", "error");
    } finally {
      setLoading(loginForm, false);
      isSubmitting = false;
      if (lockoutUntilMs > Date.now()) {
        loginSubmitBtn.disabled = true;
      }
    }
  }

  async function handleMfaSubmit(event) {
    event.preventDefault();
    if (isSubmitting) return;
    clearStatus();

    const code = mfaCodeInput.value.trim();
    if (!code) {
      setFieldError(mfaCodeInput, "Enter your 6-digit or recovery code.");
      return;
    }
    setFieldError(mfaCodeInput, "");

    isSubmitting = true;
    setLoading(mfaForm, true);

    try {
      const { ok, data } = await apiRequest("/api/auth/verify-2fa", {
        method: "POST",
        body: { challengeToken: pendingMfaToken, code },
      });

      if (!ok) {
        showStatus(data.error || "Invalid verification code.", "error");
        mfaCodeInput.value = "";
        mfaCodeInput.focus();
        if (
          data.error &&
          (data.error.includes("expired") || data.error.includes("login again"))
        ) {
          pendingMfaToken = "";
          switchView("login", { preserveStatus: true });
        }
        return;
      }

      pendingMfaToken = "";
      mfaCodeInput.value = "";
      csrfToken = data.csrfToken || "";

      if (rememberCheckbox.checked) {
        writeStorage(STORAGE_KEYS.rememberedIdentifier, loginIdentifier.value.trim());
      } else {
        removeStorage(STORAGE_KEYS.rememberedIdentifier);
      }

      showStatus(data.message || "Login successful!", "success");
      renderSession(data.user, data.session);
    } catch (err) {
      showStatus(err.message || "Unable to verify 2FA code.", "error");
    } finally {
      setLoading(mfaForm, false);
      isSubmitting = false;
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
      validateField(registerPassword, validators.strongPassword),
      validateField(registerConfirm, validators.confirmWith(registerPassword)),
      validateField(registerTerms, validators.terms, true),
    ];
    if (checks.some((valid) => !valid)) return;

    isSubmitting = true;
    setLoading(registerForm, true);

    try {
      const { ok, data } = await apiRequest("/api/auth/register", {
        method: "POST",
        body: {
          username: registerUsername.value.trim(),
          email: registerEmail.value.trim(),
          password: registerPassword.value,
          terms: registerTerms.checked,
        },
      });

      if (!ok) {
        if (data.fields) {
          if (data.fields.username) setFieldError(registerUsername, data.fields.username);
          if (data.fields.email) setFieldError(registerEmail, data.fields.email);
          if (data.fields.password) setFieldError(registerPassword, data.fields.password);
          if (data.fields.terms) setFieldError(registerTerms, data.fields.terms);
        }
        showStatus(data.error || "Could not create account.", "error");
        return;
      }

      const createdEmail = registerEmail.value.trim().toLowerCase();
      registerForm.reset();
      clearFormErrors(registerForm);
      clearSensitiveInputs();
      writeStorage(STORAGE_KEYS.rememberedIdentifier, createdEmail);
      loginIdentifier.value = createdEmail;
      showStatus(
        data.message || "Account created securely! You can now sign in.",
        "success"
      );
      switchView("login", { preserveStatus: true });
    } catch (err) {
      showStatus(err.message || "Unable to reach authentication server.", "error");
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
      const { ok, data } = await apiRequest("/api/auth/forgot-password", {
        method: "POST",
        body: { email: forgotEmail.value.trim() },
      });

      if (!ok) {
        showStatus(data.error || "Unable to process reset request.", "error");
        return;
      }

      forgotForm.reset();
      clearFormErrors(forgotForm);
      showStatus(data.message, "success");
      switchView("login", { preserveStatus: true });
    } catch (err) {
      showStatus(err.message || "Unable to reach authentication server.", "error");
    } finally {
      setLoading(forgotForm, false);
      isSubmitting = false;
    }
  }

  async function handleResetSubmit(event) {
    event.preventDefault();
    if (isSubmitting) return;
    clearStatus();

    resetPassword.dataset.touched = "true";
    resetConfirm.dataset.touched = "true";

    const isPwValid = validateField(resetPassword, validators.strongPassword);
    const isConfirmValid = validateField(
      resetConfirm,
      validators.confirmWith(resetPassword)
    );
    if (!isPwValid || !isConfirmValid) return;

    isSubmitting = true;
    setLoading(resetForm, true);

    try {
      const { ok, data } = await apiRequest("/api/auth/reset-password", {
        method: "POST",
        body: {
          token: pendingResetToken,
          password: resetPassword.value,
        },
      });

      if (!ok) {
        showStatus(data.error || "Reset link is invalid or expired.", "error");
        return;
      }

      pendingResetToken = "";
      resetForm.reset();
      clearFormErrors(resetForm);
      clearSensitiveInputs();
      showStatus(data.message, "success");
      switchView("login", { preserveStatus: true });
    } catch (err) {
      showStatus(err.message || "Unable to reach authentication server.", "error");
    } finally {
      setLoading(resetForm, false);
      isSubmitting = false;
    }
  }

  async function handleLogout({ broadcast = true, reason = "" } = {}) {
    stopSessionTimer();
    try {
      await apiRequest("/api/auth/logout", { method: "POST", body: {} });
    } catch {
      // Clear local UI state even if server is offline.
    }
    csrfToken = "";
    clearSensitiveInputs();
    if (broadcast) {
      writeStorage(STORAGE_KEYS.logoutSync, String(Date.now()));
    }
    window.dispatchEvent(new CustomEvent("auth:signedout"));
    showStatus(reason || "You have been signed out.", reason ? "error" : "success");
    switchView("login", { preserveStatus: true });
  }

  async function restoreSessionOrResetView() {
    const params = new URLSearchParams(window.location.search);
    if (params.get("mode") === "mobile-otp" && window.location.hash) {
      const hashParams = new URLSearchParams(window.location.hash.slice(1));
      const qrSecret = (hashParams.get("s") || "").trim();
      const qrAccount = (hashParams.get("a") || "").trim();
      if (qrSecret) {
        window.history.replaceState({}, document.title, window.location.pathname);
        startMobileOtpView(qrSecret, qrAccount);
        return;
      }
    }

    const verifyToken = params.get("verify_token");
    if (verifyToken) {
      window.history.replaceState({}, document.title, window.location.pathname);
      try {
        const { ok, data } = await apiRequest("/api/auth/verify-email", {
          method: "POST",
          body: { token: verifyToken },
        });
        showStatus(
          data.message || data.error || "Email verification processed.",
          ok ? "success" : "error"
        );
      } catch (err) {
        showStatus(err.message || "Unable to verify email.", "error");
      }
    }

    const resetToken = params.get("reset_token");
    if (resetToken) {
      pendingResetToken = resetToken;
      window.history.replaceState({}, document.title, window.location.pathname);
      switchView("reset");
      return;
    }

    if (window.location.protocol === "file:") {
      showStatus(
        "Static preview mode: run `python app.py` and open http://127.0.0.1:8000 for backend auth.",
        "error"
      );
      return;
    }

    try {
      const cfgPromise = apiRequest("/api/auth/config").catch(() => ({ ok: false, data: {} }));
      const { ok, data } = await apiRequest("/api/auth/me");
      const cfgRes = await cfgPromise;
      if (demoBox) {
        demoBox.hidden = !(cfgRes.ok && cfgRes.data && cfgRes.data.demoEnabled);
      }
      if (ok && data.user && data.session) {
        csrfToken = data.csrfToken || "";
        renderSession(data.user, data.session);
      }
    } catch (err) {
      if (err && err.message && err.message.includes("Backend server not detected")) {
        showStatus(err.message, "error");
      }
    }
  }

  function init() {
    initPasswordToggles();

    document.querySelectorAll("[data-switch-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        clearFormErrors(loginForm);
        clearFormErrors(mfaForm);
        clearFormErrors(registerForm);
        clearFormErrors(forgotForm);
        clearFormErrors(resetForm);
        clearSensitiveInputs();
        if (btn.dataset.switchView === "login") {
          pendingMfaToken = "";
        }
        switchView(btn.dataset.switchView);
      });
    });

    fillDemoBtn.addEventListener("click", () => {
      loginIdentifier.value = "demo@example.com";
      loginPassword.value = "Demo@1234";
      if (loginTerms) loginTerms.checked = true;
      clearFormErrors(loginForm);
      clearStatus();
      loginPassword.focus();
    });

    bindLiveValidation(loginIdentifier, validators.loginIdentifier);
    bindLiveValidation(loginPassword, validators.loginPassword);
    if (loginTerms) {
      bindLiveValidation(loginTerms, validators.terms, true);
    }
    bindLiveValidation(registerUsername, validators.registerUsername);
    bindLiveValidation(registerEmail, validators.email);
    bindLiveValidation(registerPassword, validators.strongPassword);
    bindLiveValidation(
      registerConfirm,
      validators.confirmWith(registerPassword)
    );
    bindLiveValidation(registerTerms, validators.terms, true);
    bindLiveValidation(forgotEmail, validators.email);
    bindLiveValidation(resetPassword, validators.strongPassword);
    bindLiveValidation(resetConfirm, validators.confirmWith(resetPassword));

    bindCapsLockIndicator(loginPassword, loginCapsWarning);
    bindCapsLockIndicator(registerPassword, registerCapsWarning);
    bindCapsLockIndicator(resetPassword, resetCapsWarning);

    registerPassword.addEventListener("input", () => {
      updateStrengthMeter(registerPassword.value);
      if (registerConfirm.dataset.touched === "true" || registerConfirm.value) {
        validateField(registerConfirm, validators.confirmWith(registerPassword));
      }
    });

    resetPassword.addEventListener("input", () => {
      if (resetConfirm.dataset.touched === "true" || resetConfirm.value) {
        validateField(resetConfirm, validators.confirmWith(resetPassword));
      }
    });

    loginForm.addEventListener("submit", handleLoginSubmit);
    mfaForm.addEventListener("submit", handleMfaSubmit);
    registerForm.addEventListener("submit", handleRegisterSubmit);
    forgotForm.addEventListener("submit", handleForgotSubmit);
    resetForm.addEventListener("submit", handleResetSubmit);
    logoutBtn.addEventListener("click", () => handleLogout({ broadcast: true }));

    if (mobileOtpCopyBtn) {
      mobileOtpCopyBtn.addEventListener("click", async () => {
        if (!activeMobileCodeRaw || activeMobileCodeRaw.length !== 6) return;
        try {
          await navigator.clipboard.writeText(activeMobileCodeRaw);
          showStatus("6-digit OTP copied to clipboard.", "success");
        } catch {
          showStatus(`Current code: ${activeMobileCodeRaw}`, "success");
        }
      });
    }

    if (mobileOtpCloseBtn) {
      mobileOtpCloseBtn.addEventListener("click", () => {
        stopMobileOtpLoop();
        switchView("login");
      });
    }

    if (legalDialog) {
      const activateLegalTab = (panelKey) => {
        const key = panelKey || "terms";
        legalDialog.querySelectorAll(".legal-tab").forEach((tab) => {
          const active = tab.dataset.legalPanel === key;
          tab.classList.toggle("is-active", active);
          tab.setAttribute("aria-selected", String(active));
        });
        legalDialog.querySelectorAll(".legal-panel").forEach((panel) => {
          panel.hidden = panel.id !== `legal-panel-${key}`;
        });
      };

      document.querySelectorAll("[data-legal-tab]").forEach((btn) => {
        btn.addEventListener("click", () => {
          activateLegalTab(btn.dataset.legalTab);
          if (typeof legalDialog.showModal === "function") {
            legalDialog.showModal();
          } else {
            legalDialog.setAttribute("open", "");
          }
        });
      });

      legalDialog.querySelectorAll(".legal-tab").forEach((tab) => {
        tab.addEventListener("click", () => activateLegalTab(tab.dataset.legalPanel));
      });

      if (legalCloseBtn) {
        legalCloseBtn.addEventListener("click", () => {
          if (typeof legalDialog.close === "function") legalDialog.close();
        });
      }

      legalDialog.addEventListener("click", (event) => {
        if (event.target === legalDialog && typeof legalDialog.close === "function") {
          legalDialog.close();
        }
      });
    }

    ["pointerdown", "keydown", "touchstart", "scroll"].forEach((evtName) => {
      window.addEventListener(evtName, () => {
        if (!views.session.hidden) lastActivityMs = Date.now();
      }, { passive: true });
    });

    window.addEventListener("storage", (event) => {
      if (event.key === STORAGE_KEYS.logoutSync && !views.session.hidden) {
        handleLogout({ broadcast: false });
      }
    });

    const remembered = readStorage(STORAGE_KEYS.rememberedIdentifier, "");
    if (remembered) {
      loginIdentifier.value = remembered;
      rememberCheckbox.checked = true;
    }

    restoreSessionOrResetView();
  }

  window.AuthApi = {
    request: apiRequest,
    signOutLocal: (message) => {
      stopSessionTimer();
      csrfToken = "";
      clearSensitiveInputs();
      writeStorage(STORAGE_KEYS.logoutSync, String(Date.now()));
      window.dispatchEvent(new CustomEvent("auth:signedout"));
      showStatus(message || "You have been signed out.", "success");
      switchView("login", { preserveStatus: true });
    },
  };

  init();
})();
