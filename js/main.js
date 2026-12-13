"use strict";

(() => {
  const STORAGE_KEYS = {
    rememberedIdentifier: "auth_remembered_identifier",
    demoUsers: "auth_demo_users",
    demoSession: "auth_demo_session",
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
  const rememberCheckbox = document.getElementById("remember-me");

  const registerUsername = document.getElementById("register-username");
  const registerEmail = document.getElementById("register-email");
  const registerPassword = document.getElementById("register-password");
  const registerConfirm = document.getElementById("register-confirm");
  const registerTerms = document.getElementById("register-terms");

  const forgotEmail = document.getElementById("forgot-email");

  const strengthMeter = document.getElementById("strength-meter");
  const strengthFill = document.getElementById("strength-fill");
  const strengthText = document.getElementById("password-strength-text");

  const sessionUserEl = document.getElementById("session-user");
  const logoutBtn = document.getElementById("logout-btn");

  /** Safely read JSON from localStorage with fallback. */
  function readStorage(key, fallback = null) {
    try {
      const raw = window.localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  /** Safely write JSON to localStorage. */
  function writeStorage(key, value) {
    try {
      window.localStorage.setItem(key, JSON.stringify(value));
    } catch {
      // Ignore storage quota or private-mode restrictions.
    }
  }

  /** Safely remove a key from localStorage. */
  function removeStorage(key) {
    try {
      window.localStorage.removeItem(key);
    } catch {
      // Ignore storage restrictions.
    }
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

  /** Display or clear an inline validation error for a form control. */
  function setFieldError(input, message) {
    const errorEl = document.getElementById(`${input.id}-error`);
    const group = input.closest(".field-group, .terms-row");

    if (errorEl) {
      errorEl.textContent = message;
    }
    if (group) {
      group.classList.toggle("is-invalid", Boolean(message));
    }
    input.setAttribute("aria-invalid", message ? "true" : "false");
  }

  function clearFormErrors(form) {
    const inputs = form.querySelectorAll("input");
    inputs.forEach((input) => setFieldError(input, ""));
  }

  /** Toggle loading state on a form's submit button. */
  function setLoading(form, isLoading) {
    const btn = form.querySelector('button[type="submit"]');
    if (!btn) return;
    btn.disabled = isLoading;
    btn.classList.toggle("is-loading", isLoading);
  }

  /** Evaluate password strength for the registration strength meter. */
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

  /** Field validators returning an error string, or "" when valid. */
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

  /** Attach blur + post-touch live validation to a field. */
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

  /** Switch visible auth view and update document title. */
  function switchView(targetView, { preserveStatus = false } = {}) {
    if (!views[targetView]) return;

    if (!preserveStatus) {
      clearStatus();
    }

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

    const firstInput = views[targetView].querySelector("input");
    if (firstInput) {
      firstInput.focus();
    }
  }

  /** Toggle password visibility for eye icon buttons. */
  function initPasswordToggles() {
    document.querySelectorAll(".toggle-password").forEach((button) => {
      button.addEventListener("click", () => {
        const target = document.getElementById(button.dataset.target);
        if (!target) return;

        const isHidden = target.type === "password";
        target.type = isHidden ? "text" : "password";
        button.setAttribute("aria-pressed", String(isHidden));
        button.setAttribute(
          "aria-label",
          isHidden ? "Hide password" : "Show password"
        );

        const icon = button.querySelector("i");
        if (icon) {
          icon.classList.toggle("bx-show", !isHidden);
          icon.classList.toggle("bx-hide", isHidden);
        }
      });
    });
  }

  /** Simulate network latency for realistic async button feedback. */
  function wait(ms) {
    return new Promise((resolve) => window.setTimeout(resolve, ms));
  }

  function renderSession(session) {
    sessionUserEl.textContent = `Signed in as ${session.displayName}`;
    switchView("session", { preserveStatus: true });
  }

  async function handleLoginSubmit(event) {
    event.preventDefault();
    clearStatus();

    loginIdentifier.dataset.touched = "true";
    loginPassword.dataset.touched = "true";

    const isIdValid = validateField(loginIdentifier, validators.loginIdentifier);
    const isPwValid = validateField(loginPassword, validators.loginPassword);
    if (!isIdValid || !isPwValid) return;

    setLoading(loginForm, true);
    await wait(550);
    setLoading(loginForm, false);

    const identifier = loginIdentifier.value.trim();
    const normalized = identifier.toLowerCase();
    const demoUsers = readStorage(STORAGE_KEYS.demoUsers, []);
    const matchedUser = demoUsers.find(
      (user) =>
        user.username.toLowerCase() === normalized ||
        user.email.toLowerCase() === normalized
    );

    if (matchedUser && matchedUser.password !== loginPassword.value) {
      showStatus("Incorrect password for this demo account.", "error");
      setFieldError(loginPassword, "Incorrect password.");
      loginPassword.focus();
      return;
    }

    if (rememberCheckbox.checked) {
      writeStorage(STORAGE_KEYS.rememberedIdentifier, identifier);
    } else {
      removeStorage(STORAGE_KEYS.rememberedIdentifier);
    }

    const displayName = matchedUser
      ? `${matchedUser.username} (${matchedUser.email})`
      : identifier;
    const session = { displayName, signedInAt: Date.now() };
    writeStorage(STORAGE_KEYS.demoSession, session);

    loginPassword.value = "";
    showStatus("Login successful!", "success");
    renderSession(session);
  }

  async function handleRegisterSubmit(event) {
    event.preventDefault();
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

    setLoading(registerForm, true);
    await wait(650);
    setLoading(registerForm, false);

    const username = registerUsername.value.trim();
    const email = registerEmail.value.trim().toLowerCase();
    const demoUsers = readStorage(STORAGE_KEYS.demoUsers, []);

    const alreadyExists = demoUsers.some(
      (user) =>
        user.email.toLowerCase() === email ||
        user.username.toLowerCase() === username.toLowerCase()
    );

    if (alreadyExists) {
      showStatus(
        "An account with that username or email already exists.",
        "error"
      );
      return;
    }

    // Demo-only local storage persistence; never store passwords in browser storage in production.
    demoUsers.push({
      username,
      email,
      password: registerPassword.value,
    });
    writeStorage(STORAGE_KEYS.demoUsers, demoUsers);

    registerForm.reset();
    clearFormErrors(registerForm);
    updateStrengthMeter("");
    loginIdentifier.value = email;
    showStatus("Account created! You can now sign in.", "success");
    switchView("login", { preserveStatus: true });
  }

  async function handleForgotSubmit(event) {
    event.preventDefault();
    clearStatus();

    forgotEmail.dataset.touched = "true";
    if (!validateField(forgotEmail, validators.email)) return;

    setLoading(forgotForm, true);
    await wait(550);
    setLoading(forgotForm, false);

    const email = forgotEmail.value.trim();
    forgotForm.reset();
    clearFormErrors(forgotForm);
    showStatus(
      `If an account exists for ${email}, a reset link has been sent (demo).`,
      "success"
    );
    switchView("login", { preserveStatus: true });
  }

  function init() {
    initPasswordToggles();

    document.querySelectorAll("[data-switch-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        clearFormErrors(loginForm);
        clearFormErrors(registerForm);
        clearFormErrors(forgotForm);
        switchView(btn.dataset.switchView);
      });
    });

    bindLiveValidation(loginIdentifier, validators.loginIdentifier);
    bindLiveValidation(loginPassword, validators.loginPassword);

    bindLiveValidation(registerUsername, validators.registerUsername);
    bindLiveValidation(registerEmail, validators.email);
    bindLiveValidation(registerPassword, validators.registerPassword);
    bindLiveValidation(registerConfirm, validators.registerConfirm);
    bindLiveValidation(registerTerms, validators.terms, true);
    bindLiveValidation(forgotEmail, validators.email);

    registerPassword.addEventListener("input", () => {
      updateStrengthMeter(registerPassword.value);
      if (registerConfirm.dataset.touched === "true" || registerConfirm.value) {
        validateField(registerConfirm, validators.registerConfirm);
      }
    });

    loginForm.addEventListener("submit", handleLoginSubmit);
    registerForm.addEventListener("submit", handleRegisterSubmit);
    forgotForm.addEventListener("submit", handleForgotSubmit);

    logoutBtn.addEventListener("click", () => {
      removeStorage(STORAGE_KEYS.demoSession);
      showStatus("You have been signed out.", "success");
      switchView("login", { preserveStatus: true });
    });

    const remembered = readStorage(STORAGE_KEYS.rememberedIdentifier, "");
    if (remembered) {
      loginIdentifier.value = remembered;
      rememberCheckbox.checked = true;
    }

    const activeSession = readStorage(STORAGE_KEYS.demoSession, null);
    if (activeSession && activeSession.displayName) {
      renderSession(activeSession);
    }
  }

  init();
})();
