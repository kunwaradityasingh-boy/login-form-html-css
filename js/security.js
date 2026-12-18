"use strict";

(() => {
  const dashStatus = document.getElementById("dash-status");
  const secScoreValue = document.getElementById("sec-score-value");
  const secScoreFill = document.getElementById("sec-score-fill");
  const emailVerifyPill = document.getElementById("email-verify-pill");
  const emailVerifyBtn = document.getElementById("email-verify-btn");
  const secInfraPills = document.getElementById("sec-infra-pills");
  const secDbBadge = document.getElementById("sec-db-badge");
  const secSmtpBadge = document.getElementById("sec-smtp-badge");
  const deleteAccountForm = document.getElementById("delete-account-form");
  const deleteAccountPassword = document.getElementById("delete-account-password");
  const adminConsoleCard = document.getElementById("admin-console-card");
  const adminGuardSummary = document.getElementById("admin-guard-summary");
  const adminDbWarning = document.getElementById("admin-db-warning");
  const adminUsersList = document.getElementById("admin-users-list");

  const totpStatusPill = document.getElementById("totp-status-pill");
  const totpSummary = document.getElementById("totp-summary");
  const totpSetupPanel = document.getElementById("totp-setup-panel");
  const totpStartBtn = document.getElementById("totp-start-btn");
  const totpSecretBox = document.getElementById("totp-secret-box");
  const totpQrWrap = document.getElementById("totp-qr-wrap");
  const totpQrModeMobile = document.getElementById("totp-qr-mode-mobile");
  const totpQrModeApp = document.getElementById("totp-qr-mode-app");
  const totpQrHint = document.getElementById("totp-qr-hint");
  const totpAdminDiagnostics = document.getElementById("totp-admin-diagnostics");
  const totpSecretCode = document.getElementById("totp-secret-code");
  const totpUriCode = document.getElementById("totp-uri-code");
  const totpEnableForm = document.getElementById("totp-enable-form");
  const totpEnableCode = document.getElementById("totp-enable-code");
  const totpEmailOtpBtn = document.getElementById("totp-email-otp-btn");

  const recoveryCodesBox = document.getElementById("recovery-codes-box");
  const recoveryCodesGrid = document.getElementById("recovery-codes-grid");

  const totpDisableForm = document.getElementById("totp-disable-form");
  const recoveryRemaining = document.getElementById("recovery-remaining");
  const totpDisablePassword = document.getElementById("totp-disable-password");
  const totpDisableCode = document.getElementById("totp-disable-code");

  const sessionsList = document.getElementById("sessions-list");
  const revokeOthersBtn = document.getElementById("revoke-others-btn");
  const revokeAllBtn = document.getElementById("revoke-all-btn");
  const auditList = document.getElementById("security-audit-list");

  const vaultForm = document.getElementById("vault-form");
  const vaultPassphrase = document.getElementById("vault-passphrase");
  const vaultTitle = document.getElementById("vault-title");
  const vaultSecret = document.getElementById("vault-secret");
  const vaultList = document.getElementById("vault-list");

  let cachedVaultNotes = [];
  let cachedSetupData = null;
  let activeQrMode = "mobile";
  let isCurrentAdmin = false;

  function showStatus(message, type = "success") {
    dashStatus.textContent = message;
    dashStatus.className = `status-banner is-${type}`;
    dashStatus.hidden = false;
  }

  function clearStatus() {
    dashStatus.textContent = "";
    dashStatus.className = "status-banner";
    dashStatus.hidden = true;
  }

  function createEmptyItem(text) {
    const li = document.createElement("li");
    const p = document.createElement("p");
    p.className = "empty-state";
    p.textContent = text;
    li.appendChild(p);
    return li;
  }

  function formatUnixDateTime(sec) {
    try {
      return new Date(sec * 1000).toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return "";
    }
  }

  // ---- Zero-Knowledge Client-Side AES-256-GCM (Web Crypto API) ----

  function bytesToBase64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return window.btoa(bin);
  }

  function base64ToBytes(b64) {
    const bin = window.atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  async function deriveAesKey(passphrase, saltBytes) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        "Web Crypto API requires http://127.0.0.1:8000 or HTTPS."
      );
    }
    const enc = new TextEncoder();
    const baseKey = await window.crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return window.crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations: 100000,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptSecret(passphrase, plaintext) {
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(passphrase, salt);
    const encoded = new TextEncoder().encode(plaintext);
    const cipherBuffer = await window.crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      encoded
    );
    return {
      ciphertextB64: bytesToBase64(new Uint8Array(cipherBuffer)),
      ivB64: bytesToBase64(iv),
      saltB64: bytesToBase64(salt),
    };
  }

  async function decryptSecret(passphrase, ciphertextB64, ivB64, saltB64) {
    const salt = base64ToBytes(saltB64);
    const iv = base64ToBytes(ivB64);
    const cipherBytes = base64ToBytes(ciphertextB64);
    const key = await deriveAesKey(passphrase, salt);
    const plainBuffer = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      cipherBytes
    );
    return new TextDecoder().decode(plainBuffer);
  }

  function renderPosture(score, totpEnabled, codesLeft) {
    secScoreValue.textContent = `${score} / 100`;
    secScoreFill.style.width = `${score}%`;
    secScoreFill.className = "budget-fill";
    if (score < 60) secScoreFill.classList.add("is-warn");

    totpStatusPill.className = "budget-pill";
    if (totpEnabled) {
      totpStatusPill.classList.add("is-ok");
      totpStatusPill.textContent = "Active";
      totpSummary.textContent =
        "Authenticator 2FA is protecting your account against password theft.";
      totpSetupPanel.hidden = true;
      totpDisableForm.hidden = false;
      recoveryRemaining.textContent = `Unused backup recovery codes remaining: ${codesLeft}`;
    } else {
      totpStatusPill.textContent = "Disabled";
      totpSummary.textContent =
        "Protect logins with RFC 6238 6-digit authenticator codes and anti-replay checks.";
      totpSetupPanel.hidden = false;
      totpDisableForm.hidden = true;
    }
  }

  function renderSessions(sessions) {
    sessionsList.replaceChildren();
    if (!sessions.length) {
      sessionsList.appendChild(createEmptyItem("No active sessions found."));
      return;
    }

    sessions.forEach((sess) => {
      const li = document.createElement("li");
      li.className = "pro-item";

      const top = document.createElement("div");
      top.className = "pro-item-top";

      const info = document.createElement("div");
      const title = document.createElement("p");
      title.className = "pro-item-title";
      title.textContent = sess.user_agent;

      const sub = document.createElement("p");
      sub.className = "pro-item-sub mono";
      sub.textContent = `IP: ${sess.ip_address} · Started ${formatUnixDateTime(sess.created_at)}`;

      info.append(title, sub);

      const actions = document.createElement("div");
      actions.className = "pro-item-actions";

      if (sess.is_current) {
        const badge = document.createElement("span");
        badge.className = "paid-badge";
        badge.textContent = "Current Device";
        actions.appendChild(badge);
      } else {
        const revokeBtn = document.createElement("button");
        revokeBtn.type = "button";
        revokeBtn.className = "tx-delete-btn session-revoke-btn";
        revokeBtn.dataset.sessionId = sess.session_id;
        revokeBtn.textContent = "Revoke";
        actions.appendChild(revokeBtn);
      }

      top.append(info, actions);
      li.appendChild(top);
      sessionsList.appendChild(li);
    });
  }

  function renderAuditLogs(logs) {
    auditList.replaceChildren();
    if (!logs.length) {
      auditList.appendChild(createEmptyItem("No security events logged yet."));
      return;
    }

    logs.forEach((entry) => {
      const li = document.createElement("li");
      li.className = "activity-item";

      const left = document.createElement("span");
      left.textContent = `${entry.event_type}: ${entry.details} (${entry.ip_address || "local"})`;

      const right = document.createElement("span");
      right.className = "activity-time";
      right.textContent = formatUnixDateTime(entry.created_at);

      li.append(left, right);
      auditList.appendChild(li);
    });
  }

  function renderVaultNotes(notes) {
    cachedVaultNotes = notes;
    vaultList.replaceChildren();
    if (!notes.length) {
      vaultList.appendChild(
        createEmptyItem("No encrypted notes yet. Enter a passphrase above to store one.")
      );
      return;
    }

    notes.forEach((note) => {
      const li = document.createElement("li");
      li.className = "pro-item";

      const top = document.createElement("div");
      top.className = "pro-item-top";

      const info = document.createElement("div");
      const title = document.createElement("p");
      title.className = "pro-item-title";
      title.textContent = note.title;

      const sub = document.createElement("p");
      sub.className = "pro-item-sub";
      sub.textContent = `AES-256-GCM · Saved ${formatUnixDateTime(note.created_at)}`;

      info.append(title, sub);

      const actions = document.createElement("div");
      actions.className = "pro-item-actions";

      const decBtn = document.createElement("button");
      decBtn.type = "button";
      decBtn.className = "pro-action-btn vault-decrypt-btn";
      decBtn.dataset.noteId = String(note.id);
      decBtn.textContent = "Decrypt";

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "tx-delete-btn vault-del-btn";
      delBtn.dataset.noteId = String(note.id);
      delBtn.textContent = "Delete";

      actions.append(decBtn, delBtn);
      top.append(info, actions);
      li.appendChild(top);

      const plainBox = document.createElement("p");
      plainBox.className = "vault-plaintext mono";
      plainBox.id = `vault-plain-${note.id}`;
      plainBox.hidden = true;
      li.appendChild(plainBox);

      vaultList.appendChild(li);
    });
  }

  function renderAdminUsers(adminData) {
    if (!adminUsersList) return;
    adminUsersList.replaceChildren();
    const users = adminData.users || [];
    if (!users.length) {
      adminUsersList.appendChild(createEmptyItem("No accounts registered yet."));
      return;
    }

    users.forEach((u) => {
      const li = document.createElement("li");
      li.className = "pro-item";

      const top = document.createElement("div");
      top.className = "pro-item-top";

      const info = document.createElement("div");
      const title = document.createElement("p");
      title.className = "pro-item-title";
      title.textContent = `${u.username} (${u.email})`;

      const sub = document.createElement("p");
      sub.className = "pro-item-sub mono";
      sub.textContent = `Role: ${u.role} · ${u.email_verified ? "Verified" : "Unverified"}`;

      info.append(title, sub);

      const actions = document.createElement("div");
      actions.className = "pro-item-actions";

      const roleBtn = document.createElement("button");
      roleBtn.type = "button";
      roleBtn.className = "pro-action-btn admin-role-btn";
      roleBtn.dataset.userId = String(u.id);
      const nextRole = u.role === "admin" ? "user" : "admin";
      roleBtn.dataset.nextRole = nextRole;
      roleBtn.textContent = nextRole === "admin" ? "Make Admin" : "Set User";
      actions.appendChild(roleBtn);

      top.append(info, actions);
      li.appendChild(top);
      adminUsersList.appendChild(li);
    });
  }

  async function loadAdminUsers() {
    if (!window.AuthApi || !isCurrentAdmin) return;
    const { ok, data } = await window.AuthApi.request("/api/admin/users");
    if (ok) {
      renderAdminUsers(data);
    }
  }

  async function loadSecurityOverview() {
    if (!window.AuthApi) return;
    const { ok, data } = await window.AuthApi.request("/api/security/overview");
    if (!ok) {
      showStatus(data.error || "Unable to load security overview.", "error");
      return;
    }

    renderPosture(
      data.security_score || 45,
      Boolean(data.totp_enabled),
      data.recovery_codes_remaining || 0
    );
    isCurrentAdmin = Boolean(data.is_admin);
    if (totpAdminDiagnostics) {
      totpAdminDiagnostics.hidden = !isCurrentAdmin;
    }
    if (emailVerifyPill && emailVerifyBtn) {
      const verified = Boolean(data.email_verified);
      emailVerifyPill.className = verified ? "budget-pill is-ok" : "budget-pill is-warn";
      emailVerifyPill.textContent = verified ? "Email Verified" : "Email Unverified";
      emailVerifyBtn.hidden = verified;
    }
    if (secInfraPills) {
      secInfraPills.hidden = !isCurrentAdmin;
      if (isCurrentAdmin) {
        if (secDbBadge) {
          const dbLabel = data.is_ephemeral_db ? "DB: ephemeral-sqlite" : `DB: ${data.db_backend || "sqlite"}`;
          secDbBadge.textContent = dbLabel;
        }
        if (secSmtpBadge) {
          secSmtpBadge.textContent = data.smtp_configured ? "SMTP: ready" : "SMTP: off";
        }
      }
    }
    renderSessions(data.sessions || []);
    renderAuditLogs(data.audit_logs || []);
    renderVaultNotes(data.vault_notes || []);

    if (adminConsoleCard) {
      adminConsoleCard.hidden = !isCurrentAdmin;
    }
    if (adminDbWarning) {
      adminDbWarning.hidden = !(isCurrentAdmin && data.is_ephemeral_db);
    }
    if (isCurrentAdmin) {
      if (adminGuardSummary && data.rate_limiting) {
        const rl = data.rate_limiting;
        const mins = Math.max(1, Math.round((data.session_ttl_seconds || 300) / 60));
        adminGuardSummary.textContent = `Auto-Logout: ${mins} min · Rate Limit: ${rl.global_per_min}/m global, ${rl.strict_per_min}/m strict · Lockout: ${rl.login_lockout_attempts} failed tries`;
      }
      await loadAdminUsers();
    } else if (adminUsersList) {
      adminUsersList.replaceChildren();
    }
  }

  function renderQrSvg(matrix) {
    if (!totpQrWrap) return;
    totpQrWrap.replaceChildren();
    if (!Array.isArray(matrix) || !matrix.length) return;

    const svgNs = "http://www.w3.org/2000/svg";
    const quiet = 4;
    const size = matrix.length + quiet * 2;
    const svg = document.createElementNS(svgNs, "svg");
    svg.setAttribute("viewBox", `0 0 ${size} ${size}`);
    svg.setAttribute("width", "180");
    svg.setAttribute("height", "180");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Authenticator 2FA QR Code");

    const bg = document.createElementNS(svgNs, "rect");
    bg.setAttribute("x", "0");
    bg.setAttribute("y", "0");
    bg.setAttribute("width", String(size));
    bg.setAttribute("height", String(size));
    bg.setAttribute("fill", "#ffffff");
    svg.appendChild(bg);

    const segments = [];
    for (let r = 0; r < matrix.length; r += 1) {
      const row = matrix[r];
      for (let c = 0; c < row.length; c += 1) {
        if (row[c]) {
          segments.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
        }
      }
    }

    if (segments.length) {
      const path = document.createElementNS(svgNs, "path");
      path.setAttribute("d", segments.join(""));
      path.setAttribute("fill", "#000000");
      svg.appendChild(path);
    }

    totpQrWrap.appendChild(svg);
  }

  function applyQrDisplayMode(mode) {
    activeQrMode = mode === "app" ? "app" : "mobile";
    const isMobile = activeQrMode === "mobile";

    if (totpQrModeMobile) {
      totpQrModeMobile.classList.toggle("is-active", isMobile);
      totpQrModeMobile.setAttribute("aria-pressed", String(isMobile));
    }
    if (totpQrModeApp) {
      totpQrModeApp.classList.toggle("is-active", !isMobile);
      totpQrModeApp.setAttribute("aria-pressed", String(!isMobile));
    }
    if (totpQrHint) {
      totpQrHint.textContent = isMobile
        ? "Scan with your phone camera or Lens — opens a live 6-digit OTP code on your mobile."
        : "Scan inside Google Authenticator, Microsoft Authenticator, or Authy.";
    }
    if (cachedSetupData) {
      const matrix =
        isMobile && cachedSetupData.mobileQrMatrix
          ? cachedSetupData.mobileQrMatrix
          : cachedSetupData.qrMatrix;
      renderQrSvg(matrix);
    }
  }

  async function handleStartTotp() {
    clearStatus();
    const { ok, data } = await window.AuthApi.request("/api/security/totp/setup", {
      method: "POST",
      body: {},
    });
    if (!ok) {
      showStatus(data.error || "Unable to start 2FA setup.", "error");
      return;
    }

    cachedSetupData = data;
    isCurrentAdmin = Boolean(data.isAdmin);
    applyQrDisplayMode("mobile");

    if (totpAdminDiagnostics) {
      totpAdminDiagnostics.hidden = !isCurrentAdmin;
    }
    if (isCurrentAdmin) {
      totpSecretCode.textContent = data.secret || "";
      totpUriCode.textContent = data.otpauthUri || "";
    } else {
      totpSecretCode.textContent = "";
      totpUriCode.textContent = "";
    }

    totpSecretBox.hidden = false;
    totpEnableCode.value = "";
    totpEnableCode.focus();
    showStatus(data.message, "success");
  }

  async function handleSendEmailOtp() {
    clearStatus();
    const { ok, data } = await window.AuthApi.request("/api/security/totp/email-otp", {
      method: "POST",
      body: {},
    });
    if (!ok) {
      showStatus(data.error || "Unable to send email OTP.", "error");
      return;
    }
    showStatus(data.message, "success");
  }

  async function handleEnableTotp(event) {
    event.preventDefault();
    clearStatus();
    const code = totpEnableCode.value.trim();
    const { ok, data } = await window.AuthApi.request("/api/security/totp/enable", {
      method: "POST",
      body: { code },
    });
    if (!ok) {
      showStatus(data.error || "Failed to enable 2FA.", "error");
      return;
    }

    totpSecretBox.hidden = true;
    if (totpQrWrap) totpQrWrap.replaceChildren();
    totpEnableForm.reset();
    recoveryCodesGrid.replaceChildren();
    (data.recoveryCodes || []).forEach((rc) => {
      const chip = document.createElement("span");
      chip.className = "recovery-chip";
      chip.textContent = rc;
      recoveryCodesGrid.appendChild(chip);
    });
    recoveryCodesBox.hidden = false;

    showStatus(data.message, "success");
    await loadSecurityOverview();
  }

  async function handleDisableTotp(event) {
    event.preventDefault();
    clearStatus();
    const { ok, data } = await window.AuthApi.request("/api/security/totp/disable", {
      method: "POST",
      body: {
        password: totpDisablePassword.value,
        code: totpDisableCode.value.trim(),
      },
    });
    if (!ok) {
      showStatus(data.error || "Unable to disable 2FA.", "error");
      return;
    }

    totpDisableForm.reset();
    recoveryCodesBox.hidden = true;
    showStatus(data.message, "success");
    await loadSecurityOverview();
  }

  async function handleVaultSubmit(event) {
    event.preventDefault();
    clearStatus();

    const passphrase = vaultPassphrase.value;
    const title = vaultTitle.value.trim();
    const secret = vaultSecret.value;

    if (!passphrase || passphrase.length < 4) {
      showStatus("Enter a Vault Passphrase (at least 4 characters).", "error");
      vaultPassphrase.focus();
      return;
    }
    if (!title || !secret) {
      showStatus("Enter both a Note Title and Secret Content.", "error");
      return;
    }

    try {
      const encrypted = await encryptSecret(passphrase, secret);
      const { ok, data } = await window.AuthApi.request("/api/security/vault", {
        method: "POST",
        body: {
          title,
          ciphertextB64: encrypted.ciphertextB64,
          ivB64: encrypted.ivB64,
          saltB64: encrypted.saltB64,
        },
      });
      if (!ok) {
        showStatus(data.error || "Unable to save encrypted note.", "error");
        return;
      }

      vaultTitle.value = "";
      vaultSecret.value = "";
      showStatus(data.message, "success");
      await loadSecurityOverview();
    } catch (err) {
      showStatus(err.message || "Client encryption failed.", "error");
    }
  }

  async function handleDecryptClick(noteId, buttonEl) {
    clearStatus();
    const plainBox = document.getElementById(`vault-plain-${noteId}`);
    if (!plainBox) return;

    if (!plainBox.hidden) {
      plainBox.textContent = "";
      plainBox.hidden = true;
      buttonEl.textContent = "Decrypt";
      return;
    }

    const passphrase = vaultPassphrase.value;
    if (!passphrase) {
      showStatus("Enter your Vault Passphrase first to decrypt.", "error");
      vaultPassphrase.focus();
      return;
    }

    const note = cachedVaultNotes.find((n) => String(n.id) === String(noteId));
    if (!note) return;

    try {
      const plaintext = await decryptSecret(
        passphrase,
        note.ciphertext_b64,
        note.iv_b64,
        note.salt_b64
      );
      plainBox.textContent = plaintext;
      plainBox.hidden = false;
      buttonEl.textContent = "Lock";
    } catch {
      showStatus("Wrong Vault Passphrase — decryption failed.", "error");
    }
  }

  function init() {
    totpStartBtn.addEventListener("click", handleStartTotp);
    if (totpQrModeMobile) {
      totpQrModeMobile.addEventListener("click", () => applyQrDisplayMode("mobile"));
    }
    if (totpQrModeApp) {
      totpQrModeApp.addEventListener("click", () => applyQrDisplayMode("app"));
    }
    if (totpEmailOtpBtn) {
      totpEmailOtpBtn.addEventListener("click", handleSendEmailOtp);
    }
    totpEnableForm.addEventListener("submit", handleEnableTotp);
    totpDisableForm.addEventListener("submit", handleDisableTotp);
    vaultForm.addEventListener("submit", handleVaultSubmit);

    if (emailVerifyBtn) {
      emailVerifyBtn.addEventListener("click", async () => {
        clearStatus();
        const { ok, data } = await window.AuthApi.request(
          "/api/auth/resend-verification",
          { method: "POST", body: {} }
        );
        if (!ok) {
          showStatus(data.error || "Unable to send verification email.", "error");
          return;
        }
        showStatus(data.message, "success");
      });
    }

    if (deleteAccountForm && deleteAccountPassword) {
      deleteAccountForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        clearStatus();
        const password = deleteAccountPassword.value;
        if (!password) {
          showStatus("Enter your current password to delete your account.", "error");
          deleteAccountPassword.focus();
          return;
        }
        const { ok, data } = await window.AuthApi.request("/api/auth/delete-account", {
          method: "POST",
          body: { password },
        });
        if (!ok) {
          showStatus(data.error || "Unable to delete account.", "error");
          return;
        }
        deleteAccountPassword.value = "";
        if (window.AuthApi && typeof window.AuthApi.signOutLocal === "function") {
          window.AuthApi.signOutLocal(data.message);
        }
      });
    }

    revokeOthersBtn.addEventListener("click", async () => {
      clearStatus();
      const { ok, data } = await window.AuthApi.request(
        "/api/security/sessions/revoke-others",
        { method: "POST", body: {} }
      );
      if (!ok) {
        showStatus(data.error || "Unable to revoke other sessions.", "error");
        return;
      }
      showStatus(data.message, "success");
      await loadSecurityOverview();
    });

    if (revokeAllBtn) {
      revokeAllBtn.addEventListener("click", async () => {
        clearStatus();
        const { ok, data } = await window.AuthApi.request(
          "/api/security/sessions/revoke-all",
          { method: "POST", body: {} }
        );
        if (!ok) {
          showStatus(data.error || "Unable to sign out all devices.", "error");
          return;
        }
        if (window.AuthApi && typeof window.AuthApi.signOutLocal === "function") {
          window.AuthApi.signOutLocal(data.message);
        }
      });
    }

    sessionsList.addEventListener("click", async (event) => {
      const btn = event.target.closest(".session-revoke-btn");
      if (!btn || !btn.dataset.sessionId) return;
      clearStatus();
      const { ok, data } = await window.AuthApi.request(
        `/api/security/sessions/${encodeURIComponent(btn.dataset.sessionId)}`,
        { method: "DELETE" }
      );
      if (!ok) {
        showStatus(data.error || "Unable to revoke session.", "error");
        return;
      }
      showStatus(data.message, "success");
      await loadSecurityOverview();
    });

    vaultList.addEventListener("click", async (event) => {
      const decBtn = event.target.closest(".vault-decrypt-btn");
      if (decBtn && decBtn.dataset.noteId) {
        await handleDecryptClick(decBtn.dataset.noteId, decBtn);
        return;
      }
      const delBtn = event.target.closest(".vault-del-btn");
      if (delBtn && delBtn.dataset.noteId) {
        clearStatus();
        const { ok, data } = await window.AuthApi.request(
          `/api/security/vault/${encodeURIComponent(delBtn.dataset.noteId)}`,
          { method: "DELETE" }
        );
        if (!ok) {
          showStatus(data.error || "Unable to delete note.", "error");
          return;
        }
        showStatus(data.message, "success");
        await loadSecurityOverview();
      }
    });

    if (adminUsersList) {
      adminUsersList.addEventListener("click", async (event) => {
        const btn = event.target.closest(".admin-role-btn");
        if (!btn || !btn.dataset.userId) return;
        clearStatus();
        const { ok, data } = await window.AuthApi.request(
          `/api/admin/users/${encodeURIComponent(btn.dataset.userId)}/role`,
          { method: "PATCH", body: { role: btn.dataset.nextRole } }
        );
        if (!ok) {
          showStatus(data.error || "Unable to update role.", "error");
          return;
        }
        showStatus(data.message, "success");
        await loadAdminUsers();
      });
    }

    window.addEventListener("workspace:changed", (event) => {
      if (event.detail && event.detail.workspace === "security") {
        loadSecurityOverview();
      }
    });

    window.addEventListener("auth:signedout", () => {
      cachedSetupData = null;
      isCurrentAdmin = false;
      if (totpAdminDiagnostics) totpAdminDiagnostics.hidden = true;
      if (secInfraPills) secInfraPills.hidden = true;
      if (adminConsoleCard) adminConsoleCard.hidden = true;
      if (adminUsersList) adminUsersList.replaceChildren();
      if (deleteAccountPassword) deleteAccountPassword.value = "";
      vaultPassphrase.value = "";
      vaultTitle.value = "";
      vaultSecret.value = "";
      totpSecretBox.hidden = true;
      if (totpQrWrap) totpQrWrap.replaceChildren();
      recoveryCodesBox.hidden = true;
      sessionsList.replaceChildren();
      auditList.replaceChildren();
      vaultList.replaceChildren();
    });
  }

  init();
})();
