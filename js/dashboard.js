"use strict";

(() => {
  const dashStatus = document.getElementById("dash-status");
  const monthInput = document.getElementById("dash-month");
  const exportCsvBtn = document.getElementById("export-csv-btn");

  const kpiIncome = document.getElementById("kpi-income");
  const kpiExpense = document.getElementById("kpi-expense");
  const kpiBalance = document.getElementById("kpi-balance");

  const budgetPill = document.getElementById("budget-pill");
  const budgetStats = document.getElementById("budget-stats");
  const budgetFill = document.getElementById("budget-progress-fill");
  const budgetForm = document.getElementById("budget-form");
  const budgetLimitInput = document.getElementById("budget-limit-input");

  const txForm = document.getElementById("tx-form");
  const txTypeInput = document.getElementById("tx-type");
  const txAmountInput = document.getElementById("tx-amount");
  const txCategoryInput = document.getElementById("tx-category");
  const txDateInput = document.getElementById("tx-date");
  const txDescriptionInput = document.getElementById("tx-description");

  const categoryChart = document.getElementById("category-chart");
  const txCount = document.getElementById("tx-count");
  const txList = document.getElementById("tx-list");

  const filterSearch = document.getElementById("filter-search");
  const filterType = document.getElementById("filter-type");
  const filterCategory = document.getElementById("filter-category");

  const inrFormatter = new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });

  let searchDebounceId = null;

  function todayIsoDate() {
    const now = new Date();
    const y = now.getFullYear();
    const m = String(now.getMonth() + 1).padStart(2, "0");
    const d = String(now.getDate()).padStart(2, "0");
    return `${y}-${m}-${d}`;
  }

  function currentIsoMonth() {
    return todayIsoDate().slice(0, 7);
  }

  function formatPaise(paise) {
    return inrFormatter.format((Number(paise) || 0) / 100);
  }

  function showDashStatus(message, type = "success") {
    dashStatus.textContent = message;
    dashStatus.className = `status-banner is-${type}`;
    dashStatus.hidden = false;
  }

  function clearDashStatus() {
    dashStatus.textContent = "";
    dashStatus.className = "status-banner";
    dashStatus.hidden = true;
  }

  function createEmptyMessage(text) {
    const el = document.createElement("p");
    el.className = "empty-state";
    el.textContent = text;
    return el;
  }

  function renderBudget(expensePaise, budgetPaise) {
    budgetPill.className = "budget-pill";
    budgetFill.className = "budget-fill";

    if (!budgetPaise || budgetPaise <= 0) {
      budgetPill.textContent = "No limit set";
      budgetStats.textContent = `Spent ${formatPaise(expensePaise)} this month. Set a budget limit below.`;
      budgetFill.style.width = "0%";
      budgetLimitInput.value = "";
      return;
    }

    const ratio = (expensePaise / budgetPaise) * 100;
    const clampedPct = Math.min(100, Math.round(ratio * 10) / 10);
    const displayPct = Math.round(ratio * 10) / 10;

    budgetFill.style.width = `${clampedPct}%`;
    budgetLimitInput.value = (budgetPaise / 100).toFixed(2);

    if (ratio >= 100) {
      budgetPill.classList.add("is-danger");
      budgetFill.classList.add("is-danger");
      budgetPill.textContent = `Over Budget (${displayPct}%)`;
    } else if (ratio >= 75) {
      budgetPill.classList.add("is-warn");
      budgetFill.classList.add("is-warn");
      budgetPill.textContent = `${displayPct}% used`;
    } else {
      budgetPill.classList.add("is-ok");
      budgetPill.textContent = `${displayPct}% used`;
    }

    const remainingPaise = budgetPaise - expensePaise;
    const remainingText =
      remainingPaise >= 0
        ? `${formatPaise(remainingPaise)} remaining`
        : `${formatPaise(Math.abs(remainingPaise))} over limit`;
    budgetStats.textContent = `${formatPaise(expensePaise)} of ${formatPaise(budgetPaise)} · ${remainingText}`;
  }

  function renderCategoryChart(breakdown, totalExpensePaise) {
    categoryChart.replaceChildren();
    if (!breakdown.length || totalExpensePaise <= 0) {
      categoryChart.appendChild(
        createEmptyMessage("No expenses recorded for this month yet.")
      );
      return;
    }

    breakdown.forEach((item) => {
      const pct = Math.round((item.amount_paise / totalExpensePaise) * 1000) / 10;

      const row = document.createElement("div");
      row.className = "cat-row";

      const meta = document.createElement("div");
      meta.className = "cat-meta";

      const nameEl = document.createElement("span");
      nameEl.textContent = item.category;

      const valEl = document.createElement("span");
      valEl.textContent = `${formatPaise(item.amount_paise)} (${pct}%)`;

      meta.append(nameEl, valEl);

      const track = document.createElement("div");
      track.className = "cat-bar-track";

      const fill = document.createElement("div");
      fill.className = "cat-bar-fill";
      fill.style.width = `${Math.max(3, pct)}%`;

      track.appendChild(fill);
      row.append(meta, track);
      categoryChart.appendChild(row);
    });
  }

  function renderTransactions(transactions) {
    txList.replaceChildren();
    txCount.textContent = `${transactions.length} ${transactions.length === 1 ? "item" : "items"}`;

    if (!transactions.length) {
      const li = document.createElement("li");
      li.appendChild(
        createEmptyMessage("No transactions match the selected filters.")
      );
      txList.appendChild(li);
      return;
    }

    transactions.forEach((tx) => {
      const li = document.createElement("li");
      li.className = "tx-item";

      const info = document.createElement("div");
      info.className = "tx-info";

      const desc = document.createElement("p");
      desc.className = "tx-desc";
      desc.textContent = tx.description;

      const meta = document.createElement("p");
      meta.className = "tx-meta";
      meta.textContent = `${tx.category} · ${tx.tx_date}`;

      info.append(desc, meta);

      const right = document.createElement("div");
      right.className = "tx-right";

      const amount = document.createElement("span");
      amount.className = `tx-amount is-${tx.tx_type}`;
      const sign = tx.tx_type === "income" ? "+" : "-";
      amount.textContent = `${sign}${formatPaise(tx.amount_paise)}`;

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "tx-delete-btn";
      delBtn.dataset.txId = String(tx.id);
      delBtn.setAttribute("aria-label", `Delete ${tx.description}`);
      delBtn.textContent = "Delete";

      right.append(amount, delBtn);
      li.append(info, right);
      txList.appendChild(li);
    });
  }

  async function loadDashboardSummary() {
    if (!window.AuthApi) return;

    const month = monthInput.value || currentIsoMonth();
    monthInput.value = month;
    exportCsvBtn.href = `/api/finance/export.csv?month=${encodeURIComponent(month)}`;

    const params = new URLSearchParams({ month });
    if (filterType.value) params.set("type", filterType.value);
    if (filterCategory.value) params.set("category", filterCategory.value);
    if (filterSearch.value.trim()) params.set("q", filterSearch.value.trim());

    const { ok, data } = await window.AuthApi.request(
      `/api/finance/summary?${params.toString()}`
    );
    if (!ok) {
      showDashStatus(data.error || "Unable to load financial summary.", "error");
      return;
    }

    const totals = data.totals;
    kpiIncome.textContent = formatPaise(totals.income_paise);
    kpiExpense.textContent = formatPaise(totals.expense_paise);
    kpiBalance.textContent = formatPaise(totals.balance_paise);

    renderBudget(totals.expense_paise, totals.budget_paise);
    renderCategoryChart(data.category_breakdown || [], totals.expense_paise);
    renderTransactions(data.transactions || []);
  }

  async function handleBudgetSubmit(event) {
    event.preventDefault();
    clearDashStatus();

    const month = monthInput.value || currentIsoMonth();
    const rawLimit = budgetLimitInput.value.trim();
    if (!rawLimit || Number(rawLimit) < 0) {
      showDashStatus("Enter a valid non-negative budget amount.", "error");
      return;
    }

    const { ok, data } = await window.AuthApi.request("/api/finance/budget", {
      method: "PUT",
      body: { month, limit: rawLimit },
    });

    if (!ok) {
      showDashStatus(data.error || "Failed to update budget.", "error");
      return;
    }

    showDashStatus(data.message || "Monthly budget saved.", "success");
    await loadDashboardSummary();
  }

  function clearTxFieldHighlights() {
    [
      txTypeInput,
      txAmountInput,
      txCategoryInput,
      txDateInput,
      txDescriptionInput,
    ].forEach((el) => el.classList.remove("dash-input-invalid"));
  }

  async function handleAddTransaction(event) {
    event.preventDefault();
    clearDashStatus();
    clearTxFieldHighlights();

    const payload = {
      txType: txTypeInput.value,
      amount: txAmountInput.value.trim(),
      category: txCategoryInput.value,
      txDate: txDateInput.value,
      description: txDescriptionInput.value.trim(),
    };

    const { ok, data } = await window.AuthApi.request(
      "/api/finance/transactions",
      {
        method: "POST",
        body: payload,
      }
    );

    if (!ok) {
      const fieldMap = {
        txType: txTypeInput,
        amount: txAmountInput,
        category: txCategoryInput,
        txDate: txDateInput,
        description: txDescriptionInput,
      };
      const fieldMessages = [];
      let firstInvalid = null;

      if (data.fields && typeof data.fields === "object") {
        Object.entries(data.fields).forEach(([key, msg]) => {
          const inputEl = fieldMap[key];
          if (inputEl) {
            inputEl.classList.add("dash-input-invalid");
            if (!firstInvalid) firstInvalid = inputEl;
          }
          if (msg) fieldMessages.push(msg);
        });
      }

      if (firstInvalid) firstInvalid.focus();
      showDashStatus(
        fieldMessages.join(" ") || data.error || "Please check transaction fields.",
        "error"
      );
      return;
    }

    txAmountInput.value = "";
    txDescriptionInput.value = "";
    if (payload.txDate && payload.txDate.slice(0, 7) !== monthInput.value) {
      monthInput.value = payload.txDate.slice(0, 7);
    }

    // Clear active filters if they would hide the newly added transaction.
    if (
      (filterType.value && filterType.value !== payload.txType) ||
      (filterCategory.value && filterCategory.value !== payload.category) ||
      filterSearch.value.trim()
    ) {
      filterType.value = "";
      filterCategory.value = "";
      filterSearch.value = "";
    }

    showDashStatus("Transaction added.", "success");
    await loadDashboardSummary();
  }

  async function handleDeleteTransaction(txId) {
    clearDashStatus();
    const { ok, data } = await window.AuthApi.request(
      `/api/finance/transactions/${encodeURIComponent(txId)}`,
      { method: "DELETE" }
    );
    if (!ok) {
      showDashStatus(data.error || "Unable to delete transaction.", "error");
      return;
    }
    showDashStatus("Transaction deleted.", "success");
    await loadDashboardSummary();
  }

  function init() {
    monthInput.value = currentIsoMonth();
    txDateInput.value = todayIsoDate();

    txTypeInput.addEventListener("change", () => {
      if (txTypeInput.value === "income" && txCategoryInput.value === "Food & Dining") {
        txCategoryInput.value = "Salary";
      } else if (txTypeInput.value === "expense" && txCategoryInput.value === "Salary") {
        txCategoryInput.value = "Food & Dining";
      }
    });

    monthInput.addEventListener("change", loadDashboardSummary);
    filterType.addEventListener("change", loadDashboardSummary);
    filterCategory.addEventListener("change", loadDashboardSummary);
    filterSearch.addEventListener("input", () => {
      if (searchDebounceId) window.clearTimeout(searchDebounceId);
      searchDebounceId = window.setTimeout(loadDashboardSummary, 220);
    });

    budgetForm.addEventListener("submit", handleBudgetSubmit);
    txForm.addEventListener("submit", handleAddTransaction);

    [
      txTypeInput,
      txAmountInput,
      txCategoryInput,
      txDateInput,
      txDescriptionInput,
    ].forEach((el) => {
      el.addEventListener("input", () => el.classList.remove("dash-input-invalid"));
      el.addEventListener("change", () => el.classList.remove("dash-input-invalid"));
    });

    txList.addEventListener("click", (event) => {
      const btn = event.target.closest(".tx-delete-btn");
      if (btn && btn.dataset.txId) {
        handleDeleteTransaction(btn.dataset.txId);
      }
    });

    window.addEventListener("auth:authenticated", () => {
      clearDashStatus();
      loadDashboardSummary();
    });

    window.addEventListener("auth:signedout", () => {
      clearDashStatus();
      txList.replaceChildren();
      categoryChart.replaceChildren();
    });
  }

  init();
})();
