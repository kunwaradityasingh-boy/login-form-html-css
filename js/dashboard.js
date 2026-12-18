"use strict";

(() => {
  const SVG_NS = "http://www.w3.org/2000/svg";

  const dashStatus = document.getElementById("dash-status");
  const monthInput = document.getElementById("dash-month");
  const importCsvBtn = document.getElementById("import-csv-btn");
  const importCsvFile = document.getElementById("import-csv-file");
  const exportCsvBtn = document.getElementById("export-csv-btn");
  const printReportBtn = document.getElementById("print-report-btn");

  const kpiIncome = document.getElementById("kpi-income");
  const kpiExpense = document.getElementById("kpi-expense");
  const kpiBalance = document.getElementById("kpi-balance");
  const kpiSavingsRate = document.getElementById("kpi-savings-rate");

  const budgetPill = document.getElementById("budget-pill");
  const budgetStats = document.getElementById("budget-stats");
  const budgetFill = document.getElementById("budget-progress-fill");
  const budgetForm = document.getElementById("budget-form");
  const budgetLimitInput = document.getElementById("budget-limit-input");

  const addTxHeading = document.getElementById("add-tx-heading");
  const txCancelEditBtn = document.getElementById("tx-cancel-edit");
  const txSubmitBtn = document.getElementById("tx-submit-btn");
  const txForm = document.getElementById("tx-form");
  const txTypeInput = document.getElementById("tx-type");
  const txAmountInput = document.getElementById("tx-amount");
  const txCategoryInput = document.getElementById("tx-category");
  const txDateInput = document.getElementById("tx-date");
  const txDescriptionInput = document.getElementById("tx-description");

  const trendChart = document.getElementById("trend-chart");
  const categoryChart = document.getElementById("category-chart");

  const goalsCount = document.getElementById("goals-count");
  const goalsList = document.getElementById("goals-list");
  const goalForm = document.getElementById("goal-form");
  const goalTitleInput = document.getElementById("goal-title");
  const goalTargetInput = document.getElementById("goal-target");

  const billsCount = document.getElementById("bills-count");
  const billsList = document.getElementById("bills-list");
  const billForm = document.getElementById("bill-form");
  const billTitleInput = document.getElementById("bill-title");
  const billCategoryInput = document.getElementById("bill-category");
  const billAmountInput = document.getElementById("bill-amount");
  const billDueDayInput = document.getElementById("bill-due-day");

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
  let editingTxId = null;
  let cachedTransactions = [];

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

  function createSvgEl(tag, attrs = {}) {
    const el = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v)));
    return el;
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

  function exitEditMode() {
    editingTxId = null;
    addTxHeading.textContent = "Add Transaction";
    txSubmitBtn.textContent = "Add Transaction";
    txCancelEditBtn.hidden = true;
    txAmountInput.value = "";
    txDescriptionInput.value = "";
    txDateInput.value = todayIsoDate();
    clearTxFieldHighlights();
  }

  function enterEditMode(tx) {
    editingTxId = tx.id;
    addTxHeading.textContent = "Edit Transaction";
    txSubmitBtn.textContent = "Update Transaction";
    txCancelEditBtn.hidden = false;
    txTypeInput.value = tx.tx_type;
    txAmountInput.value = (tx.amount_paise / 100).toFixed(2);
    txCategoryInput.value = tx.category;
    txDateInput.value = tx.tx_date;
    txDescriptionInput.value = tx.description;
    clearTxFieldHighlights();
    txAmountInput.focus();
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

  function renderTrendChart(trend) {
    trendChart.replaceChildren();
    if (!trend || !trend.length) {
      trendChart.appendChild(createEmptyMessage("No trend data available."));
      return;
    }

    const maxPaise = Math.max(
      100,
      ...trend.flatMap((m) => [m.income_paise, m.expense_paise])
    );

    const width = 520;
    const height = 165;
    const chartBottom = 135;
    const maxBarHeight = 110;
    const slotWidth = width / trend.length;

    const svg = createSvgEl("svg", {
      viewBox: `0 0 ${width} ${height}`,
      role: "img",
      "aria-label": "6-month income versus expense chart",
    });

    svg.appendChild(
      createSvgEl("line", {
        x1: 8,
        y1: chartBottom,
        x2: width - 8,
        y2: chartBottom,
        stroke: "#e4e7ec",
        "stroke-width": 1,
      })
    );

    trend.forEach((item, index) => {
      const centerX = index * slotWidth + slotWidth / 2;
      const barW = 16;
      const gap = 4;

      const incH = Math.max(
        item.income_paise > 0 ? 4 : 0,
        (item.income_paise / maxPaise) * maxBarHeight
      );
      const expH = Math.max(
        item.expense_paise > 0 ? 4 : 0,
        (item.expense_paise / maxPaise) * maxBarHeight
      );

      const incRect = createSvgEl("rect", {
        x: centerX - barW - gap / 2,
        y: chartBottom - incH,
        width: barW,
        height: incH,
        rx: 4,
        fill: "#059669",
      });
      const incTitle = createSvgEl("title");
      incTitle.textContent = `${item.month} Income: ${formatPaise(item.income_paise)}`;
      incRect.appendChild(incTitle);

      const expRect = createSvgEl("rect", {
        x: centerX + gap / 2,
        y: chartBottom - expH,
        width: barW,
        height: expH,
        rx: 4,
        fill: "#e11d48",
      });
      const expTitle = createSvgEl("title");
      expTitle.textContent = `${item.month} Expense: ${formatPaise(item.expense_paise)}`;
      expRect.appendChild(expTitle);

      const label = createSvgEl("text", {
        x: centerX,
        y: height - 8,
        "text-anchor": "middle",
        fill: "#475467",
        "font-size": 11,
      });
      label.textContent = item.month.slice(2);

      svg.append(incRect, expRect, label);
    });

    trendChart.appendChild(svg);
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

  function renderGoals(goals) {
    goalsList.replaceChildren();
    goalsCount.textContent = `${goals.length} ${goals.length === 1 ? "goal" : "goals"}`;

    if (!goals.length) {
      const li = document.createElement("li");
      li.appendChild(createEmptyMessage("Add a savings goal to track your target."));
      goalsList.appendChild(li);
      return;
    }

    goals.forEach((goal) => {
      const pct = Math.min(
        100,
        Math.round((goal.saved_paise / goal.target_paise) * 1000) / 10
      );

      const li = document.createElement("li");
      li.className = "pro-item";

      const top = document.createElement("div");
      top.className = "pro-item-top";

      const info = document.createElement("div");
      const title = document.createElement("p");
      title.className = "pro-item-title";
      title.textContent = goal.title;

      const sub = document.createElement("p");
      sub.className = "pro-item-sub";
      sub.textContent = `${formatPaise(goal.saved_paise)} / ${formatPaise(goal.target_paise)} (${pct}%)`;

      info.append(title, sub);

      const actions = document.createElement("div");
      actions.className = "pro-item-actions";

      const addBtn = document.createElement("button");
      addBtn.type = "button";
      addBtn.className = "pro-action-btn goal-add-btn";
      addBtn.dataset.goalId = String(goal.id);
      addBtn.textContent = "+ ₹500";

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "tx-delete-btn goal-del-btn";
      delBtn.dataset.goalId = String(goal.id);
      delBtn.textContent = "Delete";

      actions.append(addBtn, delBtn);
      top.append(info, actions);

      const track = document.createElement("div");
      track.className = "pro-progress-track";
      const fill = document.createElement("div");
      fill.className = "pro-progress-fill";
      fill.style.width = `${pct}%`;
      track.appendChild(fill);

      li.append(top, track);
      goalsList.appendChild(li);
    });
  }

  function renderBills(bills, activeMonth) {
    billsList.replaceChildren();
    billsCount.textContent = `${bills.length} ${bills.length === 1 ? "bill" : "bills"}`;

    if (!bills.length) {
      const li = document.createElement("li");
      li.appendChild(createEmptyMessage("Add recurring monthly bills for 1-click logging."));
      billsList.appendChild(li);
      return;
    }

    bills.forEach((bill) => {
      const li = document.createElement("li");
      li.className = "pro-item";

      const top = document.createElement("div");
      top.className = "pro-item-top";

      const info = document.createElement("div");
      const title = document.createElement("p");
      title.className = "pro-item-title";
      title.textContent = `${bill.title} · ${formatPaise(bill.amount_paise)}`;

      const sub = document.createElement("p");
      sub.className = "pro-item-sub";
      sub.textContent = `${bill.category} · Due day ${bill.due_day}`;

      info.append(title, sub);

      const actions = document.createElement("div");
      actions.className = "pro-item-actions";

      if (bill.last_logged_month === activeMonth) {
        const badge = document.createElement("span");
        badge.className = "paid-badge";
        badge.textContent = "Logged";
        actions.appendChild(badge);
      }

      const logBtn = document.createElement("button");
      logBtn.type = "button";
      logBtn.className = "pro-action-btn bill-log-btn";
      logBtn.dataset.billId = String(bill.id);
      logBtn.textContent =
        bill.last_logged_month === activeMonth ? "Log Again" : "Log Bill";

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "tx-delete-btn bill-del-btn";
      delBtn.dataset.billId = String(bill.id);
      delBtn.textContent = "Delete";

      actions.append(logBtn, delBtn);
      top.append(info, actions);
      li.appendChild(top);
      billsList.appendChild(li);
    });
  }

  function renderTransactions(transactions) {
    cachedTransactions = transactions;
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

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "tx-edit-btn";
      editBtn.dataset.txId = String(tx.id);
      editBtn.setAttribute("aria-label", `Edit ${tx.description}`);
      editBtn.textContent = "Edit";

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "tx-delete-btn";
      delBtn.dataset.txId = String(tx.id);
      delBtn.setAttribute("aria-label", `Delete ${tx.description}`);
      delBtn.textContent = "Delete";

      right.append(amount, editBtn, delBtn);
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
    kpiSavingsRate.textContent = `${totals.savings_rate_pct ?? 0}%`;

    renderBudget(totals.expense_paise, totals.budget_paise);
    renderTrendChart(data.trend_6m || []);
    renderCategoryChart(data.category_breakdown || [], totals.expense_paise);
    renderGoals(data.savings_goals || []);
    renderBills(data.recurring_bills || [], month);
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
    window.dispatchEvent(new CustomEvent("fintrack:changed"));
    await loadDashboardSummary();
  }

  async function handleAddOrUpdateTransaction(event) {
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

    const isEditing = editingTxId !== null;
    const url = isEditing
      ? `/api/finance/transactions/${encodeURIComponent(editingTxId)}`
      : "/api/finance/transactions";
    const method = isEditing ? "PUT" : "POST";

    const { ok, data } = await window.AuthApi.request(url, {
      method,
      body: payload,
    });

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

    if (payload.txDate && payload.txDate.slice(0, 7) !== monthInput.value) {
      monthInput.value = payload.txDate.slice(0, 7);
    }

    if (
      (filterType.value && filterType.value !== payload.txType) ||
      (filterCategory.value && filterCategory.value !== payload.category) ||
      filterSearch.value.trim()
    ) {
      filterType.value = "";
      filterCategory.value = "";
      filterSearch.value = "";
    }

    exitEditMode();
    showDashStatus(
      isEditing ? "Transaction updated." : "Transaction added.",
      "success"
    );
    window.dispatchEvent(new CustomEvent("fintrack:changed"));
    await loadDashboardSummary();
  }

  async function handleDeleteTransaction(txId) {
    clearDashStatus();
    if (String(editingTxId) === String(txId)) {
      exitEditMode();
    }
    const { ok, data } = await window.AuthApi.request(
      `/api/finance/transactions/${encodeURIComponent(txId)}`,
      { method: "DELETE" }
    );
    if (!ok) {
      showDashStatus(data.error || "Unable to delete transaction.", "error");
      return;
    }
    showDashStatus("Transaction deleted.", "success");
    window.dispatchEvent(new CustomEvent("fintrack:changed"));
    await loadDashboardSummary();
  }

  async function handleImportCsvFile(file) {
    clearDashStatus();
    if (!file) return;
    if (file.size > 64 * 1024) {
      showDashStatus("CSV file must be 64 KB or smaller.", "error");
      return;
    }

    const csvText = await file.text();
    const { ok, data } = await window.AuthApi.request(
      "/api/finance/import.csv",
      {
        method: "POST",
        body: { csvText },
      }
    );

    if (!ok) {
      showDashStatus(data.error || "CSV import failed.", "error");
      return;
    }

    showDashStatus(data.message || "CSV imported.", "success");
    window.dispatchEvent(new CustomEvent("fintrack:changed"));
    await loadDashboardSummary();
  }

  async function handleGoalSubmit(event) {
    event.preventDefault();
    clearDashStatus();
    const title = goalTitleInput.value.trim();
    const target = goalTargetInput.value.trim();
    const { ok, data } = await window.AuthApi.request("/api/finance/goals", {
      method: "POST",
      body: { title, target },
    });
    if (!ok) {
      showDashStatus(data.error || "Could not create savings goal.", "error");
      return;
    }
    goalForm.reset();
    showDashStatus("Savings goal added.", "success");
    window.dispatchEvent(new CustomEvent("fintrack:changed"));
    await loadDashboardSummary();
  }

  async function handleGoalAction(goalId, isDelete) {
    clearDashStatus();
    const url = isDelete
      ? `/api/finance/goals/${encodeURIComponent(goalId)}`
      : `/api/finance/goals/${encodeURIComponent(goalId)}/contribute`;
    const method = isDelete ? "DELETE" : "POST";
    const body = isDelete ? null : { amount: "500" };

    const { ok, data } = await window.AuthApi.request(url, { method, body });
    if (!ok) {
      showDashStatus(data.error || "Goal action failed.", "error");
      return;
    }
    showDashStatus(data.message || "Goal updated.", "success");
    window.dispatchEvent(new CustomEvent("fintrack:changed"));
    await loadDashboardSummary();
  }

  async function handleBillSubmit(event) {
    event.preventDefault();
    clearDashStatus();
    const { ok, data } = await window.AuthApi.request("/api/finance/bills", {
      method: "POST",
      body: {
        title: billTitleInput.value.trim(),
        category: billCategoryInput.value,
        amount: billAmountInput.value.trim(),
        dueDay: billDueDayInput.value.trim(),
      },
    });
    if (!ok) {
      showDashStatus(data.error || "Could not add recurring bill.", "error");
      return;
    }
    billForm.reset();
    showDashStatus("Recurring bill added.", "success");
    window.dispatchEvent(new CustomEvent("fintrack:changed"));
    await loadDashboardSummary();
  }

  async function handleBillAction(billId, isDelete) {
    clearDashStatus();
    const month = monthInput.value || currentIsoMonth();
    const url = isDelete
      ? `/api/finance/bills/${encodeURIComponent(billId)}`
      : `/api/finance/bills/${encodeURIComponent(billId)}/log`;
    const method = isDelete ? "DELETE" : "POST";
    const body = isDelete ? null : { month };

    const { ok, data } = await window.AuthApi.request(url, { method, body });
    if (!ok) {
      showDashStatus(data.error || "Bill action failed.", "error");
      return;
    }
    showDashStatus(data.message || "Bill updated.", "success");
    window.dispatchEvent(new CustomEvent("fintrack:changed"));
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

    importCsvBtn.addEventListener("click", () => importCsvFile.click());
    importCsvFile.addEventListener("change", () => {
      const file = importCsvFile.files && importCsvFile.files[0];
      importCsvFile.value = "";
      handleImportCsvFile(file);
    });
    printReportBtn.addEventListener("click", () => window.print());

    budgetForm.addEventListener("submit", handleBudgetSubmit);
    txForm.addEventListener("submit", handleAddOrUpdateTransaction);
    txCancelEditBtn.addEventListener("click", exitEditMode);
    goalForm.addEventListener("submit", handleGoalSubmit);
    billForm.addEventListener("submit", handleBillSubmit);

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
      const editBtn = event.target.closest(".tx-edit-btn");
      if (editBtn && editBtn.dataset.txId) {
        const match = cachedTransactions.find(
          (tx) => String(tx.id) === editBtn.dataset.txId
        );
        if (match) enterEditMode(match);
        return;
      }

      const delBtn = event.target.closest(".tx-delete-btn");
      if (delBtn && delBtn.dataset.txId) {
        handleDeleteTransaction(delBtn.dataset.txId);
      }
    });

    goalsList.addEventListener("click", (event) => {
      const addBtn = event.target.closest(".goal-add-btn");
      if (addBtn && addBtn.dataset.goalId) {
        handleGoalAction(addBtn.dataset.goalId, false);
        return;
      }
      const delBtn = event.target.closest(".goal-del-btn");
      if (delBtn && delBtn.dataset.goalId) {
        handleGoalAction(delBtn.dataset.goalId, true);
      }
    });

    billsList.addEventListener("click", (event) => {
      const logBtn = event.target.closest(".bill-log-btn");
      if (logBtn && logBtn.dataset.billId) {
        handleBillAction(logBtn.dataset.billId, false);
        return;
      }
      const delBtn = event.target.closest(".bill-del-btn");
      if (delBtn && delBtn.dataset.billId) {
        handleBillAction(delBtn.dataset.billId, true);
      }
    });

    window.addEventListener("auth:authenticated", () => {
      clearDashStatus();
      exitEditMode();
      loadDashboardSummary();
    });

    window.addEventListener("auth:signedout", () => {
      clearDashStatus();
      exitEditMode();
      txList.replaceChildren();
      categoryChart.replaceChildren();
      trendChart.replaceChildren();
      goalsList.replaceChildren();
      billsList.replaceChildren();
    });
  }

  init();
})();
