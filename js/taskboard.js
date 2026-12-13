"use strict";

(() => {
  const dashTitle = document.getElementById("dash-title");
  const dashSubtitle = document.getElementById("dash-subtitle");
  const dashStatus = document.getElementById("dash-status");

  const workspaceFinance = document.getElementById("workspace-finance");
  const workspaceTasks = document.getElementById("workspace-tasks");
  const workspaceSecurity = document.getElementById("workspace-security");
  const workspaceTabs = document.querySelectorAll(".ws-tab");
  const financeOnlyControls = document.querySelectorAll("[data-finance-only]");

  const taskFormHeading = document.getElementById("task-form-heading");
  const taskCancelEditBtn = document.getElementById("task-cancel-edit");
  const taskSubmitBtn = document.getElementById("task-submit-btn");
  const taskForm = document.getElementById("task-form");
  const taskTitleInput = document.getElementById("task-title");
  const taskTypeInput = document.getElementById("task-type");
  const taskPriorityInput = document.getElementById("task-priority");
  const taskStatusInput = document.getElementById("task-status");
  const taskDueInput = document.getElementById("task-due");
  const taskDescInput = document.getElementById("task-description");

  const taskFilterSearch = document.getElementById("task-filter-search");
  const taskFilterPriority = document.getElementById("task-filter-priority");
  const taskFilterType = document.getElementById("task-filter-type");

  const columns = {
    todo: document.getElementById("kanban-todo"),
    in_progress: document.getElementById("kanban-progress"),
    done: document.getElementById("kanban-done"),
  };
  const columnCounts = {
    todo: document.getElementById("count-todo"),
    in_progress: document.getElementById("count-progress"),
    done: document.getElementById("count-done"),
  };
  const activityList = document.getElementById("task-activity-list");

  let activeWorkspace = "finance";
  let editingTaskId = null;
  let cachedTasks = [];
  let searchDebounceId = null;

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

  function formatUnixTime(sec) {
    try {
      return new Date(sec * 1000).toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return "";
    }
  }

  function switchWorkspace(name) {
    activeWorkspace = name;
    const isFinance = name === "finance";
    const isTasks = name === "tasks";
    const isSecurity = name === "security";

    workspaceFinance.hidden = !isFinance;
    workspaceTasks.hidden = !isTasks;
    workspaceSecurity.hidden = !isSecurity;

    financeOnlyControls.forEach((el) => {
      el.hidden = !isFinance;
    });

    workspaceTabs.forEach((tab) => {
      const selected = tab.dataset.workspace === name;
      tab.classList.toggle("is-active", selected);
      tab.setAttribute("aria-pressed", String(selected));
    });

    clearStatus();

    if (isTasks) {
      dashTitle.textContent = "TaskBoard";
      dashSubtitle.textContent = "Issues, Kanban workflow, and audit trail";
      document.title = "TaskBoard | Workspace OS";
      loadTasks();
    } else if (isSecurity) {
      dashTitle.textContent = "Security Center";
      dashSubtitle.textContent = "2FA authentication, device sessions, and zero-knowledge vault";
      document.title = "Security Center | Workspace OS";
    } else {
      dashTitle.textContent = "FinTrack";
      dashSubtitle.textContent = "Expenses, budgets, and monthly cashflow";
      document.title = "FinTrack | Workspace OS";
    }

    window.dispatchEvent(
      new CustomEvent("workspace:changed", { detail: { workspace: name } })
    );
  }

  function exitEditMode() {
    editingTaskId = null;
    taskFormHeading.textContent = "Create Issue / Task";
    taskSubmitBtn.textContent = "Create Task";
    taskCancelEditBtn.hidden = true;
    taskForm.reset();
    taskTitleInput.classList.remove("dash-input-invalid");
  }

  function enterEditMode(task) {
    editingTaskId = task.id;
    taskFormHeading.textContent = "Edit Task";
    taskSubmitBtn.textContent = "Update Task";
    taskCancelEditBtn.hidden = false;
    taskTitleInput.value = task.title;
    taskTypeInput.value = task.issue_type;
    taskPriorityInput.value = task.priority;
    taskStatusInput.value = task.status;
    taskDueInput.value = task.due_date || "";
    taskDescInput.value = task.description || "";
    taskTitleInput.classList.remove("dash-input-invalid");
    taskTitleInput.focus();
  }

  function renderActivity(activity) {
    activityList.replaceChildren();
    if (!activity.length) {
      activityList.appendChild(createEmptyItem("No task activity logged yet."));
      return;
    }

    activity.forEach((entry) => {
      const li = document.createElement("li");
      li.className = "activity-item";

      const text = document.createElement("span");
      text.textContent = entry.details;

      const time = document.createElement("span");
      time.className = "activity-time";
      time.textContent = formatUnixTime(entry.created_at);

      li.append(text, time);
      activityList.appendChild(li);
    });
  }

  function buildTaskCard(task) {
    const li = document.createElement("li");
    li.className = "kanban-card";

    const badges = document.createElement("div");
    badges.className = "kanban-badges";

    const typeBadge = document.createElement("span");
    typeBadge.className = `k-badge type-${task.issue_type}`;
    typeBadge.textContent = task.issue_type;

    const prioBadge = document.createElement("span");
    prioBadge.className = `k-badge prio-${task.priority}`;
    prioBadge.textContent = task.priority;

    badges.append(typeBadge, prioBadge);

    const title = document.createElement("p");
    title.className = "kanban-title";
    title.textContent = task.title;

    li.append(badges, title);

    if (task.description) {
      const desc = document.createElement("p");
      desc.className = "kanban-desc";
      desc.textContent = task.description;
      li.appendChild(desc);
    }

    if (task.due_date) {
      const due = document.createElement("p");
      due.className = "kanban-due";
      due.textContent = `Due: ${task.due_date}`;
      li.appendChild(due);
    }

    const actions = document.createElement("div");
    actions.className = "kanban-actions";

    const moveTargets = [
      { status: "todo", label: "To Do" },
      { status: "in_progress", label: "In Progress" },
      { status: "done", label: "Done" },
    ].filter((opt) => opt.status !== task.status);

    moveTargets.forEach((target) => {
      const moveBtn = document.createElement("button");
      moveBtn.type = "button";
      moveBtn.className = "pro-action-btn task-move-btn";
      moveBtn.dataset.taskId = String(task.id);
      moveBtn.dataset.nextStatus = target.status;
      moveBtn.textContent = `→ ${target.label}`;
      actions.appendChild(moveBtn);
    });

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "tx-edit-btn task-edit-btn";
    editBtn.dataset.taskId = String(task.id);
    editBtn.textContent = "Edit";

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "tx-delete-btn task-del-btn";
    delBtn.dataset.taskId = String(task.id);
    delBtn.textContent = "Delete";

    actions.append(editBtn, delBtn);
    li.appendChild(actions);
    return li;
  }

  function renderBoard(tasks) {
    cachedTasks = tasks;
    const grouped = { todo: [], in_progress: [], done: [] };

    tasks.forEach((task) => {
      if (grouped[task.status]) grouped[task.status].push(task);
    });

    Object.entries(columns).forEach(([statusKey, listEl]) => {
      listEl.replaceChildren();
      const items = grouped[statusKey];
      columnCounts[statusKey].textContent = String(items.length);

      if (!items.length) {
        listEl.appendChild(createEmptyItem("No tasks here."));
        return;
      }

      items.forEach((task) => listEl.appendChild(buildTaskCard(task)));
    });
  }

  async function loadTasks() {
    if (!window.AuthApi) return;

    const params = new URLSearchParams();
    if (taskFilterPriority.value) params.set("priority", taskFilterPriority.value);
    if (taskFilterType.value) params.set("type", taskFilterType.value);
    if (taskFilterSearch.value.trim()) params.set("q", taskFilterSearch.value.trim());

    const qs = params.toString();
    const url = qs ? `/api/tasks?${qs}` : "/api/tasks";
    const { ok, data } = await window.AuthApi.request(url);
    if (!ok) {
      showStatus(data.error || "Unable to load tasks.", "error");
      return;
    }

    renderBoard(data.tasks || []);
    renderActivity(data.activity || []);
  }

  async function handleTaskSubmit(event) {
    event.preventDefault();
    clearStatus();
    taskTitleInput.classList.remove("dash-input-invalid");

    const payload = {
      title: taskTitleInput.value.trim(),
      issueType: taskTypeInput.value,
      priority: taskPriorityInput.value,
      status: taskStatusInput.value,
      dueDate: taskDueInput.value,
      description: taskDescInput.value.trim(),
    };

    const isEditing = editingTaskId !== null;
    const url = isEditing
      ? `/api/tasks/${encodeURIComponent(editingTaskId)}`
      : "/api/tasks";
    const method = isEditing ? "PUT" : "POST";

    const { ok, data } = await window.AuthApi.request(url, {
      method,
      body: payload,
    });

    if (!ok) {
      if (data.fields && data.fields.title) {
        taskTitleInput.classList.add("dash-input-invalid");
        taskTitleInput.focus();
      }
      showStatus(
        (data.fields && data.fields.title) || data.error || "Check task fields.",
        "error"
      );
      return;
    }

    exitEditMode();
    showStatus(isEditing ? "Task updated." : "Task created.", "success");
    await loadTasks();
  }

  async function handleMoveTask(taskId, nextStatus) {
    clearStatus();
    const { ok, data } = await window.AuthApi.request(
      `/api/tasks/${encodeURIComponent(taskId)}/status`,
      {
        method: "PATCH",
        body: { status: nextStatus },
      }
    );
    if (!ok) {
      showStatus(data.error || "Unable to move task.", "error");
      return;
    }
    showStatus("Task status updated.", "success");
    await loadTasks();
  }

  async function handleDeleteTask(taskId) {
    clearStatus();
    if (String(editingTaskId) === String(taskId)) {
      exitEditMode();
    }
    const { ok, data } = await window.AuthApi.request(
      `/api/tasks/${encodeURIComponent(taskId)}`,
      { method: "DELETE" }
    );
    if (!ok) {
      showStatus(data.error || "Unable to delete task.", "error");
      return;
    }
    showStatus("Task deleted.", "success");
    await loadTasks();
  }

  function init() {
    workspaceTabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        switchWorkspace(tab.dataset.workspace);
      });
    });

    taskForm.addEventListener("submit", handleTaskSubmit);
    taskCancelEditBtn.addEventListener("click", exitEditMode);
    taskTitleInput.addEventListener("input", () =>
      taskTitleInput.classList.remove("dash-input-invalid")
    );

    taskFilterPriority.addEventListener("change", loadTasks);
    taskFilterType.addEventListener("change", loadTasks);
    taskFilterSearch.addEventListener("input", () => {
      if (searchDebounceId) window.clearTimeout(searchDebounceId);
      searchDebounceId = window.setTimeout(loadTasks, 220);
    });

    workspaceTasks.addEventListener("click", (event) => {
      const moveBtn = event.target.closest(".task-move-btn");
      if (moveBtn && moveBtn.dataset.taskId) {
        handleMoveTask(moveBtn.dataset.taskId, moveBtn.dataset.nextStatus);
        return;
      }

      const editBtn = event.target.closest(".task-edit-btn");
      if (editBtn && editBtn.dataset.taskId) {
        const match = cachedTasks.find(
          (t) => String(t.id) === editBtn.dataset.taskId
        );
        if (match) enterEditMode(match);
        return;
      }

      const delBtn = event.target.closest(".task-del-btn");
      if (delBtn && delBtn.dataset.taskId) {
        handleDeleteTask(delBtn.dataset.taskId);
      }
    });

    window.addEventListener("auth:authenticated", () => {
      if (activeWorkspace === "tasks") {
        loadTasks();
      }
    });

    window.addEventListener("auth:signedout", () => {
      exitEditMode();
      Object.values(columns).forEach((el) => el.replaceChildren());
      activityList.replaceChildren();
      switchWorkspace("finance");
    });
  }

  init();
})();
