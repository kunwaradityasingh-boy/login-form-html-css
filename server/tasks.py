"""Validation helpers and constants for the TaskBoard (Mini-Jira) workspace."""

from __future__ import annotations

from .finance import validate_tx_date

TASK_STATUSES = ("todo", "in_progress", "done")
TASK_PRIORITIES = ("low", "medium", "high", "critical")
TASK_TYPES = ("task", "bug", "feature")


def validate_task_payload(body: dict[str, object]) -> tuple[dict[str, object] | None, dict[str, str]]:
    """Validate create/update task payload on the server."""
    title = str(body.get("title", "")).strip()
    description = str(body.get("description", "")).strip()
    status = str(body.get("status", "todo")).strip().lower()
    priority = str(body.get("priority", "medium")).strip().lower()
    issue_type = str(body.get("issueType", "task")).strip().lower()
    raw_due = str(body.get("dueDate", "")).strip()

    errors: dict[str, str] = {}
    if not title or len(title) > 100:
        errors["title"] = "Title must be 1-100 characters."
    if len(description) > 500:
        errors["description"] = "Description must be 500 characters or fewer."
    if status not in TASK_STATUSES:
        errors["status"] = "Invalid status."
    if priority not in TASK_PRIORITIES:
        errors["priority"] = "Invalid priority."
    if issue_type not in TASK_TYPES:
        errors["issueType"] = "Invalid issue type."

    due_date = ""
    if raw_due:
        validated = validate_tx_date(raw_due)
        if validated is None:
            errors["dueDate"] = "Due date must be YYYY-MM-DD."
        else:
            due_date = validated

    if errors:
        return None, errors

    return {
        "title": title,
        "description": description,
        "status": status,
        "priority": priority,
        "issue_type": issue_type,
        "due_date": due_date,
    }, {}
