"""Modular FinTrack -> TaskBoard smart automation rules (Phase 3 service extraction)."""

from __future__ import annotations


def format_automation_detail(actor_role: str, actor_name: str, details: str) -> str:
    """Format standardized [Auto · Admin/User] audit trail message."""
    role_tag = "Admin" if actor_role == "admin" else "User"
    actor = (actor_name or role_tag).strip()[:30]
    return f"[Auto · {role_tag}] {actor}: {details}"[:240]


def build_budget_alert_task(
    month: str, spent_paise: int, limit_paise: int
) -> dict[str, str] | None:
    """Return a smart TaskBoard alert payload when monthly spending reaches >= 80% of budget."""
    if limit_paise <= 0:
        return None
    pct = int((spent_paise * 100) // limit_paise)
    if pct < 80:
        return None
    return {
        "title": f"[Auto] Budget Alert ({month})",
        "description": (
            f"Monthly spending reached {pct}% (INR {spent_paise / 100:,.2f} of INR {limit_paise / 100:,.2f})."
        ),
        "status": "todo",
        "priority": "critical" if pct >= 100 else "high",
        "issue_type": "task",
        "due_date": "",
    }


def build_goal_completed_task(goal: dict[str, object]) -> dict[str, str] | None:
    """Return a Done Kanban card payload when a savings goal hits 100%."""
    saved = int(goal.get("saved_paise", 0) or 0)
    target = int(goal.get("target_paise", 0) or 0)
    if target <= 0 or saved < target:
        return None
    return {
        "title": f"[Auto] Goal Completed: {goal['title']}",
        "description": f"Saved INR {saved / 100:,.2f} of target INR {target / 100:,.2f}.",
        "status": "done",
        "priority": "medium",
        "issue_type": "feature",
        "due_date": "",
    }


def build_paid_bill_task(tx: dict[str, object], month: str) -> dict[str, str]:
    """Return a Done Kanban card payload for an automatically logged recurring bill."""
    amount = int(tx.get("amount_paise", 0) or 0)
    return {
        "title": f"[Auto] Paid Bill: {tx['description']} ({month})",
        "description": f"Automatically recorded recurring payment of INR {amount / 100:,.2f}.",
        "status": "done",
        "priority": "low",
        "issue_type": "task",
        "due_date": str(tx.get("tx_date", "")),
    }
