"""Integration and security tests for the Level 5 TaskBoard (Mini-Jira) API."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

from server.app import create_server


class TaskBoardApiTests(unittest.TestCase):
    """Tests Kanban CRUD, status transitions, audit logging, CSRF, and IDOR isolation."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_tasks.db"
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            is_https=False,
        )
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.temp_dir.cleanup()

    def _new_opener(self) -> urllib.request.OpenerDirector:
        jar = http.cookiejar.CookieJar()
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(jar),
        )

    def _request(
        self,
        opener: urllib.request.OpenerDirector,
        method: str,
        path: str,
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        req_headers = dict(headers or {})
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=req_headers, method=method
        )
        try:
            with opener.open(req, timeout=5) as resp:
                body = resp.read().decode("utf-8")
                return resp.status, json.loads(body)
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8")
            return err.code, json.loads(body) if body.startswith("{") else {"raw": body}

    def _register_and_login(
        self, username: str, email: str, password: str = "StrongPass1"
    ) -> tuple[urllib.request.OpenerDirector, str]:
        opener = self._new_opener()
        st, _ = self._request(
            opener,
            "POST",
            "/api/auth/register",
            {"username": username, "email": email, "password": password, "terms": True},
        )
        self.assertEqual(st, 201)
        st, data = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": email, "password": password},
        )
        self.assertEqual(st, 200)
        return opener, data["csrfToken"]

    def test_requires_auth_and_csrf_for_tasks(self) -> None:
        anon = self._new_opener()
        st, _ = self._request(anon, "GET", "/api/tasks")
        self.assertEqual(st, 401)
        st, _ = self._request(anon, "POST", "/api/tasks", {"title": "Anon"})
        self.assertEqual(st, 401)

        user, _ = self._register_and_login("taskcsrf", "taskcsrf@example.com")
        st, _ = self._request(user, "POST", "/api/tasks", {"title": "No CSRF"})
        self.assertEqual(st, 403)

    def test_kanban_lifecycle_filters_and_audit_log(self) -> None:
        user, csrf = self._register_and_login("kanbanu", "kanbanu@example.com")
        due = date.today().isoformat()

        st, created = self._request(
            user,
            "POST",
            "/api/tasks",
            {
                "title": "Fix Auth Cookie Flag",
                "description": "Ensure HttpOnly on prod",
                "status": "todo",
                "priority": "critical",
                "issueType": "bug",
                "dueDate": due,
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 201)
        task_id = created["task"]["id"]

        st, moved = self._request(
            user,
            "PATCH",
            f"/api/tasks/{task_id}/status",
            {"status": "in_progress"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 200)
        self.assertEqual(moved["task"]["status"], "in_progress")

        st, updated = self._request(
            user,
            "PUT",
            f"/api/tasks/{task_id}",
            {
                "title": "Fix Auth Cookie Flag v2",
                "description": "Done & verified",
                "status": "done",
                "priority": "high",
                "issueType": "bug",
                "dueDate": due,
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 200)
        self.assertEqual(updated["task"]["status"], "done")

        st, filtered = self._request(
            user, "GET", "/api/tasks?priority=high&type=bug&q=Cookie"
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(filtered["tasks"]), 1)
        self.assertEqual(filtered["counts"]["done"], 1)

        actions = [a["action"] for a in filtered["activity"]]
        self.assertIn("created", actions)
        self.assertIn("moved", actions)
        self.assertIn("updated", actions)

        st, _ = self._request(
            user,
            "DELETE",
            f"/api/tasks/{task_id}",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 200)

        st, after_del = self._request(user, "GET", "/api/tasks")
        self.assertEqual(after_del["tasks"], [])
        self.assertEqual(after_del["activity"][0]["action"], "deleted")

    def test_task_idor_isolation_between_users(self) -> None:
        user_a, csrf_a = self._register_and_login("taska", "taska@example.com")
        user_b, csrf_b = self._register_and_login("taskb", "taskb@example.com")

        st, created = self._request(
            user_a,
            "POST",
            "/api/tasks",
            {"title": "Secret Roadmap Task", "priority": "high", "issueType": "feature"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 201)
        task_id = created["task"]["id"]

        st, b_list = self._request(user_b, "GET", "/api/tasks")
        self.assertEqual(st, 200)
        self.assertEqual(b_list["tasks"], [])

        st, _ = self._request(
            user_b,
            "PATCH",
            f"/api/tasks/{task_id}/status",
            {"status": "done"},
            headers={"X-CSRF-Token": csrf_b},
        )
        self.assertEqual(st, 404)

        st, _ = self._request(
            user_b,
            "PUT",
            f"/api/tasks/{task_id}",
            {"title": "Hijacked", "status": "done", "priority": "low", "issueType": "task"},
            headers={"X-CSRF-Token": csrf_b},
        )
        self.assertEqual(st, 404)

        st, _ = self._request(
            user_b,
            "DELETE",
            f"/api/tasks/{task_id}",
            headers={"X-CSRF-Token": csrf_b},
        )
        self.assertEqual(st, 404)


if __name__ == "__main__":
    unittest.main()
