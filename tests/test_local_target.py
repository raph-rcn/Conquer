"""Controls for the isolated multi-tenant test application."""

from __future__ import annotations

import json
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from swarm_harness.local_target import start_test_server


def request(base_url: str, path: str, *, token: str | None = None,
            body: dict[str, object] | None = None, key: str | None = None) -> tuple[int, object]:
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if key:
        headers["Idempotency-Key"] = key
    req = Request(
        base_url + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers=headers,
        method="POST" if body is not None else "GET",
    )
    try:
        response = urlopen(req, timeout=3)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def login(base_url: str, username: str, password: str) -> str:
    status, payload = request(base_url, "/login", body={"username": username, "password": password})
    assert status == 200 and isinstance(payload, dict)
    return str(payload["access_token"])


class LocalTargetTests(unittest.TestCase):
    def test_controlled_cross_tenant_read_and_falsifying_controls(self) -> None:
        with start_test_server() as target:
            alice = login(target.base_url, "alice", target.credentials.alice_password)
            bob = login(target.base_url, "bob", target.credentials.bob_password)

            own_status, own = request(target.base_url, "/api/projects/project-a", token=alice)
            self.assertEqual(own_status, 200)
            self.assertEqual(own["secret"], target.state.alice_canary)
            self.assertEqual(own["tenant"], "tenant-a")

            denied_status, denied = request(target.base_url, "/api/projects/project-a", token=bob)
            self.assertEqual((denied_status, denied), (403, {"error": "forbidden"}))

            exposed_status, exposed = request(target.base_url, "/api/projects/project-a/vulnerable", token=bob)
            self.assertEqual(exposed_status, 200)
            self.assertEqual(exposed["secret"], own["secret"])
            self.assertEqual(exposed["owner"], "alice")

            self.assertEqual(request(target.base_url, "/api/projects/project-a/vulnerable")[0], 401)
            self.assertEqual(request(target.base_url, "/api/projects/definitely-wrong/vulnerable", token=bob)[0], 404)
            self.assertEqual(request(target.base_url, "/api/projects/project-b", token=bob)[0], 200)
            self.assertEqual(request(target.base_url, "/api/projects", token=bob)[1][0]["id"], "project-b")

    def test_draft_submit_requires_owner_state_and_idempotency(self) -> None:
        with start_test_server() as target:
            alice = login(target.base_url, "alice", target.credentials.alice_password)
            bob = login(target.base_url, "bob", target.credentials.bob_password)
            self.assertEqual(
                request(target.base_url, "/api/drafts/missing/submit", token=alice, body={}, key="submit-1")[0], 404
            )
            self.assertEqual(
                request(target.base_url, "/api/drafts", token=alice, body={"title": "real-data"}, key="create-1")[0], 400
            )
            created_status, created = request(
                target.base_url, "/api/drafts", token=alice, body={"title": "canary-local"}, key="create-1"
            )
            self.assertEqual(created_status, 201)
            draft_id = created["id"]
            self.assertEqual(created["status"], "draft")
            self.assertEqual(
                request(target.base_url, f"/api/drafts/{draft_id}", token=bob)[0], 403
            )
            self.assertEqual(
                request(target.base_url, f"/api/drafts/{draft_id}/submit", token=bob, body={}, key="submit-1")[0], 403
            )
            repeated_status, repeated = request(
                target.base_url, "/api/drafts", token=alice, body={"title": "canary-local"}, key="create-1"
            )
            self.assertEqual((repeated_status, repeated["id"]), (200, draft_id))
            self.assertEqual(len(target.state.drafts), 1)

            submitted_status, submitted = request(
                target.base_url, f"/api/drafts/{draft_id}/submit", token=alice, body={}, key="submit-1"
            )
            self.assertEqual((submitted_status, submitted["status"]), (200, "submitted"))
            self.assertEqual(
                request(target.base_url, f"/api/drafts/{draft_id}/submit", token=alice, body={}, key="submit-1"),
                (200, submitted),
            )
            self.assertEqual(
                request(target.base_url, f"/api/drafts/{draft_id}/submit", token=alice, body={}, key="different-key")[0],
                409,
            )
            self.assertEqual(
                request(target.base_url, f"/api/drafts/{draft_id}", token=alice),
                (200, submitted),
            )


if __name__ == "__main__":
    unittest.main()
