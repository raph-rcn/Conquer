from __future__ import annotations

import json
import sys
import threading
import unittest
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.dashboard import (  # noqa: E402
    ActiveTicket,
    BudgetSnapshot,
    DashboardSnapshot,
    PublicEvent,
    TicketCounts,
    create_dashboard_server,
    public_payload,
)


class MutableSource:
    def __init__(self, value: DashboardSnapshot) -> None:
        self.value = value
        self.private_secret = "DO_NOT_SERIALIZE"

    def snapshot(self) -> DashboardSnapshot:
        return self.value


def sample_snapshot() -> DashboardSnapshot:
    return DashboardSnapshot(
        engagement_id="local-fixture",
        phase="AUTHENTICATED_MAPPING",
        run_status="RUNNING",
        coverage_status="PARTIAL",
        updated_at="2027-01-01T10:00:00Z",
        counts=TicketCounts(ready=2, active=1, candidates=1, verified=0, blocked=0),
        budget=BudgetSnapshot(Decimal("20"), Decimal("1.25"), 14, 100),
        active_tickets=(
            ActiveTicket("ticket-1", "worker-1", "mapping", "GET /api/projects/1", "LEASED"),
        ),
        recent_events=(PublicEvent("event-1", "2027-01-01T10:00:00Z", "TICKET_LEASED", "ticket-1"),),
    )


class DashboardTests(unittest.TestCase):
    def test_api_reflects_live_source_updates_without_inventing_coverage(self) -> None:
        source = MutableSource(sample_snapshot())
        server = create_dashboard_server(source)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(base + "/api/snapshot") as response:
                first = json.load(response)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(first["phase"], "AUTHENTICATED_MAPPING")
            self.assertEqual(first["counts"]["candidates"], 1)

            source.value = replace(
                source.value,
                phase="INDEPENDENT_VERIFICATION",
                run_status="DRAINED",
                coverage_status="INCOMPLETE",
                counts=TicketCounts(ready=0, active=0, candidates=1, verified=1, blocked=2),
                active_tickets=(),
                recent_events=(PublicEvent("event-2", "2027-01-01T10:01:00Z", "PHASE_CHANGED", phase="INDEPENDENT_VERIFICATION"),),
            )
            with urlopen(base + "/api/snapshot") as response:
                updated = json.load(response)
            self.assertEqual(updated["phase"], "INDEPENDENT_VERIFICATION")
            self.assertEqual(updated["counts"]["verified"], 1)
            self.assertEqual(updated["coverage_status"], "INCOMPLETE")
            self.assertEqual(updated["run_status"], "DRAINED")
            self.assertEqual(updated["active_tickets"], [])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_dynamic_strings_cannot_inject_html_or_expose_url_credentials(self) -> None:
        marker = '<script>alert("owned")</script>'
        source = MutableSource(
            replace(
                sample_snapshot(),
                engagement_id=marker,
                active_tickets=(
                    ActiveTicket(
                        "ticket-1",
                        "worker-1",
                        "mapping",
                        "POST https://user:password@example.test/api/upload?token=SECRET#frag",
                        "LEASED",
                    ),
                ),
            )
        )
        payload = public_payload(source.snapshot())
        self.assertEqual(payload["active_tickets"][0]["surface_label"], "POST example.test/api/upload")
        self.assertNotIn("SECRET", json.dumps(payload))
        self.assertNotIn("password", json.dumps(payload))
        self.assertNotIn("DO_NOT_SERIALIZE", json.dumps(payload))

        server = create_dashboard_server(source)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(base + "/") as response:
                html = response.read().decode()
                self.assertIn("script-src 'self'", response.headers["Content-Security-Policy"])
            with urlopen(base + "/dashboard.js") as response:
                js = response.read().decode()
            self.assertNotIn(marker, html)
            self.assertNotIn("innerHTML", js)
            self.assertIn("textContent", js)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_dashboard_rejects_non_loopback_bind(self) -> None:
        with self.assertRaises(ValueError):
            create_dashboard_server(MutableSource(sample_snapshot()), "0.0.0.0")


if __name__ == "__main__":
    unittest.main()
