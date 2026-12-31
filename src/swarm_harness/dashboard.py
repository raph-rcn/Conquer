"""Loopback-only, read-only view of durable engagement events.

The dashboard deliberately accepts a typed, public snapshot rather than raw
database rows.  It never exposes request/response bodies, cookies, tokens, or
artifact contents.  ``DRAINED`` is a queue state, not a coverage claim.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Protocol
from urllib.parse import urlsplit


PHASES = (
    "PREFLIGHT",
    "RECON",
    "AUTHENTICATED_MAPPING",
    "ACTIVE_TESTING",
    "INDEPENDENT_VERIFICATION",
    "REPORTING",
)


@dataclass(frozen=True)
class ActiveTicket:
    ticket_id: str
    worker_id: str
    stage: str
    surface_label: str
    status: str


@dataclass(frozen=True)
class TicketCounts:
    ready: int = 0
    active: int = 0
    candidates: int = 0
    verified: int = 0
    blocked: int = 0
    incomplete: int = 0


@dataclass(frozen=True)
class BudgetSnapshot:
    spend_limit_usd: Decimal
    spent_usd: Decimal
    requests_used: int
    requests_limit: int


@dataclass(frozen=True)
class PublicEvent:
    event_id: str
    occurred_at: str
    kind: str
    ticket_id: str = ""
    phase: str = ""


@dataclass(frozen=True)
class DashboardSnapshot:
    engagement_id: str
    phase: str
    run_status: str
    coverage_status: str
    updated_at: str
    counts: TicketCounts
    budget: BudgetSnapshot
    active_tickets: tuple[ActiveTicket, ...] = ()
    recent_events: tuple[PublicEvent, ...] = ()


class DashboardSource(Protocol):
    def snapshot(self) -> DashboardSnapshot: ...


def _limited(value: str, maximum: int = 160) -> str:
    return str(value)[:maximum]


def _safe_surface(label: str) -> str:
    """Display a route or label, dropping URLs' userinfo, query and fragment."""

    label = str(label).strip()
    if "://" in label:
        parts = label.split(None, 1)
        prefix, url = (parts[0] + " ", parts[1]) if len(parts) == 2 else ("", label)
        parsed = urlsplit(url)
        if parsed.scheme and parsed.hostname:
            path = parsed.path or "/"
            return _limited(f"{prefix}{parsed.hostname}{path}")
    return _limited(label.split("?", 1)[0].split("#", 1)[0])


def public_payload(snapshot: DashboardSnapshot) -> dict[str, object]:
    """Whitelist public fields; never serialize a source or model __dict__."""

    counts = snapshot.counts
    budget = snapshot.budget
    return {
        "engagement_id": _limited(snapshot.engagement_id, 80),
        "phase": _limited(snapshot.phase, 80),
        "phases": PHASES,
        "run_status": _limited(snapshot.run_status, 80),
        "coverage_status": _limited(snapshot.coverage_status, 80),
        "updated_at": _limited(snapshot.updated_at, 80),
        "counts": {
            "ready": counts.ready,
            "active": counts.active,
            "candidates": counts.candidates,
            "verified": counts.verified,
            "blocked": counts.blocked,
            "incomplete": counts.incomplete,
        },
        "budget": {
            "spend_limit_usd": str(budget.spend_limit_usd),
            "spent_usd": str(budget.spent_usd),
            "requests_used": budget.requests_used,
            "requests_limit": budget.requests_limit,
        },
        "active_tickets": [
            {
                "ticket_id": _limited(ticket.ticket_id, 80),
                "worker_id": _limited(ticket.worker_id, 80),
                "stage": _limited(ticket.stage, 80),
                "surface_label": _safe_surface(ticket.surface_label),
                "status": _limited(ticket.status, 80),
            }
            for ticket in snapshot.active_tickets
        ],
        "recent_events": [
            {
                "event_id": _limited(event.event_id, 80),
                "occurred_at": _limited(event.occurred_at, 80),
                "kind": _limited(event.kind, 80),
                "ticket_id": _limited(event.ticket_id, 80),
                "phase": _limited(event.phase, 80),
            }
            for event in snapshot.recent_events[:50]
        ],
    }


_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Engagement pipeline</title>
<style>
body{font:15px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#17212b;background:#f7f9fc}
h1{font-size:1.55rem}h2{font-size:1.08rem;margin-top:1.8rem}
.meta,.cards,.pipeline{display:flex;gap:.7rem;flex-wrap:wrap}.card,.phase,table{background:#fff;border:1px solid #dce3eb;border-radius:8px}
.card{padding:.8rem;min-width:120px}.card strong{display:block;font-size:1.25rem}.phase{padding:.6rem .8rem}.phase.current{border-color:#196cc9;background:#e8f2ff}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.6rem;border-bottom:1px solid #edf1f5;overflow-wrap:anywhere}
.muted{color:#5d6875}.warning{color:#9a4200}#error{min-height:1.3rem}
</style></head><body>
<h1>Engagement pipeline</h1><p class="muted">Read-only live state. Queue status does not establish coverage.</p>
<p id="error" class="warning" role="status"></p>
<div class="meta"><span>Engagement: <strong id="engagement"></strong></span><span>Phase: <strong id="phase"></strong></span><span>Run: <strong id="status"></strong></span><span>Coverage: <strong id="coverage"></strong></span><span>Updated: <strong id="updated"></strong></span></div>
<h2>Pipeline</h2><div id="pipeline" class="pipeline"></div>
<h2>Counts and budget</h2><div id="cards" class="cards"></div>
<h2>Active tickets</h2><table><thead><tr><th>Ticket</th><th>Worker</th><th>Stage</th><th>Surface</th><th>Status</th></tr></thead><tbody id="tickets"></tbody></table>
<h2>Recent events</h2><table><thead><tr><th>Time</th><th>Event</th><th>Ticket</th><th>Phase</th></tr></thead><tbody id="events"></tbody></table>
<script src="/dashboard.js" defer></script></body></html>"""

_JS = """'use strict';
const byId = (id) => document.getElementById(id);
const setText = (id, value) => { byId(id).textContent = String(value ?? ''); };
const cell = (value) => { const td = document.createElement('td'); td.textContent = String(value ?? ''); return td; };
function renderRows(id, rows, keys) {
  const body = byId(id); body.replaceChildren();
  for (const row of rows) { const tr = document.createElement('tr'); for (const key of keys) tr.appendChild(cell(row[key])); body.appendChild(tr); }
}
function render(data) {
  setText('engagement', data.engagement_id); setText('phase', data.phase);
  setText('status', data.run_status); setText('coverage', data.coverage_status); setText('updated', data.updated_at);
  const pipeline = byId('pipeline'); pipeline.replaceChildren();
  for (const name of data.phases) { const item = document.createElement('span'); item.className = 'phase' + (name === data.phase ? ' current' : ''); item.textContent = name.replaceAll('_', ' '); pipeline.appendChild(item); }
  const cards = byId('cards'); cards.replaceChildren();
  const values = [
    ['Ready', data.counts.ready], ['Active', data.counts.active], ['Candidates', data.counts.candidates],
    ['Verified', data.counts.verified], ['Blocked', data.counts.blocked], ['Incomplete', data.counts.incomplete],
    ['Spend USD', data.budget.spent_usd + ' / ' + data.budget.spend_limit_usd],
    ['Requests', data.budget.requests_used + ' / ' + data.budget.requests_limit]
  ];
  for (const [label, value] of values) { const card = document.createElement('div'); card.className = 'card'; const title = document.createElement('span'); title.textContent = label; const strong = document.createElement('strong'); strong.textContent = String(value); card.append(title, strong); cards.appendChild(card); }
  renderRows('tickets', data.active_tickets, ['ticket_id','worker_id','stage','surface_label','status']);
  renderRows('events', data.recent_events, ['occurred_at','kind','ticket_id','phase']);
  setText('error', '');
}
async function refresh() {
  try { const response = await fetch('/api/snapshot', {cache:'no-store'}); if (!response.ok) throw new Error('HTTP ' + response.status); render(await response.json()); }
  catch (error) { setText('error', 'Dashboard refresh failed: ' + error.message); }
}
refresh(); setInterval(refresh, 2000);
"""


def create_dashboard_server(
    source: DashboardSource, host: str = "127.0.0.1", port: int = 0
) -> ThreadingHTTPServer:
    """Return a server; caller owns ``serve_forever`` and ``shutdown``."""

    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError("dashboard must bind to a loopback IP")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(200, "text/html; charset=utf-8", _HTML.encode())
            elif path == "/dashboard.js":
                self._send(200, "text/javascript; charset=utf-8", _JS.encode())
            elif path == "/api/snapshot":
                try:
                    payload = public_payload(source.snapshot())
                    body = json.dumps(payload, separators=(",", ":")).encode()
                except Exception:
                    self._send(503, "application/json", b'{"error":"snapshot unavailable"}')
                    return
                self._send(200, "application/json; charset=utf-8", body)
            else:
                self._send(404, "text/plain; charset=utf-8", b"not found")

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'",
            )
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    return ThreadingHTTPServer((host, port), Handler)
