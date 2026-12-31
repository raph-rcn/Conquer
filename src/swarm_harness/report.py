"""Impact-first reports generated only from independently verified evidence."""

from __future__ import annotations

import hashlib
import json
from urllib.parse import urlsplit

from .contracts import Candidate, CandidateStatus
from .storage import PostgresStore
from .verification import VerificationResult


def render_persisted_local_access_report(
    store: PostgresStore, candidate: Candidate, result: VerificationResult, run_id: str,
    *, baseline_artifacts: tuple[str, ...], proof_artifacts: tuple[str, ...],
    control_artifacts: tuple[str, ...],
) -> str:
    """Require durable verifier status, artifact bytes and lease provenance."""

    steps = {step.name: step.exchange for step in result.steps}
    roles = (
        (("owner_baseline", "attacker_baseline"), baseline_artifacts),
        (("candidate_read",), proof_artifacts),
        (("wrong_object_control", "unauthenticated_control", "protected_route_control"), control_artifacts),
    )
    for names, refs in roles:
        if len(names) != len(refs) or any(
            name not in steps
            or hashlib.sha256(steps[name].artifact_bytes()).hexdigest() != digest
            for name, digest in zip(names, refs, strict=True)
        ):
            raise ValueError("Report exchange bytes disagree with persisted verifier artifacts")
    store.require_verified_run(
        candidate.candidate_id, run_id, result.verifier_ticket_id,
        baseline_artifacts=baseline_artifacts,
        proof_artifacts=proof_artifacts,
        control_artifacts=control_artifacts,
    )
    return render_local_access_report(candidate, result)


def render_local_access_report(candidate: Candidate, result: VerificationResult) -> str:
    if result.candidate_id != candidate.candidate_id or result.status is not CandidateStatus.VERIFIED:
        raise ValueError("Report requires a matching independently verified candidate")
    steps = {step.name: step.exchange for step in result.steps}
    required = {
        "identity_alice", "identity_bob",
        "owner_baseline", "attacker_baseline", "wrong_object_control",
        "unauthenticated_control", "protected_route_control", "candidate_read",
    }
    if not required.issubset(steps) or not result.protected_canary:
        raise ValueError("Verification controls or protected effect are missing")
    expected_status = {
        "identity_alice": 200,
        "identity_bob": 200,
        "owner_baseline": 200,
        "attacker_baseline": 200,
        "wrong_object_control": 404,
        "unauthenticated_control": 401,
        "protected_route_control": 403,
        "candidate_read": 200,
    }
    if any(steps[name].status != status for name, status in expected_status.items()):
        raise ValueError("Verification control status disagrees with report")
    try:
        owner_identity = json.loads(steps["identity_alice"].response_body)
        attacker_identity = json.loads(steps["identity_bob"].response_body)
        owner = json.loads(steps["owner_baseline"].response_body)
        attacker = json.loads(steps["attacker_baseline"].response_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Verification identity or baseline body is invalid") from exc
    if (
        owner_identity.get("user") != candidate.owner_persona
        or attacker_identity.get("user") != candidate.attacker_persona
        or owner_identity.get("tenant") == attacker_identity.get("tenant")
        or owner.get("owner") != candidate.owner_persona
        or owner.get("tenant") != owner_identity.get("tenant")
        or attacker.get("owner") != candidate.attacker_persona
        or attacker.get("tenant") != attacker_identity.get("tenant")
        or attacker.get("secret") == owner.get("secret")
    ):
        raise ValueError("Verification identity or ownership baseline disagrees")
    proof = steps["candidate_read"]
    body = json.loads(proof.response_body)
    if (
        body.get("secret") != result.protected_canary
        or body.get("secret") != owner.get("secret")
        or body.get("id") != owner.get("id")
        or body.get("owner") != owner.get("owner")
        or body.get("tenant") != owner.get("tenant")
    ):
        raise ValueError("Proof body does not match verified canary")

    def evidence(name: str) -> str:
        exchange = steps[name]
        digest = hashlib.sha256(exchange.artifact_bytes()).hexdigest()
        return f"- `{name}`: `{exchange.method} {exchange.url}` → `{exchange.status}`; artifact SHA-256 `{digest}`"

    def path(name: str) -> str:
        parsed = urlsplit(steps[name].url)
        return parsed.path + ("?" + parsed.query if parsed.query else "")

    parsed_base = urlsplit(proof.url)
    base_url = f"{parsed_base.scheme}://{parsed_base.netloc}"
    if any(f"{urlsplit(exchange.url).scheme}://{urlsplit(exchange.url).netloc}" != base_url
           for exchange in steps.values()):
        raise ValueError("Report proof spans multiple origins")

    poc = [
        "BASE_URL=" + json.dumps(base_url) + " ALICE_PASSWORD='...' BOB_PASSWORD='...' python3 - <<'PY'",
        "import json, os, urllib.error, urllib.request",
        "BASE = os.environ['BASE_URL'].rstrip('/')",
        "OWNER = " + json.dumps(candidate.owner_persona),
        "ATTACKER = " + json.dumps(candidate.attacker_persona),
        "OWNER_TENANT = " + json.dumps(owner_identity["tenant"]),
        "ATTACKER_TENANT = " + json.dumps(attacker_identity["tenant"]),
        "CANARY = " + json.dumps(result.protected_canary),
        "OWNER_PATH = " + json.dumps(path("owner_baseline")),
        "ATTACKER_PATH = " + json.dumps(path("attacker_baseline")),
        "WRONG_PATH = " + json.dumps(path("wrong_object_control")),
        "PROTECTED_PATH = " + json.dumps(path("protected_route_control")),
        "CANDIDATE_PATH = " + json.dumps(path("candidate_read")),
        "def send(method, path, token=None, payload=None):",
        "    body = json.dumps(payload).encode() if payload is not None else None",
        "    headers = {'Content-Type': 'application/json'} if body is not None else {}",
        "    if token: headers['Authorization'] = 'Bearer ' + token",
        "    req = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)",
        "    try:",
        "        with urllib.request.urlopen(req, timeout=10) as response:",
        "            return response.status, json.loads(response.read())",
        "    except urllib.error.HTTPError as error:",
        "        return error.code, json.loads(error.read())",
        "def login(persona, password):",
        "    status, data = send('POST', '/login', payload={'username': persona, 'password': password})",
        "    assert status == 200 and data['user'] == persona and data['token_type'] == 'Bearer'",
        "    return data['access_token']",
        "owner_token = login(OWNER, os.environ['ALICE_PASSWORD'])",
        "attacker_token = login(ATTACKER, os.environ['BOB_PASSWORD'])",
        "assert send('GET', '/api/me', owner_token) == (200, {'user': OWNER, 'tenant': OWNER_TENANT})",
        "assert send('GET', '/api/me', attacker_token) == (200, {'user': ATTACKER, 'tenant': ATTACKER_TENANT})",
        "owner_status, owner = send('GET', OWNER_PATH, owner_token)",
        "own_status, own = send('GET', ATTACKER_PATH, attacker_token)",
        "assert owner_status == own_status == 200 and owner['secret'] == CANARY",
        "assert owner['owner'] == OWNER and owner['tenant'] == OWNER_TENANT",
        "assert own['owner'] == ATTACKER and own['tenant'] == ATTACKER_TENANT",
        "assert own['secret'] != CANARY",
        "assert send('GET', WRONG_PATH, attacker_token)[0] == 404",
        "assert send('GET', CANDIDATE_PATH)[0] == 401",
        "assert send('GET', PROTECTED_PATH, attacker_token)[0] == 403",
        "status, foreign = send('GET', CANDIDATE_PATH, attacker_token)",
        "assert status == 200 and foreign == owner",
        "print('VERIFIED: attacker read the exact owner canary', CANARY)",
        "PY",
    ]

    return "\n".join(
        [
            "# Cross-tenant project read on isolated local target",
            "",
            "## Summary",
            "",
            "A user in tenant B can read tenant A's private project, including its controlled secret canary.",
            "",
            "## Impact",
            "",
            "The test proves cross-tenant confidentiality loss for this project object. It does not establish access to other objects or a production target.",
            "",
            "## Steps to reproduce",
            "",
            "1. Sign in as the owner and attacker test users through `POST /login`; retain their separate Bearer tokens.",
            "2. Read `GET /api/me` with each token and confirm the distinct users and tenants.",
            "3. Read the owner project with the owner token and record its ID, owner, tenant, and controlled canary.",
            "4. With the attacker token, request the protected route and the deliberately wrong object; confirm 403 and 404 respectively.",
            "5. With no token, request the candidate route; confirm 401.",
            f"6. With the attacker token, request `{proof.method} {proof.url}` and compare its owner, tenant, and canary to step 3.",
            "",
            "## Reproduction command",
            "",
            "Set the two disposable test-account passwords in the first line, then run this while the target is available:",
            "",
            "```bash",
            *poc,
            "```",
            "",
            "## Proof",
            "",
            f"Owner object: `{body['id']}`; owner: `{body['owner']}`; tenant: `{body['tenant']}`.",
            f"Controlled canary read by attacker: `{result.protected_canary}`.",
            *(evidence(name) for name in (
                "owner_baseline", "attacker_baseline", "wrong_object_control",
                "unauthenticated_control", "protected_route_control", "candidate_read",
            )),
            "",
            "## Remediation",
            "",
            "Bind the project lookup to the authenticated tenant and object owner on the server for every route variant; deny reads when either binding fails. Test both routes with two tenant identities.",
            "",
            "## Coverage limit",
            "",
            "This report covers one controlled access-control boundary in the isolated local target. Other vulnerability classes require their own target, controls, and independent verification.",
            "",
        ]
    )
