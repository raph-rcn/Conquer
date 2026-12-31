# Bounded model proposal adapter

`RouterHubChatAdapter` is a replaceable control-plane proposal path. A model
may return a concise suggestion referencing only supplied evidence IDs and an
allowed proposal label. It cannot admit a ticket, execute an HTTP request,
change a finding status, or provide verification. Only synthetic summaries are
accepted by this milestone; caller classification is not a production
redaction boundary.
Each call requires at least one syntactically valid SHA-256 evidence reference;
this adapter does not resolve it against the artifact store. The separate
local planning lane now verifies lease and prerequisite provenance before its
deterministic mock proposal; RouterHub remains unconnected to that lane.

The exact model ID in note0 is
`deepseek-v4.1-flash-1214-abliterated`. RouterHub's
[Chat Completions documentation](https://routerhub.si/docs),
[DeepSeek guide](https://routerhub.si/guides/deepseek?model=deepseek-v4.1-flash),
[variant guide](https://routerhub.si/guides/deepseek-uncensored), and
[model catalogue](https://routerhub.si/models) were opened on 2026-12-31.
They show `POST https://routerhub.si/v1/chat/completions`, Bearer key
authentication, an explicit `max_tokens`, and the listed Flash 1214 Abliterated
rates of $0.10 per million fresh input tokens, $0.03 per million cached input
tokens, and $0.55 per million output tokens. Rates and model IDs can change;
the adapter requires an explicit tariff verified within one day for real
RouterHub calls. Local mock calls use the supplied test tariff.

Before a request, the adapter requires a live PostgreSQL ticket lease with
`routerhub_chat` and `reason` admitted. It reserves a conservative cost using
configured input and output token ceilings under the ticket and engagement
spend caps. It sends a small, nonstreaming request with no automatic retry.
On a response with valid usage, it settles the actual token cost, including
reported cached input. The returned object contains only a schema-checked
suggestion, reported usage, charged amount, model ID, and request ID. Raw
prompts, raw replies, and any `reasoning_content` field are not persisted by
this adapter. A duplicate reservation key cannot trigger a second request.

A provider timeout, missing/malformed usage, model mismatch, or reported
usage beyond the reserved ceilings stops the engagement and leaves the
reservation outstanding for reconciliation. This is intentionally conservative:
RouterHub's own docs state that output may exceed the requested limit and
in-flight billing may exceed an estimate or key limit. A local reservation is
not a provider-enforced hard cap. Production use needs an external data
handling policy, provider-side key spend limits, usage reconciliation, model
selection evaluation, and an isolated controller egress path.

One paid synthetic RouterHub request has now been made through a distinct,
one-call pilot with a $0.001 local cap. It returned a valid `defer` label and
settled $0.00021120; it did not inspect a live target or join the local
planning lane. See [RouterHub synthetic provider pilot](routerhub-live-pilot.md).
The focused adapter tests use a local HTTP mock plus PostgreSQL and cover a settled
suggestion, duplicate suppression, unsupported or evidence-free proposal
rejection with charged usage, missing usage quarantine, output overage
quarantine, malformed HTTP response handling, and a mismatched reported model:

```bash
TEST_DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  PYTHONPATH=src .venv/bin/pytest -q tests/test_model_adapter.py
```
