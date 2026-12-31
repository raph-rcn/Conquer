# Worker result detail privacy boundary

The local authorization hunter, persona baseline and workflow worker no longer
persist exception messages in `WorkerResult.detail`. The authenticated JSON and
HTML discovery workers and local account phase worker now use fixed phase
context and controller-owned error categories. A numeric `Retry-After` is
retained for rate limiting; captured exchanges remain in their evidence
artifacts. Credential callback failures and container launch/I/O errors are
converted to fixed categories before they reach durable failure events.

The coordinator also records only fixed categories for exceptions. The
isolated worker result parser validates, then discards, worker-supplied freeform
`detail` and persists a fixed verdict summary. This prevents a worker from
placing a credential, signed URL or raw response in that particular field.

This is a narrow hardening step. Other workers and verifiers still return
exception text or worker-supplied descriptions. Review `input_pipeline.py`,
`protocol_pipeline.py`, `client_pipeline.py`, `file_pipeline.py`, and
`business_pipeline.py` before using their detail fields with live credentials.
Isolated `help_requests.question`, candidate effect text, child ticket prose,
mission URLs and evidence artifacts remain separate sensitive paths. The store
has no general content sanitizer. UI and exports must treat those fields as
role-restricted operational records.
