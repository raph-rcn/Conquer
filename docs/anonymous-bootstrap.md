# Reviewed anonymous first-origin bootstrap

`engagement-bootstrap` admits one anonymous `GET /` against one exact HTTPS
subdomain only. It uses the same digest-pinned, relay-only Docker worker,
lease-scoped RPC, one-use request grant, mandatory request marker, exact IP pins,
window, and encrypted artifact store as the authenticated live entry. It does
not load an account, log in, follow redirects, fetch discovered links or
scripts, create accounts, or contact Steam/Valve or another third party.

The [example JSON](../examples/anonymous-bootstrap.example.json) is deliberately
unrunnable. Supply a current reviewed subdomain, independently checked public
IP pins for every resolved answer, fresh ten-minute window, new engagement ID,
and exact required marker.
The code-pinned program profile is checked before any database migration, key
load, container start, or request. The config's declared profile hash cannot
authorize itself. The public program brief may change; its current terms must
be reviewed before using this path against a public origin.

```sh
swarm-harness engagement-bootstrap --database-url "$DATABASE_URL" \
  --schema public --config /path/to/reviewed-bootstrap.json \
  --program-profile engagements/skinclub-public.profile.json \
  --compose-file compose.local-live.yaml --project reviewedbootstrap01 \
  --pinned-image 'registry.example/worker@sha256:<prebuilt-manifest-digest>' \
  --artifact-root /private/conquer-artifacts \
  --artifact-key-file /private/conquer-artifact-key.bin
```

The controller admits a deterministic seed with one exact `GET /` allowlist,
one request budget, one attempt, no model spend and no child tickets. The
relay adds and checks the `X-Bug-Bounty` marker and requires **every** DNS
answer to match one of at most eight exact `/32` or `/128` pins. It rejects
out-of-scope, excluded, and ambiguous redirect locations. An in-scope 3xx is
returned only as response metadata; the worker never follows it. Ordinary
workers still reject 3xx responses. The relay never forwards another method
or URL. A missing or changed DNS answer fails closed; changed pins require a
newly reviewed config and engagement.
The CLI prints the relay's bounded decision code, status, and pinned IP for
this attempt. An out-of-scope redirect or scope denial becomes a `BLOCKED`
ticket; an untrustworthy transport outcome becomes `INCOMPLETE`. Neither
receives an observed-route artifact or an automatic retry.
The worker's direct network path remains isolated. The controller RPC accepts
one schema-checked redacted artifact; raw artifact upload is denied in this
mode.

The v2 artifact contains the status, selected pinned IP, content type, response
byte count and hash, plus a bounded redirect state. A same-origin `Location`
may yield a short allowlisted path such as `/en`; a query-bearing or otherwise
unsafe path is omitted. A 3xx body yields no HTML route hints. A nonredirect
HTML response may contribute at most 24 query-free, same-origin authentication
path hints from anchors or form actions. The artifact omits bodies, cookies, headers, query
values, third-party URLs and credentials. A form's `POST /login` action is a
**hint only**. It is not a POST permission, observed endpoint, working session,
or proof of authorization. The current bootstrap stores a body hash without
the body, so subsequent analysis cannot reconstruct or verify the exact HTML
content from this artifact alone. A trusted worker image and pinned relay are
part of its provenance; the controller does not independently parse the
origin response.

`tests/test_anonymous_bootstrap.py` covers config and artifact gates,
`tests/test_bootstrap_redirect_transport.py` proves same-origin 3xx capture
and off-scope redirect denial through the real local strict relay, and
`tests/test_anonymous_bootstrap_docker.py` runs the isolated worker against a
disposable local HTTP fixture. The redirect metadata change has not been
rerun against a public target. This one-GET path does not solve general
authentication or autonomous proof; the authenticated HTML route loop is a
separate reviewed opt-in.
