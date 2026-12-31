# RouterHub synthetic provider pilot

`run_synthetic_routerhub_probe` makes one real, bounded RouterHub Chat
Completions call through the existing `RouterHubChatAdapter`. It is a provider
connectivity and spend-accounting check. It sends a fixed synthetic planning
summary and one synthetic artifact digest; it sends no target capture,
credential, account identifier, or live engagement data. A returned proposal
label cannot admit a ticket, execute a tool, or change a finding.

The probe creates a fresh PostgreSQL engagement, a non-replayable reasoning
ticket, a lease-bound synthetic artifact, and a model spend reservation. It
also requires a private append-only `LocalModelWallet` shared by all local
engagements. The wallet reserves before the paid request; an uncertain result
keeps that full reservation charged. A partial or malformed ledger fails
closed. It enforces the user's $3 local aggregate cap across processes on one
machine, provided every paid call uses the wrapper. It is not a distributed
wallet or a replacement for checking the provider's actual bill. The first
pilot call predates the wallet; seed its $0.00021120 settled charge once in a
private wallet before further paid requests.

Its default local cap is $0.001 for one call; the function rejects a cap above
$0.01. The adapter requests at most 512 output tokens and reserves against a
2,048-token conservative input ceiling. It does not retry an uncertain paid
call. A provider response with missing usage stops the engagement and leaves
the reservation outstanding for reconciliation. The local cap is not a
provider-side billing guarantee.

`load_routerhub_api_key` accepts `ROUTERHUB_API_KEY` or the existing Hermes
RouterHub variable, either from the process environment or an explicitly
selected local dotenv file. It parses only exact assignments and never
evaluates shell syntax. Keep the file ignored and private. The key is passed
only to the adapter and never appears in result objects or stored artifacts.

The tariff must be independently checked within 24 hours of a paid call.
[RouterHub's API documentation](https://routerhub.si/docs) specifies
`POST /v1/chat/completions` with Bearer authentication. Its
[DeepSeek variant guide](https://routerhub.si/guides/deepseek-uncensored)
listed `deepseek-v4.1-flash-1214-abliterated` at $0.10 per million fresh input
tokens, $0.03 per million cached input tokens, and $0.55 per million output
tokens when checked on 2026-12-31. These prices are not refreshed
automatically. `ModelTariff.verified_at` records the operator's verification
time and the adapter rejects a tariff older than one day.

The first actual request on 2026-12-31 returned a schema-valid `defer`
suggestion: 187 prompt tokens, 350 completion tokens, $0.00021120 settled,
zero outstanding reservation, under a $0.001 local cap. The PostgreSQL audit
is retained in schema `routerhub_pilot_b03b80074f054e2ca4736c8a7e0cb869`
on the local test database. The result says nothing about model planning
quality; no target action or vulnerability test occurred.

The callable hook for a CLI or controller is:

```python
run_synthetic_routerhub_probe(
    dsn, output_dir, api_key=load_routerhub_api_key(env_file),
    tariff=operator_verified_tariff,
    wallet=LocalModelWallet(output_dir / "routerhub-wallet.jsonl", Decimal("3")),
)
```

The pilot does not connect RouterHub to the isolated worker coordinator, use
real engagement summaries, or establish that a model proposal improves
coverage or proof quality. Those require task-specific held-out evaluation,
a production redaction boundary, and a controller-only egress path.
