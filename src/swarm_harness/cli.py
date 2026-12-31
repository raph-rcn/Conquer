"""Command line entry points for the isolated proof path and migrations."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
from decimal import Decimal

from .evaluation import run_local_comparison
from .heldout_benchmark import run_heldout_approval_suite, run_heldout_suite
from .heldout_runner import run_heldout_access
from .business_pipeline import run_business_pipeline
from .input_pipeline import run_input_pipeline
from .client_pipeline import run_local_client_pipeline
from .file_pipeline import run_local_file_demo
from .protocol_pipeline import run_protocol_pipeline
from .race_pipeline import run_local_race_demo
from .local_demo import run_local_demo
from .dashboard import create_dashboard_server
from .dashboard_source import PostgresDashboardSource
from .storage import PostgresStore
from .storage import migrate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="swarm-harness")
    subcommands = parser.add_subparsers(dest="command", required=True)
    demo = subcommands.add_parser("local-demo", help="Run the PostgreSQL backed local proof slice")
    demo.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    demo.add_argument("--output-dir", default="artifacts")
    demo.add_argument("--schema")
    migration = subcommands.add_parser("migrate", help="Apply packaged PostgreSQL migrations")
    migration.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    migration.add_argument("--schema", default="public")
    dashboard = subcommands.add_parser("serve-dashboard", help="Serve read-only engagement state on loopback")
    dashboard.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    dashboard.add_argument("--engagement-id", required=True)
    dashboard.add_argument("--schema", default="public")
    dashboard.add_argument("--host", default="127.0.0.1")
    dashboard.add_argument("--port", type=int, default=8765)
    evaluation = subcommands.add_parser("evaluate-local", help="Run paired local dispatch evaluation")
    evaluation.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    evaluation.add_argument("--output-dir", default="artifacts/evaluation")
    evaluation.add_argument("--protected-control", action="store_true")
    evaluation.add_argument("--decoy-control", action="store_true")
    evaluation.add_argument("--inject-transient-fault", action="store_true")
    heldout = subcommands.add_parser(
        "evaluate-heldout-local",
        help="Run matched randomized local discovery and proof cases",
    )
    heldout.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    heldout.add_argument("--output-dir", default="artifacts/heldout")
    heldout.add_argument("--seed", type=int, action="append", dest="seeds")
    heldout.add_argument("--dynamic-workers", type=int, default=3)
    heldout.add_argument("--request-cap", type=int)
    heldout.add_argument("--approval-suite", action="store_true",
                         help="Use the local controlled-approval variants (default cap 160)")
    heldout.add_argument("--deadline-seconds", type=float, default=120.0)
    heldout.add_argument("--inject-pre-request-crash", action="store_true")
    business = subcommands.add_parser("business-local", help="Run the local credit replay proof pipeline")
    business.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    business.add_argument("--output-dir", default="artifacts/business")
    business.add_argument("--schema")
    business.add_argument("--protected-control", action="store_true")
    business.add_argument("--wrong-verifier-credit-amount", type=int)
    business.add_argument("--invalid-cleanup-token", action="store_true")
    race = subcommands.add_parser("race-local", help="Run the local, independently verified credit race")
    race.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    race.add_argument("--output-dir", default="artifacts/race")
    race.add_argument("--schema")
    race.add_argument("--invalid-cleanup-token", action="store_true")
    race.add_argument("--invalid-verifier-cleanup-token", action="store_true")
    input_local = subcommands.add_parser("input-local", help="Run the local, independently verified search proof")
    input_local.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    input_local.add_argument("--output-dir", default="artifacts/input")
    input_local.add_argument("--schema")
    input_local.add_argument("--protected-control", action="store_true")
    input_local.add_argument("--false-positive-control", action="store_true")
    input_local.add_argument("--verifier-false-positive-control", action="store_true")
    client_local = subcommands.add_parser("client-local", help="Run the fixed loopback browser proof (Chrome required)")
    client_local.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    client_local.add_argument("--output-dir", default="artifacts/client")
    client_local.add_argument("--schema")
    client_local.add_argument("--protected-control", action="store_true")
    client_local.add_argument("--verifier-denial-control", action="store_true")
    file_local = subcommands.add_parser("file-local", help="Run the local, independently verified file overwrite proof")
    file_local.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    file_local.add_argument("--output-dir", default="artifacts/file")
    file_local.add_argument("--schema")
    file_local.add_argument("--protected-control", action="store_true")
    file_local.add_argument("--invalid-cleanup-token", action="store_true")
    protocol = subcommands.add_parser("protocol-local", help="Run the local, independently verified SSE authorization proof")
    protocol.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    protocol.add_argument("--output-dir", default="artifacts/protocol")
    protocol.add_argument("--schema")
    protocol.add_argument("--protected-control", action="store_true")
    protocol.add_argument("--verifier-denial-control", action="store_true")
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error("--database-url or DATABASE_URL is required")
    if args.command == "migrate":
        migrate(args.database_url, args.schema)
        return 0
    if args.command == "serve-dashboard":
        source = PostgresDashboardSource(
            PostgresStore(args.database_url, args.engagement_id, args.schema),
        )
        server = create_dashboard_server(source, args.host, args.port)
        print(f"Dashboard listening on http://{args.host}:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    if args.command == "evaluate-local":
        comparison = run_local_comparison(
            args.database_url, args.output_dir,
            vulnerable=not args.protected_control,
            tamper_foreign_canary=args.decoy_control,
            inject_transient_fault=args.inject_transient_fault,
        )
        print(json.dumps(asdict(comparison), default=str, sort_keys=True))
        return 0
    if args.command == "evaluate-heldout-local":
        suite = (run_heldout_approval_suite if args.approval_suite else run_heldout_suite)(
            args.database_url, Path(args.output_dir), run_heldout_access,
            seeds=tuple(args.seeds or (7,)),
            dynamic_workers=args.dynamic_workers,
            deadline_seconds=args.deadline_seconds,
            request_cap=(args.request_cap if args.request_cap is not None
                         else 160 if args.approval_suite else 80),
            model_cap=Decimal("0"),
            fault="worker_crash" if args.inject_pre_request_crash else None,
        )
        print(json.dumps(asdict(suite), default=str, sort_keys=True))
        return 0
    if args.command == "business-local":
        result = run_business_pipeline(
            args.database_url, args.output_dir, schema=args.schema,
            candidate_route=("/api/credits/claim" if args.protected_control
                             else "/api/credits/claim/vulnerable"),
            verifier_credit_amount=args.wrong_verifier_credit_amount,
            invalid_cleanup_token=args.invalid_cleanup_token,
        )
        print(json.dumps(asdict(result), default=str, sort_keys=True))
        return 0
    if args.command == "race-local":
        result = run_local_race_demo(
            args.database_url, args.output_dir, schema=args.schema,
            invalid_cleanup_token=args.invalid_cleanup_token,
            invalid_verifier_cleanup_token=args.invalid_verifier_cleanup_token,
        )
        print(json.dumps(asdict(result), default=str, sort_keys=True))
        return 0
    if args.command == "input-local":
        result = run_input_pipeline(
            args.database_url, args.output_dir, schema=args.schema,
            candidate_route=("/api/search/protected" if args.protected_control
                             else "/api/search/vulnerable"),
            force_false_positive=args.false_positive_control,
            false_positive_after_hunt=args.verifier_false_positive_control,
        )
        print(json.dumps(asdict(result), default=str, sort_keys=True))
        return 0
    if args.command == "client-local":
        result = run_local_client_pipeline(
            args.database_url, args.output_dir, schema=args.schema,
            protected_renderer=args.protected_control,
            renderer_fixed_after_hunt=args.verifier_denial_control,
        )
        print(json.dumps(asdict(result), default=str, sort_keys=True))
        return 0
    if args.command == "file-local":
        result = run_local_file_demo(
            args.database_url, args.output_dir, schema=args.schema,
            candidate_route=("/api/files/upload/protected" if args.protected_control
                             else "/api/files/upload/vulnerable"),
            invalid_cleanup_token=args.invalid_cleanup_token,
        )
        print(json.dumps({
            "schema": result.schema,
            "engagement_id": result.engagement_id,
            "output_dir": str(result.output_dir),
            "artifact_key_path": str(result.artifact_key_path),
            "final_owner_marker_restored": result.final_owner_marker == result.expected_owner_marker,
            "pipeline": asdict(result.pipeline),
        }, default=str, sort_keys=True))
        return 0
    if args.command == "protocol-local":
        result = run_protocol_pipeline(
            args.database_url, args.output_dir, schema=args.schema,
            cross_tenant_sse_enabled=not args.protected_control,
            disable_after_hunt=args.verifier_denial_control,
        )
        print(json.dumps(asdict(result), default=str, sort_keys=True))
        return 0
    result = run_local_demo(args.database_url, args.output_dir, args.schema)
    print(json.dumps({
        "schema": result.schema,
        "engagement_id": result.engagement_id,
        "workflow_status": result.workflow_status.value,
        "hunt_status": result.hunt_status.value,
        "candidate_status": result.candidate_status.value,
        "workflow_capture_count": result.workflow_capture_count,
        "workflow_transition_count": result.workflow_transition_count,
        "egress_forwarded": result.egress_forwarded,
        "requests_reserved": result.requests_reserved,
        "request_limit": result.request_limit,
        "report_path": str(result.report_path.resolve()),
        "queue_state": result.summary.state.value,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
