"""Local account bootstrap phases through the digest-pinned lease RPC worker.

The host retains mailbox access and the generated credential vault. One
transient account phase context is supplied only after a canonical lease is
checked; the worker has no mailbox, database, or artifact-key capability.
This is deliberately unavailable for non-loopback registration recipes.
"""

from __future__ import annotations

from dataclasses import dataclass

from .account_acquisition import (
    AccountRpcContext, BootstrapState, assess_account_bootstrap,
)
from .auth_discovery import AuthPlan
from .contracts import EngagementPolicy
from .isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker,
    IsolationUnavailable, RpcTicketModes,
)
from .isolated_rpc_controller import LeaseRpcAuthority
from .storage import PostgresStore, StoredTicket


@dataclass(frozen=True, slots=True)
class IsolatedLocalAccountPhaseFactory:
    policy: EngagementPolicy
    store: PostgresStore
    boundary: DockerComposeBoundary
    authority: LeaseRpcAuthority

    def __post_init__(self) -> None:
        if (type(self.store) is not PostgresStore
                or type(self.boundary) is not DockerComposeBoundary
                or type(self.authority) is not LeaseRpcAuthority
                or self.store.engagement_id != self.policy.engagement_id
                or self.authority.store is not self.store
                or self.authority.policy != self.policy
                or not self.authority.proxy.requires_grant
                or self.authority.relay_journal is not None
                or self.store.artifact_reader != self.authority.artifacts.get):
            raise IsolationUnavailable("Local account RPC needs one strict controller authority")

    def __call__(
        self, ticket: StoredTicket, context: AccountRpcContext, password: str,
    ) -> DockerComposeRpcLeaseWorker:
        if (type(context) is not AccountRpcContext or not password
                or ticket.mission.engagement_id != self.policy.engagement_id
                or assess_account_bootstrap(
                    self.policy, context.recipe,
                ).state is not BootstrapState.READY):
            raise IsolationUnavailable("Account phase lacks a reviewed local recipe")
        persona = ticket.mission.persona
        plan = AuthPlan(
            context.recipe.login_url, context.recipe.identity_url,
            {persona: context.recipe.expected_tenant},
            lambda selected: password if selected == persona else "",
            mode="bearer_json",
        )
        return DockerComposeRpcLeaseWorker(
            self.store, self.boundary, self.authority, plan,
            RpcTicketModes((), account_seeds={ticket.id: context}),
        )
