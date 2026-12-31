from __future__ import annotations

from decimal import Decimal
import hashlib
from pathlib import Path

import pytest

from swarm_harness.program_brief import (
    BriefGateDenied, ProgramProfile, load_trusted_skinclub_profile,
)


PROFILE = Path(__file__).resolve().parents[1] / "engagements" / "skinclub-public.profile.json"


def profile() -> ProgramProfile:
    return ProgramProfile.load(PROFILE)


def test_reviewed_profile_is_stable_and_separates_program_rules_from_local_caps() -> None:
    result = profile()
    assert result.sha256 == hashlib.sha256(PROFILE.read_bytes()).hexdigest()
    assert result.source_url == "https://bugcrowd.com/engagements/skinclub-public"
    assert result.dns_wildcards == (
        "*.skin.club", "*.cs2.club", "*.sc-auth.net", "*.usc-auth.net",
    )
    assert result.required_researcher_header == "X-Bug-Bounty"
    assert result.reward_eligible_email_domain == "bugcrowdninja.com"
    assert result.pilot.max_requests_per_second == Decimal("0.5")
    assert not result.pilot.allow_mutations
    assert load_trusted_skinclub_profile(PROFILE) == result


def test_only_exact_selected_https_subdomains_are_admitted() -> None:
    selected = profile().select_exact_origins((
        "https://apiv2.skin.club", "https://login.sc-auth.net:443",
    ))
    assert selected == ("https://apiv2.skin.club:443", "https://login.sc-auth.net:443")
    for rejected in (
        "https://skin.club", "https://cs2.club", "https://skin.club.evil.example",
        "https://steamcommunity.com", "http://api.skin.club",
        "https://api.skin.club:8443", "https://api.skin.club/path",
        "https://api.skin.club?next=1", "https://user@api.skin.club",
        "https://api.skin.club.", "https://api.skin.club/",
    ):
        with pytest.raises(BriefGateDenied):
            profile().select_exact_origins((rejected,))
    with pytest.raises(BriefGateDenied):
        profile().select_exact_origins(("https://api.skin.club", "https://api.skin.club:443"))


def test_header_and_pilot_bounds_are_fail_closed() -> None:
    result = profile()
    result.check_researcher_header({"X-Bug-Bounty": "CobaltStrike7"}, "CobaltStrike7")
    for headers in ({}, {"X-Bug-Bounty": "someoneelse"},
                    {"X-Bug-Bounty": "CobaltStrike7", "x-bug-bounty": "CobaltStrike7"}):
        with pytest.raises(BriefGateDenied):
            result.check_researcher_header(headers, "CobaltStrike7")
    run = dict(
        actions=("authenticate", "read", "reason"),
        methods=("GET", "HEAD", "POST"), max_requests=120,
        requests_per_second=Decimal("0.5"), burst=1, concurrency=2,
        model_cost_usd=Decimal("0.25"), allow_mutations=False,
    )
    result.check_pilot_bounds(**run)
    for change in (
        {"actions": ("read", "trade")}, {"methods": ("GET", "DELETE")},
        {"max_requests": 121}, {"requests_per_second": Decimal("0.6")},
        {"burst": 2}, {"concurrency": 3},
        {"model_cost_usd": Decimal("0.251")}, {"allow_mutations": True},
    ):
        with pytest.raises(BriefGateDenied):
            result.check_pilot_bounds(**{**run, **change})


def test_rejects_profile_expansion_or_changed_prohibitions(tmp_path: Path) -> None:
    import json

    data = json.loads(PROFILE.read_text())
    data["dns_wildcards"].append("*.example.com")
    other = tmp_path / "different.json"
    other.write_text(json.dumps(data))
    assert ProgramProfile.load(other).sha256 != profile().sha256
    with pytest.raises(BriefGateDenied, match="code-pinned"):
        load_trusted_skinclub_profile(other)
    data["local_pilot_defaults"]["allow_mutations"] = True
    other.write_text(json.dumps(data))
    with pytest.raises(BriefGateDenied):
        ProgramProfile.load(other)
