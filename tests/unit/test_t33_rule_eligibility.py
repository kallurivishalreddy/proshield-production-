"""T33 regression: detection-rule eligibility is conjunctive and capability-bound.

Requirement under test
----------------------
docs/PHASE 5/ProShield_T31-T190_Detailed_Hypothesis_Testing_Playbook.md,
parent T33 "Detection Rule Eligibility":

    "Change source family, capability, event type, required fields, and match
    condition independently. Only eligible rules should be evaluated; rule
    name/path resemblance alone is insufficient."

    Leaf hypotheses: T33-A-01 every declared predicate satisfied -> the
    intended rule evaluates and matches; T33-A-02 a wrong source family or
    capability excludes the rule; T33-A-03 a missing or wrongly typed required
    field cannot satisfy a predicate through coercion/defaulting; T33-A-04
    eligibility follows the configured lifecycle state and the captured
    effective version.

Why this file exists (the gap it closes)
----------------------------------------
T33 was executed as a *manual live harness* (scripts/t33_harness.py, records in
docs/PHASE 5/MANUAL TESTS/T33_EVIDENCE.jsonl). A manual harness proves the live
stack behaved correctly on one day; it is not durable regression coverage. If a
future change let a capability-owned rule fire for a foreign capability, or let
``SimpleRule.with_metadata`` lose the predicate, the live evidence would still
look green while the product silently regressed. These tests pin the same
semantics through the REAL composition (rule loader -> managed-rule lifecycle
sync -> RuleRegistry -> DetectionEngine) over a fake database, so they need no
MongoDB and run in the normal unit suite.

Layer note: nothing here talks to MongoDB, HTTP or the ingress boundary. The
live-boundary half of T33 (token-derived provenance, accepted event ids,
persistence, `rule.disable` over the wire) is evidenced by
``T33_EVIDENCE.jsonl`` run ``T33-RUN-20261029T1927Z``; these tests cover the
selection/evaluation half that must never regress.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.config import ProShieldConfig
from app.detection.engine import DetectionEngine
from app.persistence.rule_repository import RuleRepository
from app.pipeline.managed_rule_sync import ManagedRuleLifecycleSync
from app.rules.management.service import RuleManagementService
from app.rules.registry import RuleRegistry
from tests.unit._phase47_fakes import FakeDatabase


_NOW = datetime(2026, 10, 30, 12, 0, 0, tzinfo=timezone.utc)
_LIBRARY_SPECS = ("app.rules._library.nginx",)

RULE_ACCESS_DENIED = "NGINX-ACCESS-DENIED-001"
RULE_BRUTEFORCE = "NGINX-AUTH-BRUTEFORCE-001"
RULE_AUTH_FAILURE = "NGINX-AUTH-FAILURE-001"
RULE_RATE_LIMIT = "NGINX-RATE-LIMIT-001"
RULE_STATUS_ANOMALY = "NGINX-STATUS-ANOMALY-001"

ALL_NGINX_RULES = (
    RULE_ACCESS_DENIED,
    RULE_BRUTEFORCE,
    RULE_AUTH_FAILURE,
    RULE_RATE_LIMIT,
    RULE_STATUS_ANOMALY,
)


def _config() -> ProShieldConfig:
    return ProShieldConfig(
        env_name="test",
        log_level="WARNING",
        mongo_uri="mongodb://127.0.0.1:27017",
        mongo_db="test",
        mongo_collection_events="security_events",
    )


def _event(
    *,
    event_type: str,
    endpoint: str,
    status: Any = 404,
    source: str = "nginx",
    capability_id: Optional[str] = "cap-nginx",
    source_ip: str = "203.0.113.77",
    include_status: bool = True,
    override_details: Optional[Dict[str, Any]] = None,
):
    """Canonical event with the server-derived capability the ingress stamps."""
    from app.domain.security_event import (
        SecurityEvent,
        SecurityEventProvenance,
    )
    from app.domain.uuid7 import uuid7

    details: Dict[str, Any] = {"http_method": "GET"}
    if include_status:
        details["status_code"] = status
    if override_details:
        details.update(override_details)
    return SecurityEvent(
        event_id=str(uuid7()),
        event_time=_NOW,
        ingested_at=_NOW,
        source=source,
        event_type=event_type,
        source_ip=source_ip,
        endpoint=endpoint,
        asset="web-app",
        provenance=SecurityEventProvenance(
            collector=source,
            source_event_id="t33-evt-1",
            capability_id=capability_id,
        ),
        details=details,
    )


def _fired(registry: RuleRegistry, event) -> List[str]:  # noqa: ANN001
    """Rule ids that produced a detection for ``event``, sorted."""
    result = DetectionEngine(registry).run(event, now=_NOW)
    assert result.errors == (), result.errors
    return sorted(d.rule_id for d in result.detections)


def _eligible(
    registry: RuleRegistry, *, source: str, event_type: str,
    capability_id: Optional[str],
) -> List[str]:
    """The registry's applicability filter -- the eligibility oracle itself."""
    rules = registry.list_for_event(
        source, event_type, capability_id=capability_id,
    )
    return sorted(r.metadata.rule_id for r in rules)


class _Stack:
    """The real managed-rule composition over a fake database."""

    def __init__(self) -> None:
        self.db = FakeDatabase()
        self.config = _config()
        self.repository = RuleRepository(self.db, self.config)
        self.registry = RuleRegistry()
        from app.rules.loader import load_rules_from_specs

        load_rules_from_specs(self.registry, list(_LIBRARY_SPECS))
        self.service = RuleManagementService(
            repository=self.repository,
            registry=self.registry,
            config=self.config,
        )
        self.sync = ManagedRuleLifecycleSync(
            repository=self.repository,
            registry=self.registry,
            config=self.config,
            library_specs=_LIBRARY_SPECS,
        )
        self.seeded = self.sync.seed_builtins()
        self.sync.sync()


def _stack() -> _Stack:
    return _Stack()



# ===========================================================================
# T33-A-01 -- every declared eligibility predicate satisfied
# ===========================================================================
class TestAllPredicatesSatisfied:
    def test_eligible_set_for_nginx_request_blocked_is_the_three_rules(self) -> None:
        """The oracle itself: which rules the registry says are applicable."""
        stack = _stack()
        assert _eligible(
            stack.registry, source="nginx", event_type="request_blocked",
            capability_id="cap-nginx",
        ) == sorted([RULE_ACCESS_DENIED, RULE_BRUTEFORCE, RULE_STATUS_ANOMALY])

    def test_eligible_set_excludes_event_types_the_rule_does_not_declare(self) -> None:
        """AUTH-FAILURE-001 declares only authentication_failure."""
        stack = _stack()
        eligible = _eligible(
            stack.registry, source="nginx", event_type="request_blocked",
            capability_id="cap-nginx",
        )
        assert RULE_AUTH_FAILURE not in eligible
        assert RULE_RATE_LIMIT not in eligible

    def test_sensitive_path_4xx_matches_access_denied_only(self) -> None:
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=404,
        )
        assert _fired(stack.registry, event) == [RULE_ACCESS_DENIED]

    def test_eligible_but_non_matching_rules_do_not_fire(self) -> None:
        """Bruteforce + status-anomaly are ELIGIBLE here yet must not fire:
        404 is neither 401/403 nor 5xx, and /admin is not auth-shaped."""
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=404,
        )
        eligible = _eligible(
            stack.registry, source="nginx", event_type="request_blocked",
            capability_id="cap-nginx",
        )
        fired = _fired(stack.registry, event)
        assert set(fired) < set(eligible), (fired, eligible)
        assert RULE_BRUTEFORCE in eligible and RULE_BRUTEFORCE not in fired
        assert RULE_STATUS_ANOMALY in eligible
        assert RULE_STATUS_ANOMALY not in fired

    def test_detection_lineage_carries_event_rule_and_version(self) -> None:
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=404,
        )
        result = DetectionEngine(stack.registry).run(event, now=_NOW)
        assert len(result.detections) == 1
        detection = result.detections[0]
        assert detection.event_id == event.event_id
        assert event.event_id in detection.evidence_refs
        assert detection.rule_id == RULE_ACCESS_DENIED
        assert detection.rule_version == 1
        assert detection.category.value == "source_specific"


# ===========================================================================
# T33-A-02 -- wrong source family or capability
# ===========================================================================
class TestSourceAndCapabilityEligibility:
    def test_simulator_capability_is_ineligible_for_every_nginx_rule(self) -> None:
        stack = _stack()
        assert _eligible(
            stack.registry, source="simulator", event_type="request_blocked",
            capability_id="cap-simulator",
        ) == []

    def test_same_body_under_a_simulator_source_fires_nothing(self) -> None:
        """Bytes-identical body to the T33-A-01 positive control; only the
        authenticated source family / capability differs."""
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=404,
            source="simulator", capability_id="cap-simulator",
        )
        assert _fired(stack.registry, event) == []

    def test_capability_ownership_beats_the_legacy_source_string(self) -> None:
        """Rule owns cap-nginx, event carries cap-simulator: the source string
        ('nginx') must not rescue the rule."""
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=404,
            source="nginx", capability_id="cap-simulator",
        )
        assert _eligible(
            stack.registry, source="nginx", event_type="request_blocked",
            capability_id="cap-simulator",
        ) == []
        assert _fired(stack.registry, event) == []

    def test_unstamped_event_falls_back_to_the_source_string(self) -> None:
        """Documented dual-read during migration: no capability on the event ->
        the legacy sources[] match decides."""
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=404,
            capability_id=None,
        )
        assert _fired(stack.registry, event) == [RULE_ACCESS_DENIED]



# ===========================================================================
# T33-A-03 -- required-field omission / type mismatch
# ===========================================================================
class TestRequiredFieldHandling:
    def test_missing_status_code_does_not_match(self) -> None:
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin",
            include_status=False,
        )
        assert "status_code" not in event.details
        assert _fired(stack.registry, event) == []

    def test_string_status_code_is_not_coerced_into_a_match(self) -> None:
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status="404",
        )
        assert event.details["status_code"] == "404"
        assert _fired(stack.registry, event) == []

    def test_integer_status_code_still_matches(self) -> None:
        """Positive control: the two cases above must fail because of the
        predicate, not because the rule is broken."""
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=404,
        )
        assert _fired(stack.registry, event) == [RULE_ACCESS_DENIED]


# ===========================================================================
# T33-A-04 -- lifecycle state and captured effective version
# ===========================================================================
class TestRuleLifecycleEligibility:
    def test_disabled_rule_leaves_eligibility_and_fires_nothing(self) -> None:
        stack = _stack()
        stack.registry.set_enabled(RULE_ACCESS_DENIED, False, version=1)
        try:
            assert RULE_ACCESS_DENIED not in _eligible(
                stack.registry, source="nginx", event_type="request_blocked",
                capability_id="cap-nginx",
            )
            event = _event(
                event_type="request_blocked", endpoint="/admin", status=404,
            )
            assert _fired(stack.registry, event) == []
        finally:
            stack.registry.set_enabled(RULE_ACCESS_DENIED, True, version=1)

    def test_reenabled_rule_fires_at_the_same_version(self) -> None:
        stack = _stack()
        before = stack.registry.get(RULE_ACCESS_DENIED, 1)
        assert before is not None
        stack.registry.set_enabled(RULE_ACCESS_DENIED, False, version=1)
        stack.registry.set_enabled(RULE_ACCESS_DENIED, True, version=1)
        after = stack.registry.get(RULE_ACCESS_DENIED, 1)
        assert after is not None
        assert after.metadata.enabled is True
        assert after.metadata.version == before.metadata.version == 1
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=404,
        )
        result = DetectionEngine(stack.registry).run(event, now=_NOW)
        assert [d.rule_id for d in result.detections] == [RULE_ACCESS_DENIED]
        assert result.detections[0].rule_version == 1

    def test_exactly_one_version_of_each_rule_is_registered(self) -> None:
        stack = _stack()
        rules = stack.registry.list_all()
        for rule_id in ALL_NGINX_RULES:
            versions = sorted(
                r.metadata.version for r in rules if r.metadata.rule_id == rule_id
            )
            assert versions == [1], (rule_id, versions)



# ===========================================================================
# Challenge -- resemblance is not eligibility
# ===========================================================================
class TestResemblanceIsNotEligibility:
    def test_401_on_admin_matches_only_the_auth_failure_rule(self) -> None:
        """The endpoint *looks* like the sensitive-path rule's target, and the
        bruteforce rule is eligible for authentication_failure -- neither may
        fire."""
        stack = _stack()
        event = _event(
            event_type="authentication_failure", endpoint="/admin", status=401,
        )
        assert _eligible(
            stack.registry, source="nginx", event_type="authentication_failure",
            capability_id="cap-nginx",
        ) == sorted([RULE_AUTH_FAILURE, RULE_BRUTEFORCE])
        assert _fired(stack.registry, event) == [RULE_AUTH_FAILURE]

    def test_403_on_login_matches_only_the_bruteforce_rule(self) -> None:
        """Three rules are eligible for request_blocked; /login is not a
        sensitive path and 403 is not a 5xx."""
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/login", status=403,
        )
        assert _eligible(
            stack.registry, source="nginx", event_type="request_blocked",
            capability_id="cap-nginx",
        ) == sorted([RULE_ACCESS_DENIED, RULE_BRUTEFORCE, RULE_STATUS_ANOMALY])
        assert _fired(stack.registry, event) == [RULE_BRUTEFORCE]

    def test_401_on_signin_matches_exactly_two_rules(self) -> None:
        stack = _stack()
        event = _event(
            event_type="authentication_failure", endpoint="/api/v1/signin",
            status=401,
        )
        assert _fired(stack.registry, event) == sorted(
            [RULE_AUTH_FAILURE, RULE_BRUTEFORCE]
        )

    def test_429_on_admin_matches_only_the_rate_limit_rule(self) -> None:
        stack = _stack()
        event = _event(
            event_type="rate_limit_exceeded", endpoint="/admin", status=429,
        )
        assert _fired(stack.registry, event) == [RULE_RATE_LIMIT]

    def test_503_on_admin_matches_only_the_status_anomaly_rule(self) -> None:
        stack = _stack()
        event = _event(
            event_type="request_blocked", endpoint="/admin", status=503,
        )
        assert _fired(stack.registry, event) == [RULE_STATUS_ANOMALY]
