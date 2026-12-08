"""Contracts for atomic vacuum-furnace rule switching and verifiable receipts.

A *rule bundle* is the complete, immutable set of parameters that governs one
retrieval/calibration generation: the leak-rate upper limit, the two-path RRF
recall weights / fusion knob / IPS exposure policy, and the calibrator
weights/temperature/numerical epsilon.  Every switch or rollback publishes a
``RuleBundle`` and issues a ``RuleSwitchReceipt`` whose slot lists are always
reconciled against the live slot registry plus the revocation tombstone store.

A late *leak-rate recheck* (``LeakRecheckRecord``) is evaluated against the
bundle that is currently in force; its ``RecheckReceipt`` records the governed
schedules and a counterfactual comparison against any other known rule
fingerprint so that "same measurement, different limits" conclusions stay
auditable.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

LEAK_LIMIT_KEY = "max_leak_rate_pa_per_h"
RRF_K_KEY = "rrf_k"
HOTZONE_WEIGHT_KEY = "hotzone_weight"
SPARSE_WEIGHT_KEY = "sparse_weight"
IPS_GAMMA_KEY = "ips_decay_gamma"
IPS_MIN_PROPENSITY_KEY = "ips_min_propensity"
CALIB_TEMPERATURE_KEY = "calibrator_temperature"
WELFORD_EPS_KEY = "welford_eps"
FEATURE_WEIGHTS_KEY = "feature_weights"
POLICY_VERSION_KEY = "policy_version"

CALIBRATION_FEATURE_KEYS: tuple[str, ...] = (
    "thermal_match",
    "vacuum_margin",
    "fixture_utilization",
    "leak_safety_margin",
)

DEFAULT_FEATURE_WEIGHTS: dict[str, float] = {
    "thermal_match": 0.35,
    "vacuum_margin": 0.28,
    "fixture_utilization": 0.17,
    "leak_safety_margin": 0.20,
}

DEFAULT_RULE_PARAMS: dict[str, Any] = {
    POLICY_VERSION_KEY: "2026.12-vac-v1",
    LEAK_LIMIT_KEY: 0.67,
    RRF_K_KEY: 60,
    HOTZONE_WEIGHT_KEY: 0.62,
    SPARSE_WEIGHT_KEY: 0.38,
    IPS_GAMMA_KEY: 0.35,
    IPS_MIN_PROPENSITY_KEY: 0.15,
    CALIB_TEMPERATURE_KEY: 1.25,
    WELFORD_EPS_KEY: 1e-8,
    FEATURE_WEIGHTS_KEY: dict(DEFAULT_FEATURE_WEIGHTS),
}

#: Tombstone provenance marks that are owned by threshold rule changes.
RULE_PROVENANCE_REASONS = frozenset({"rule_threshold_tightened", "rule_threshold_relaxed"})
RULE_SWITCH_INCIDENT_PREFIX = "RULE-SWITCH:"
RECHECK_INCIDENT_PREFIX = "RECHECK:"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(payload: Any) -> bytes:
    """Deterministic canonical JSON encoding used for fingerprints/hashes."""
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=_json_default,
    ).encode("utf-8")


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (tuple, set, frozenset)):
        return sorted(obj, key=lambda item: str(item))
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    return str(obj)


def sha256_hex(payload: Any) -> str:
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def _finite_float(value: Any, name: str, *, positive: bool = False, non_negative: bool = False) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a number, got bool")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number, got {value!r}") from exc
    if not math.isfinite(parsed):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if positive and parsed <= 0.0:
        raise ValueError(f"{name} must be > 0, got {parsed}")
    if non_negative and parsed < 0.0:
        raise ValueError(f"{name} must be >= 0, got {parsed}")
    return parsed


def normalize_feature_weights(raw: Any) -> dict[str, float]:
    """Merge supplied feature weights over defaults and validate every key."""
    weights = dict(DEFAULT_FEATURE_WEIGHTS)
    if raw is None:
        return weights
    if not isinstance(raw, Mapping):
        raise ValueError("feature_weights must be an object keyed by feature name")
    for key, value in raw.items():
        name = str(key)
        if name not in CALIBRATION_FEATURE_KEYS:
            raise ValueError(f"unknown calibration feature weight: {name}")
        weights[name] = _finite_float(value, f"feature_weights.{name}", non_negative=True)
    return {key: float(weights[key]) for key in CALIBRATION_FEATURE_KEYS}


def normalize_rule_params(mapping: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate and normalize the rule-bearing subset of a policy mapping."""
    source: Mapping[str, Any] = mapping or {}
    params: dict[str, Any] = {
        POLICY_VERSION_KEY: str(source.get(POLICY_VERSION_KEY, DEFAULT_RULE_PARAMS[POLICY_VERSION_KEY])).strip()
        or DEFAULT_RULE_PARAMS[POLICY_VERSION_KEY],
        LEAK_LIMIT_KEY: _finite_float(
            source.get(LEAK_LIMIT_KEY, DEFAULT_RULE_PARAMS[LEAK_LIMIT_KEY]),
            LEAK_LIMIT_KEY,
            positive=True,
        ),
        RRF_K_KEY: max(1, int(source.get(RRF_K_KEY, DEFAULT_RULE_PARAMS[RRF_K_KEY]))),
        HOTZONE_WEIGHT_KEY: _finite_float(
            source.get(HOTZONE_WEIGHT_KEY, DEFAULT_RULE_PARAMS[HOTZONE_WEIGHT_KEY]),
            HOTZONE_WEIGHT_KEY,
            positive=True,
        ),
        SPARSE_WEIGHT_KEY: _finite_float(
            source.get(SPARSE_WEIGHT_KEY, DEFAULT_RULE_PARAMS[SPARSE_WEIGHT_KEY]),
            SPARSE_WEIGHT_KEY,
            positive=True,
        ),
        IPS_GAMMA_KEY: _finite_float(
            source.get(IPS_GAMMA_KEY, DEFAULT_RULE_PARAMS[IPS_GAMMA_KEY]),
            IPS_GAMMA_KEY,
            non_negative=True,
        ),
        IPS_MIN_PROPENSITY_KEY: _finite_float(
            source.get(IPS_MIN_PROPENSITY_KEY, DEFAULT_RULE_PARAMS[IPS_MIN_PROPENSITY_KEY]),
            IPS_MIN_PROPENSITY_KEY,
            positive=True,
        ),
        CALIB_TEMPERATURE_KEY: _finite_float(
            source.get(CALIB_TEMPERATURE_KEY, DEFAULT_RULE_PARAMS[CALIB_TEMPERATURE_KEY]),
            CALIB_TEMPERATURE_KEY,
            positive=True,
        ),
        WELFORD_EPS_KEY: _finite_float(
            source.get(WELFORD_EPS_KEY, DEFAULT_RULE_PARAMS[WELFORD_EPS_KEY]),
            WELFORD_EPS_KEY,
            positive=True,
        ),
        FEATURE_WEIGHTS_KEY: normalize_feature_weights(source.get(FEATURE_WEIGHTS_KEY)),
    }
    if params[IPS_MIN_PROPENSITY_KEY] > 1.0:
        raise ValueError(f"{IPS_MIN_PROPENSITY_KEY} must be <= 1.0")
    return params


def rule_fingerprint(params: Mapping[str, Any]) -> str:
    """Stable SHA-256 over the normalized rule parameters (generation-independent)."""
    normalized = normalize_rule_params(params)
    return sha256_hex({"rule_params": normalized})


@dataclass(frozen=True)
class RuleBundle:
    """An immutable, version-pinned set of all scoring/recall/calibration rules."""

    policy_version: str
    max_leak_rate_pa_per_h: float
    rrf_k: int
    hotzone_weight: float
    sparse_weight: float
    ips_decay_gamma: float
    ips_min_propensity: float
    calibrator_temperature: float
    welford_eps: float
    feature_weights: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_FEATURE_WEIGHTS))
    rule_fingerprint: str = ""
    config_hash: str = ""
    version_seq: int = 0
    rule_revision: int = 0

    @classmethod
    def from_policy_mapping(
        cls,
        mapping: Mapping[str, Any] | None,
        *,
        config_hash: str = "",
        version_seq: int = 0,
        rule_revision: int = 0,
    ) -> "RuleBundle":
        params = normalize_rule_params(mapping)
        fp = rule_fingerprint(params)
        return cls(
            policy_version=params[POLICY_VERSION_KEY],
            max_leak_rate_pa_per_h=params[LEAK_LIMIT_KEY],
            rrf_k=params[RRF_K_KEY],
            hotzone_weight=params[HOTZONE_WEIGHT_KEY],
            sparse_weight=params[SPARSE_WEIGHT_KEY],
            ips_decay_gamma=params[IPS_GAMMA_KEY],
            ips_min_propensity=params[IPS_MIN_PROPENSITY_KEY],
            calibrator_temperature=params[CALIB_TEMPERATURE_KEY],
            welford_eps=params[WELFORD_EPS_KEY],
            feature_weights=dict(params[FEATURE_WEIGHTS_KEY]),
            rule_fingerprint=fp,
            config_hash=config_hash,
            version_seq=int(version_seq),
            rule_revision=int(rule_revision),
        )

    def bind(self, *, config_hash: str, version_seq: int) -> "RuleBundle":
        """Return a copy bound to a concrete generation hash/version (same rules)."""
        return RuleBundle(
            policy_version=self.policy_version,
            max_leak_rate_pa_per_h=self.max_leak_rate_pa_per_h,
            rrf_k=self.rrf_k,
            hotzone_weight=self.hotzone_weight,
            sparse_weight=self.sparse_weight,
            ips_decay_gamma=self.ips_decay_gamma,
            ips_min_propensity=self.ips_min_propensity,
            calibrator_temperature=self.calibrator_temperature,
            welford_eps=self.welford_eps,
            feature_weights=dict(self.feature_weights),
            rule_fingerprint=self.rule_fingerprint,
            config_hash=config_hash,
            version_seq=int(version_seq),
            rule_revision=self.rule_revision,
        )

    def to_policy_dict(self) -> dict[str, Any]:
        """Full rule-bearing mapping persisted into generation history metadata."""
        return {
            POLICY_VERSION_KEY: self.policy_version,
            LEAK_LIMIT_KEY: self.max_leak_rate_pa_per_h,
            RRF_K_KEY: self.rrf_k,
            HOTZONE_WEIGHT_KEY: self.hotzone_weight,
            SPARSE_WEIGHT_KEY: self.sparse_weight,
            IPS_GAMMA_KEY: self.ips_decay_gamma,
            IPS_MIN_PROPENSITY_KEY: self.ips_min_propensity,
            CALIB_TEMPERATURE_KEY: self.calibrator_temperature,
            WELFORD_EPS_KEY: self.welford_eps,
            FEATURE_WEIGHTS_KEY: dict(self.feature_weights),
        }

    def recall_params(self) -> dict[str, Any]:
        return {
            RRF_K_KEY: self.rrf_k,
            HOTZONE_WEIGHT_KEY: self.hotzone_weight,
            SPARSE_WEIGHT_KEY: self.sparse_weight,
            IPS_GAMMA_KEY: self.ips_decay_gamma,
            IPS_MIN_PROPENSITY_KEY: self.ips_min_propensity,
        }

    def calibration_params(self) -> dict[str, Any]:
        return {
            FEATURE_WEIGHTS_KEY: dict(self.feature_weights),
            CALIB_TEMPERATURE_KEY: self.calibrator_temperature,
            WELFORD_EPS_KEY: self.welford_eps,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "rule_revision": self.rule_revision,
            "rule_fingerprint": self.rule_fingerprint,
            "config_hash": self.config_hash,
            "version_seq": self.version_seq,
            LEAK_LIMIT_KEY: self.max_leak_rate_pa_per_h,
            **self.recall_params(),
            **self.calibration_params(),
        }


@dataclass(frozen=True)
class SlotExitEvidence:
    """Per-slot evidence that a schedule left the retrievable/calibratable set."""

    slot_id: str
    furnace_id: str
    leak_rate_pa_per_h: float
    threshold_before_pa_per_h: float
    threshold_after_pa_per_h: float
    exceed_by_pa_per_h: float
    source: str = "slot_baseline_leak_rate"

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "furnace_id": self.furnace_id,
            "leak_rate_pa_per_h": round(self.leak_rate_pa_per_h, 9),
            "threshold_before_pa_per_h": self.threshold_before_pa_per_h,
            "threshold_after_pa_per_h": self.threshold_after_pa_per_h,
            "exceed_by_pa_per_h": round(self.exceed_by_pa_per_h, 9),
            "source": self.source,
        }


@dataclass(frozen=True)
class ReconciliationReport:
    """Comparison between a receipt's claimed schedule set and the live stores."""

    receipt_queryable_slot_ids: tuple[str, ...]
    live_queryable_slot_ids: tuple[str, ...]
    matches_live: bool
    missing_from_live: tuple[str, ...]
    extra_in_live: tuple[str, ...]
    compared_at_utc: str
    slot_registry: str = "FurnaceDeltaStreamService.current_slots"
    tombstone_store: str = "LeakRateRevokerService.active_tombstones"
    bitmap_index: str = "TempZoneBitmapIndexService.active_slot_records"

    def to_dict(self) -> dict[str, Any]:
        return {
            "matches_live": self.matches_live,
            "receipt_queryable_count": len(self.receipt_queryable_slot_ids),
            "live_queryable_count": len(self.live_queryable_slot_ids),
            "receipt_queryable_slot_ids": list(self.receipt_queryable_slot_ids),
            "live_queryable_slot_ids": list(self.live_queryable_slot_ids),
            "missing_from_live": list(self.missing_from_live),
            "extra_in_live": list(self.extra_in_live),
            "compared_at_utc": self.compared_at_utc,
            "sources": {
                "slot_registry": self.slot_registry,
                "tombstone_store": self.tombstone_store,
                "bitmap_index": self.bitmap_index,
            },
        }


@dataclass(frozen=True)
class RuleSwitchReceipt:
    """Verifiable receipt for a rule switch (tightening, relaxation, or rollback)."""

    receipt_id: str
    kind: str
    issued_utc: str
    accepted: bool
    status_code: str
    expected_version: int | None
    from_version_seq: int
    to_version_seq: int
    from_bundle: RuleBundle
    to_bundle: RuleBundle
    evaluated_slot_count: int
    exited_evidence: tuple[SlotExitEvidence, ...]
    exited_slot_ids: tuple[str, ...]
    lifted_slot_ids: tuple[str, ...]
    restored_slot_ids: tuple[str, ...]
    already_revoked_slot_ids: tuple[str, ...]
    queryable_slot_ids: tuple[str, ...]
    exclusion_verification: dict[str, Any]
    reconciliation: ReconciliationReport
    ledger: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    message: str = ""
    receipt_hash: str = ""
    # Pointer to the ledger event that published this receipt itself; not
    # covered by receipt_hash (it is recorded after the hash is computed and
    # the ledger chain authenticates the hash via the event payload).
    receipt_ledger: dict[str, Any] = field(default_factory=dict)

    def content_dict(self) -> dict[str, Any]:
        """Everything covered by ``receipt_hash`` (hash/self-ledger excluded)."""
        return {
            "receipt_id": self.receipt_id,
            "kind": self.kind,
            "issued_utc": self.issued_utc,
            "accepted": self.accepted,
            "status_code": self.status_code,
            "expected_version": self.expected_version,
            "from_version_seq": self.from_version_seq,
            "to_version_seq": self.to_version_seq,
            "from_bundle": self.from_bundle.to_dict(),
            "to_bundle": self.to_bundle.to_dict(),
            "evaluated_slot_count": self.evaluated_slot_count,
            "exited_evidence": [e.to_dict() for e in self.exited_evidence],
            "exited_slot_ids": list(self.exited_slot_ids),
            "lifted_slot_ids": list(self.lifted_slot_ids),
            "restored_slot_ids": list(self.restored_slot_ids),
            "already_revoked_slot_ids": list(self.already_revoked_slot_ids),
            "queryable_slot_ids": list(self.queryable_slot_ids),
            "exclusion_verification": self.exclusion_verification,
            "reconciliation": self.reconciliation.to_dict(),
            "ledger": dict(self.ledger),
            "reason": self.reason,
            "message": self.message,
        }

    def compute_hash(self) -> str:
        return sha256_hex(self.content_dict())

    def to_dict(self) -> dict[str, Any]:
        data = self.content_dict()
        data["receipt_hash"] = self.receipt_hash or self.compute_hash()
        data["receipt_ledger"] = dict(self.receipt_ledger)
        # Flat convenience views for operators and automated reconciliation.
        data["threshold_before"] = self.from_bundle.max_leak_rate_pa_per_h
        data["threshold_after"] = self.to_bundle.max_leak_rate_pa_per_h
        data["recall_before"] = self.from_bundle.recall_params()
        data["recall_after"] = self.to_bundle.recall_params()
        data["calibration_before"] = self.from_bundle.calibration_params()
        data["calibration_after"] = self.to_bundle.calibration_params()
        return data


@dataclass(frozen=True)
class LeakRecheckRecord:
    """A late-arriving leak-rate re-inspection record.

    Scope is either an explicit ``slot_id`` or a furnace plus a UTC half-open
    window (same overlap semantics as leak incidents).  ``arrived_utc`` records
    when the record reached the system; the evaluation always uses the rule
    bundle currently in force when the record is processed.
    """

    recheck_id: str
    measured_leak_pa_per_h: float
    slot_id: str = ""
    furnace_id: str = ""
    window_start_utc: str = ""
    window_end_utc: str = ""
    rechecked_at_utc: str = ""
    arrived_utc: str = ""
    source: str = "field_leak_recheck"
    note: str = ""

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any], fallback_seq: int) -> "LeakRecheckRecord":
        measured = _finite_float(
            payload.get("measured_leak_pa_per_h", payload.get("measured_leak_rate_pa_per_h")),
            "measured_leak_pa_per_h",
            non_negative=True,
        )
        recheck_id = str(payload.get("recheck_id") or payload.get("id") or "").strip() or f"RCK-IN-{fallback_seq:05d}"
        slot_id = str(payload.get("slot_id") or "").strip()
        furnace_id = str(payload.get("furnace_id") or "").strip().upper()
        window_start = str(payload.get("window_start_utc") or payload.get("window_start") or "").strip()
        window_end = str(payload.get("window_end_utc") or payload.get("window_end") or "").strip()
        if not slot_id and not (furnace_id and window_start and window_end):
            raise ValueError(
                "recheck requires slot_id or (furnace_id, window_start_utc, window_end_utc)"
            )
        if (window_start and not window_end) or (window_end and not window_start):
            raise ValueError("recheck window requires both window_start_utc and window_end_utc")
        now = utc_now_iso()
        return cls(
            recheck_id=recheck_id,
            measured_leak_pa_per_h=measured,
            slot_id=slot_id,
            furnace_id=furnace_id,
            window_start_utc=window_start,
            window_end_utc=window_end,
            rechecked_at_utc=str(payload.get("rechecked_at_utc") or payload.get("measured_at_utc") or now),
            arrived_utc=str(payload.get("arrived_utc") or now),
            source=str(payload.get("source") or "field_leak_recheck"),
            note=str(payload.get("note") or ""),
        )

    def scope_key(self) -> str:
        if self.slot_id:
            return f"slot:{self.slot_id}"
        return f"furnace:{self.furnace_id}:[{self.window_start_utc},{self.window_end_utc})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "recheck_id": self.recheck_id,
            "measured_leak_pa_per_h": self.measured_leak_pa_per_h,
            "slot_id": self.slot_id,
            "furnace_id": self.furnace_id,
            "window_start_utc": self.window_start_utc,
            "window_end_utc": self.window_end_utc,
            "rechecked_at_utc": self.rechecked_at_utc,
            "arrived_utc": self.arrived_utc,
            "source": self.source,
            "note": self.note,
            "scope_key": self.scope_key(),
        }


@dataclass(frozen=True)
class RecheckReceipt:
    """Receipt deciding which schedules a late recheck governs under current rules."""

    receipt_id: str
    recheck: LeakRecheckRecord
    issued_utc: str
    accepted: bool
    status_code: str
    rule_bundle: RuleBundle
    governed_slot_ids: tuple[str, ...]
    governed_evidence: tuple[dict[str, Any], ...]
    breached_under_current: bool
    revoked_slot_ids: tuple[str, ...]
    already_revoked_slot_ids: tuple[str, ...]
    alternative_evaluations: tuple[dict[str, Any], ...]
    queryable_slot_ids: tuple[str, ...]
    reconciliation: ReconciliationReport
    ledger: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    receipt_hash: str = ""
    receipt_ledger: dict[str, Any] = field(default_factory=dict)

    def content_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "kind": "LEAK_RECHECK",
            "issued_utc": self.issued_utc,
            "accepted": self.accepted,
            "status_code": self.status_code,
            "recheck": self.recheck.to_dict(),
            "rule_bundle": self.rule_bundle.to_dict(),
            "governed_slot_ids": list(self.governed_slot_ids),
            "governed_evidence": list(self.governed_evidence),
            "breached_under_current_rules": self.breached_under_current,
            "revoked_slot_ids": list(self.revoked_slot_ids),
            "already_revoked_slot_ids": list(self.already_revoked_slot_ids),
            "alternative_evaluations": list(self.alternative_evaluations),
            "queryable_slot_ids": list(self.queryable_slot_ids),
            "reconciliation": self.reconciliation.to_dict(),
            "ledger": dict(self.ledger),
            "message": self.message,
        }

    def compute_hash(self) -> str:
        return sha256_hex(self.content_dict())

    def to_dict(self) -> dict[str, Any]:
        data = self.content_dict()
        data["receipt_hash"] = self.receipt_hash or self.compute_hash()
        data["receipt_ledger"] = dict(self.receipt_ledger)
        return data
