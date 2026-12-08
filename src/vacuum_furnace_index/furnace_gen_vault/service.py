"""Service managing WAL generation locks, config_hash computation, and downstream invalidation."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping, Sequence

from ..gen_wal_store import FurnaceWalStore
from ..leakrate_revoker import LeakRateRevokerService
from ..quench_slot_search import QuenchSlotSearchService
from ..rule_switch.contracts import (
    HOTZONE_WEIGHT_KEY,
    IPS_GAMMA_KEY,
    IPS_MIN_PROPENSITY_KEY,
    LEAK_LIMIT_KEY,
    RRF_K_KEY,
    SPARSE_WEIGHT_KEY,
    rule_fingerprint,
)
from ..tempzone_bitmap_idx import TempZoneBitmapIndexService
from ..vac_publish_ledger import VacPublishLedgerService
from .contracts import (
    DEFAULT_STAGE_DAG,
    GenerationTransitionResult,
    StageDagValidationError,
)


def validate_stage_dag(graph: Mapping[str, Sequence[str]]) -> list[str]:
    """Validate that stage dependency graph is acyclic and return deterministic topological order."""
    state: dict[str, int] = {}
    order: list[str] = []
    path: list[str] = []

    def visit(node: str) -> None:
        mark = state.get(node, 0)
        if mark == 1:
            idx = path.index(node)
            cycle = " -> ".join(path[idx:] + [node])
            raise StageDagValidationError(f"cycle detected in stage graph: {cycle}")
        if mark == 2:
            return
        state[node] = 1
        path.append(node)
        for dep in sorted(graph.get(node, ())):
            visit(dep)
        path.pop()
        state[node] = 2
        order.append(node)

    for key in sorted(graph):
        if state.get(key, 0) == 0:
            visit(key)
    return order


def compute_config_hash(
    policy_params: Mapping[str, Any],
    version_seq: int,
    gen_label: str,
    active_slots: Sequence[str],
    revoked_slots: Sequence[str],
) -> str:
    payload = {
        "policy": dict(policy_params),
        "version_seq": version_seq,
        "gen_label": gen_label,
        "active_slots": sorted(set(active_slots)),
        "revoked_slots": sorted(set(revoked_slots)),
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class FurnaceGenVaultService:
    """Coordinates atomic generation transitions and cache invalidation broadcasts."""

    def __init__(
        self,
        wal_store: FurnaceWalStore,
        bitmap_index: TempZoneBitmapIndexService,
        search_service: QuenchSlotSearchService,
        ledger_service: VacPublishLedgerService,
        revoker_service: LeakRateRevokerService | None = None,
        policy_params: Mapping[str, Any] | None = None,
        stage_dag: Mapping[str, Sequence[str]] | None = None,
    ) -> None:
        self._wal = wal_store
        self._bitmap = bitmap_index
        self._search = search_service
        self._ledger = ledger_service
        self._revoker = revoker_service
        self._policy_params: dict[str, Any] = dict(policy_params or {"policy_version": "default"})
        self._stage_dag = dict(stage_dag or DEFAULT_STAGE_DAG)
        self._revoker_snapshot_by_version: dict[int, str] = {}
        validate_stage_dag(self._stage_dag)

    @property
    def policy_params(self) -> dict[str, Any]:
        return dict(self._policy_params)

    def current_state(self) -> GenerationTransitionResult:
        state = self._wal.read_active_generation()
        cfg_hash = compute_config_hash(
            policy_params=self._policy_params,
            version_seq=state.version_seq,
            gen_label=state.gen_label,
            active_slots=state.active_slots,
            revoked_slots=state.revoked_slots,
        )
        return GenerationTransitionResult(
            accepted=True,
            status_code="ACTIVE_STATE",
            version_seq=state.version_seq,
            gen_label=state.gen_label,
            config_hash=cfg_hash,
            active_slots=state.active_slots,
            revoked_slots=state.revoked_slots,
            invalidated_caches={},
            wal_degraded=state.degraded,
            wal_degrade_code=state.degrade_code,
            ledger_tail_hash=self._ledger.tail_hash(),
        )

    def _broadcast_invalidation(self, new_config_hash: str) -> dict[str, int]:
        return {
            "tempzone_bitmap_idx": self._bitmap.invalidate_cache(new_config_hash),
            "quench_slot_search": self._search.invalidate_cache(new_config_hash),
            "vac_publish_ledger": self._ledger.invalidate_cache(new_config_hash),
        }

    def _publish_rule_params(self, policy: Mapping[str, Any], new_config_hash: str) -> None:
        """Push the complete recall-side rule bundle into downstream services."""
        fusion_keys = (RRF_K_KEY, HOTZONE_WEIGHT_KEY, SPARSE_WEIGHT_KEY, IPS_GAMMA_KEY, IPS_MIN_PROPENSITY_KEY)
        if any(key in policy for key in fusion_keys):
            self._search.update_fusion_params(
                rrf_k=policy.get(RRF_K_KEY),
                hotzone_weight=policy.get(HOTZONE_WEIGHT_KEY),
                sparse_weight=policy.get(SPARSE_WEIGHT_KEY),
                ips_decay_gamma=policy.get(IPS_GAMMA_KEY),
                ips_min_propensity=policy.get(IPS_MIN_PROPENSITY_KEY),
                new_config_hash=new_config_hash,
            )
        if self._revoker is not None and LEAK_LIMIT_KEY in policy:
            self._revoker.update_threshold(float(policy[LEAK_LIMIT_KEY]))

    def update_policy_and_advance(
        self,
        expected_version: int,
        policy_updates: Mapping[str, Any],
        gen_label: str | None = None,
        *,
        active_slots_override: Sequence[str] | None = None,
        revoked_slots_override: Sequence[str] | None = None,
        event_type: str = "POLICY_GENERATION_ADVANCE",
        metadata_extra: Mapping[str, Any] | None = None,
    ) -> GenerationTransitionResult:
        validate_stage_dag(self._stage_dag)
        cur = self._wal.read_active_generation()
        merged_policy = dict(self._policy_params)
        merged_policy.update(policy_updates)
        next_ver = cur.version_seq + 1
        next_label = gen_label or f"GEN-{next_ver:04d}"
        active_for_commit = (
            tuple(active_slots_override) if active_slots_override is not None else cur.active_slots
        )
        revoked_for_commit = (
            tuple(revoked_slots_override) if revoked_slots_override is not None else cur.revoked_slots
        )
        next_hash = compute_config_hash(
            policy_params=merged_policy,
            version_seq=next_ver,
            gen_label=next_label,
            active_slots=active_for_commit,
            revoked_slots=revoked_for_commit,
        )
        commit_metadata: dict[str, Any] = {"event": event_type, "policy": merged_policy, "rule_bundle": merged_policy}
        if metadata_extra:
            commit_metadata.update(dict(metadata_extra))
        commit = self._wal.commit_generation_atomic(
            expected_version=expected_version,
            next_gen_label=next_label,
            policy_digest=next_hash,
            active_slots=active_for_commit,
            revoked_slots=revoked_for_commit,
            metadata=commit_metadata,
        )
        if not commit.accepted:
            cur_hash = compute_config_hash(
                policy_params=self._policy_params,
                version_seq=commit.state.version_seq,
                gen_label=commit.state.gen_label,
                active_slots=commit.state.active_slots,
                revoked_slots=commit.state.revoked_slots,
            )
            return GenerationTransitionResult(
                accepted=False,
                status_code=commit.status_code,
                version_seq=commit.state.version_seq,
                gen_label=commit.state.gen_label,
                config_hash=cur_hash,
                active_slots=commit.state.active_slots,
                revoked_slots=commit.state.revoked_slots,
                invalidated_caches={},
                wal_degraded=commit.state.degraded,
                wal_degrade_code=commit.state.degrade_code,
                ledger_tail_hash=self._ledger.tail_hash(),
                message=commit.message,
            )

        self._policy_params = merged_policy
        invalidated = self._broadcast_invalidation(next_hash)
        self._publish_rule_params(merged_policy, next_hash)
        if self._revoker is not None and LEAK_LIMIT_KEY in merged_policy:
            snap = self._revoker.capture_snapshot(next_label)
            self._revoker_snapshot_by_version[commit.state.version_seq] = snap.snapshot_id
        self._ledger.record_event(
            event_type=event_type,
            gen_label=next_label,
            config_hash=next_hash,
            payload={
                "version_seq": commit.state.version_seq,
                "policy_updates": dict(policy_updates),
                "metadata": dict(metadata_extra or {}),
            },
        )
        return GenerationTransitionResult(
            accepted=True,
            status_code="GENERATION_ADVANCED",
            version_seq=commit.state.version_seq,
            gen_label=next_label,
            config_hash=next_hash,
            active_slots=commit.state.active_slots,
            revoked_slots=commit.state.revoked_slots,
            invalidated_caches=invalidated,
            wal_degraded=commit.state.degraded,
            wal_degrade_code=commit.state.degrade_code,
            ledger_tail_hash=self._ledger.tail_hash(),
            message=commit.message,
        )

    def advance_generation(
        self,
        expected_version: int,
        active_slots: Sequence[str],
        revoked_slots: Sequence[str],
        event_type: str = "GENERATION_ADVANCE",
        gen_label: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> GenerationTransitionResult:
        validate_stage_dag(self._stage_dag)
        next_ver = expected_version + 1
        next_label = gen_label or f"GEN-{next_ver:04d}"
        next_hash = compute_config_hash(
            policy_params=self._policy_params,
            version_seq=next_ver,
            gen_label=next_label,
            active_slots=active_slots,
            revoked_slots=revoked_slots,
        )
        commit_metadata: dict[str, Any] = dict(metadata or {})
        # Every generation remembers the full rule bundle in force so rollback
        # can restore leak limit, recall weights and calibration parameters.
        commit_metadata.setdefault("rule_bundle", dict(self._policy_params))
        commit = self._wal.commit_generation_atomic(
            expected_version=expected_version,
            next_gen_label=next_label,
            policy_digest=next_hash,
            active_slots=active_slots,
            revoked_slots=revoked_slots,
            metadata=commit_metadata,
        )
        if not commit.accepted:
            cur_hash = compute_config_hash(
                policy_params=self._policy_params,
                version_seq=commit.state.version_seq,
                gen_label=commit.state.gen_label,
                active_slots=commit.state.active_slots,
                revoked_slots=commit.state.revoked_slots,
            )
            return GenerationTransitionResult(
                accepted=False,
                status_code=commit.status_code,
                version_seq=commit.state.version_seq,
                gen_label=commit.state.gen_label,
                config_hash=cur_hash,
                active_slots=commit.state.active_slots,
                revoked_slots=commit.state.revoked_slots,
                invalidated_caches={},
                wal_degraded=commit.state.degraded,
                wal_degrade_code=commit.state.degrade_code,
                ledger_tail_hash=self._ledger.tail_hash(),
                message=commit.message,
            )

        self._bitmap.sync_revoked_set(commit.state.revoked_slots, config_hash=next_hash)
        if self._revoker is not None:
            snap = self._revoker.capture_snapshot(next_label)
            self._revoker_snapshot_by_version[commit.state.version_seq] = snap.snapshot_id

        invalidated = self._broadcast_invalidation(next_hash)
        self._ledger.record_event(
            event_type=event_type,
            gen_label=next_label,
            config_hash=next_hash,
            payload={
                "version_seq": commit.state.version_seq,
                "active_count": len(commit.state.active_slots),
                "revoked_count": len(commit.state.revoked_slots),
                "metadata": metadata or {},
            },
        )
        return GenerationTransitionResult(
            accepted=True,
            status_code="GENERATION_ADVANCED",
            version_seq=commit.state.version_seq,
            gen_label=next_label,
            config_hash=next_hash,
            active_slots=commit.state.active_slots,
            revoked_slots=commit.state.revoked_slots,
            invalidated_caches=invalidated,
            wal_degraded=commit.state.degraded,
            wal_degrade_code=commit.state.degrade_code,
            ledger_tail_hash=self._ledger.tail_hash(),
            message=commit.message,
        )

    def rollback_to_version(self, expected_version: int, target_version: int) -> GenerationTransitionResult:
        validate_stage_dag(self._stage_dag)
        snapshot = self._wal.load_snapshot(target_version)
        if snapshot is None:
            cur = self._wal.read_active_generation()
            cur_hash = compute_config_hash(
                policy_params=self._policy_params,
                version_seq=cur.version_seq,
                gen_label=cur.gen_label,
                active_slots=cur.active_slots,
                revoked_slots=cur.revoked_slots,
            )
            return GenerationTransitionResult(
                accepted=False,
                status_code="TARGET_VERSION_NOT_FOUND",
                version_seq=cur.version_seq,
                gen_label=cur.gen_label,
                config_hash=cur_hash,
                active_slots=cur.active_slots,
                revoked_slots=cur.revoked_slots,
                invalidated_caches={},
                wal_degraded=cur.degraded,
                wal_degrade_code=cur.degrade_code,
                ledger_tail_hash=self._ledger.tail_hash(),
                message=f"version {target_version} not found",
            )

        next_ver = expected_version + 1
        rollback_label = f"ROLLBACK-TO-{target_version}-V{next_ver:04d}"
        # Restore the complete rule bundle (leak limit + recall weights +
        # calibration params) that was recorded with the target generation.
        target_metadata = snapshot.get("metadata") or {}
        stored_policy = target_metadata.get("rule_bundle") or target_metadata.get("policy")
        if isinstance(stored_policy, Mapping) and dict(stored_policy):
            restored_policy: dict[str, Any] = dict(self._policy_params)
            restored_policy.update(dict(stored_policy))
        else:
            restored_policy = dict(self._policy_params)
        next_hash = compute_config_hash(
            policy_params=restored_policy,
            version_seq=next_ver,
            gen_label=rollback_label,
            active_slots=snapshot["active_slots"],
            revoked_slots=snapshot["revoked_slots"],
        )
        commit = self._wal.commit_generation_atomic(
            expected_version=expected_version,
            next_gen_label=rollback_label,
            policy_digest=next_hash,
            active_slots=snapshot["active_slots"],
            revoked_slots=snapshot["revoked_slots"],
            metadata={
                "event": "ROLLBACK",
                "restored_from_version": target_version,
                "rule_bundle": dict(restored_policy),
            },
        )
        if not commit.accepted:
            cur_hash = compute_config_hash(
                policy_params=self._policy_params,
                version_seq=commit.state.version_seq,
                gen_label=commit.state.gen_label,
                active_slots=commit.state.active_slots,
                revoked_slots=commit.state.revoked_slots,
            )
            return GenerationTransitionResult(
                accepted=False,
                status_code=commit.status_code,
                version_seq=commit.state.version_seq,
                gen_label=commit.state.gen_label,
                config_hash=cur_hash,
                active_slots=commit.state.active_slots,
                revoked_slots=commit.state.revoked_slots,
                invalidated_caches={},
                wal_degraded=commit.state.degraded,
                wal_degrade_code=commit.state.degrade_code,
                ledger_tail_hash=self._ledger.tail_hash(),
                message=commit.message,
            )

        self._policy_params = restored_policy
        if self._revoker is not None:
            snap_id = self._revoker_snapshot_by_version.get(target_version)
            if snap_id is not None:
                self._revoker.restore_snapshot(snap_id)
            else:
                # Reconcile revoker tombstones with restored snapshot revoked_slots
                current_revoked = set(self._revoker.revoked_slot_ids())
                restored_revoked = set(commit.state.revoked_slots)
                self._revoker.clear_slot_tombstones(current_revoked - restored_revoked)

        self._bitmap.sync_revoked_set(commit.state.revoked_slots, config_hash=next_hash)
        invalidated = self._broadcast_invalidation(next_hash)
        self._publish_rule_params(restored_policy, next_hash)
        self._ledger.record_event(
            event_type="GENERATION_ROLLBACK",
            gen_label=rollback_label,
            config_hash=next_hash,
            payload={
                "restored_from_version": target_version,
                "new_version_seq": commit.state.version_seq,
                "restored_active_count": len(commit.state.active_slots),
                "restored_revoked_count": len(commit.state.revoked_slots),
                "restored_rule_fingerprint": rule_fingerprint(restored_policy),
            },
        )
        return GenerationTransitionResult(
            accepted=True,
            status_code="ROLLBACK_COMMITTED",
            version_seq=commit.state.version_seq,
            gen_label=rollback_label,
            config_hash=next_hash,
            active_slots=commit.state.active_slots,
            revoked_slots=commit.state.revoked_slots,
            invalidated_caches=invalidated,
            wal_degraded=commit.state.degraded,
            wal_degrade_code=commit.state.degrade_code,
            ledger_tail_hash=self._ledger.tail_hash(),
            message=f"rolled back to snapshot version {target_version}",
        )
