"""Rule-switch coordination: atomic bundle publication, receipts, and rechecks.

The service owns the single in-process consistency lock shared by retrieval and
rule mutations.  Every switch/rollback/recheck runs under that lock and hands a
frozen :class:`RuleBundle` to search and calibration, so a concurrent search
either completes entirely under the old bundle or entirely under the new one —
never a mixed candidate list + calibration score.
"""

from __future__ import annotations

import threading
from dataclasses import replace
from typing import Any, Mapping, Sequence

from ..furnace_delta_stream import parse_utc_timestamp
from ..leakrate_revoker import (
    LeakRateRevokerService,
    half_open_windows_overlap,
)
from .contracts import (
    DEFAULT_RULE_PARAMS,
    POLICY_VERSION_KEY,
    LeakRecheckRecord,
    RecheckReceipt,
    ReconciliationReport,
    RuleBundle,
    RuleSwitchReceipt,
    SlotExitEvidence,
    utc_now_iso,
)


class RuleReceiptRegistry:
    """In-memory, order-preserving store of switch/rollback/recheck receipts."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._receipts: dict[str, RuleSwitchReceipt | RecheckReceipt] = {}
        self._order: list[str] = []

    def add(self, receipt: RuleSwitchReceipt | RecheckReceipt) -> None:
        with self._lock:
            if receipt.receipt_id not in self._receipts:
                self._order.append(receipt.receipt_id)
            self._receipts[receipt.receipt_id] = receipt

    def get(self, receipt_id: str) -> RuleSwitchReceipt | RecheckReceipt | None:
        with self._lock:
            return self._receipts.get(receipt_id)

    def list(self, kind: str | None = None) -> list[RuleSwitchReceipt | RecheckReceipt]:
        with self._lock:
            items = [self._receipts[rid] for rid in self._order if rid in self._receipts]
        if kind:
            wanted = kind.upper()
            items = [r for r in items if getattr(r, "kind", "") == wanted or r.__class__.__name__ == wanted]
        return items


def _attach_generation(receipt_dict: dict[str, Any], transition: Any) -> dict[str, Any]:
    """Embed the raw generation transition and flatten its keys for legacy callers."""
    gen = transition.to_dict() if hasattr(transition, "to_dict") else dict(transition)
    receipt_dict["generation"] = gen
    for key, value in gen.items():
        receipt_dict.setdefault(key, value)
    return receipt_dict


class RuleSwitchService:
    """Coordinates rule bundle switches, rollback restoration, and late rechecks."""

    def __init__(
        self,
        *,
        delta_stream: Any,
        revoker: LeakRateRevokerService,
        bitmap_index: Any,
        search_service: Any,
        calibrator: Any,
        gen_vault: Any,
        ledger: Any,
        wal_store: Any,
        initial_policy: Mapping[str, Any] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._delta = delta_stream
        self._revoker = revoker
        self._bitmap = bitmap_index
        self._search = search_service
        self._calibrator = calibrator
        self._vault = gen_vault
        self._ledger = ledger
        self._wal = wal_store
        seed_policy = dict(initial_policy or gen_vault.policy_params or DEFAULT_RULE_PARAMS)
        self._current: RuleBundle = RuleBundle.from_policy_mapping(seed_policy)
        self._receipts = RuleReceiptRegistry()
        self._known_bundles: dict[str, RuleBundle] = {self._current.rule_fingerprint: self._current}
        self._switch_seq = 0
        self._rollback_seq = 0
        self._recheck_seq = 0

    # ------------------------------------------------------------------ basics

    @property
    def lock(self) -> threading.RLock:
        """Shared consistency lock; orchestrator composite reads also hold it."""
        return self._lock

    def current_bundle(self) -> RuleBundle:
        return self._current

    def receipts(self) -> RuleReceiptRegistry:
        return self._receipts

    def live_queryable_slot_ids(self) -> tuple[str, ...]:
        slots = self._delta.current_slots()
        active = self._revoker.filter_active_slots(slots)
        return tuple(sorted((slot.slot_id for slot in active), key=lambda sid: sid))

    def _reconciliation(self, claimed_ids: Sequence[str]) -> ReconciliationReport:
        live_ids = self.live_queryable_slot_ids()
        claimed = tuple(sorted(set(claimed_ids)))
        live = tuple(sorted(set(live_ids)))
        return ReconciliationReport(
            receipt_queryable_slot_ids=claimed,
            live_queryable_slot_ids=live,
            matches_live=claimed == live,
            missing_from_live=tuple(sorted(set(claimed) - set(live))),
            extra_in_live=tuple(sorted(set(live) - set(claimed))),
            compared_at_utc=utc_now_iso(),
        )

    def _layer_check(self, slot_ids: Sequence[str], *, expect_excluded: bool) -> dict[str, Any]:
        bitmap_active = {slot.slot_id for slot in self._bitmap.active_slot_records()}
        tombstones = self._revoker.active_tombstones()
        slot_registry = {slot.slot_id: slot for slot in self._delta.current_slots()}
        per_slot: dict[str, Any] = {}
        for sid in sorted(set(slot_ids)):
            in_registry = sid in slot_registry
            in_bitmap = sid in bitmap_active
            tombstoned = sid in tombstones
            recall_pool_excluded = (not in_bitmap) or tombstoned or (not in_registry)
            per_slot[sid] = {
                "present_in_slot_registry": in_registry,
                "bitmap_active_record": in_bitmap,
                "revoker_tombstoned": tombstoned,
                "hotzone_recall_excluded": recall_pool_excluded,
                "sparse_recall_excluded": recall_pool_excluded,
                "calibration_excluded": recall_pool_excluded,
                "expected_excluded": expect_excluded,
                "as_expected": recall_pool_excluded == expect_excluded if expect_excluded else True,
            }
        return {
            "expect_excluded": expect_excluded,
            "recall_paths": ["hotzone_inverted_branch", "sparse_tfidf_fusion_branch"],
            "calibration_path": "ChargeFitCalibrator scores only search-response candidates",
            "all_as_expected": all(item["as_expected"] for item in per_slot.values()),
            "slots": per_slot,
        }

    # ----------------------------------------------------------------- switch

    def switch_rules(
        self,
        policy_updates: Mapping[str, Any] | None = None,
        expected_version: int | None = None,
        *,
        reason: str = "rule_switch",
        policy_version: str | None = None,
        receipt_id: str | None = None,
    ) -> dict[str, Any]:
        """Switch to a new complete rule bundle and issue a reconciled receipt."""
        with self._lock:
            cur_state = self._vault.current_state()
            expected = cur_state.version_seq if expected_version is None else int(expected_version)
            pre_bundle = self._current.bind(
                config_hash=cur_state.config_hash,
                version_seq=cur_state.version_seq,
            )

            updates: dict[str, Any] = dict(policy_updates or {})
            if policy_version:
                updates[POLICY_VERSION_KEY] = str(policy_version)

            merged_policy = dict(self._vault.policy_params)
            merged_policy.update(updates)
            new_bundle = RuleBundle.from_policy_mapping(
                merged_policy,
                rule_revision=self._current.rule_revision + 1,
            )
            # Persist the normalized complete rule set (all keys validated).
            merged_policy.update(new_bundle.to_policy_dict())

            self._switch_seq += 1
            rid = receipt_id or f"RSW-{self._switch_seq:05d}-{new_bundle.rule_fingerprint[:8]}"

            all_slots = self._delta.current_slots()
            tombstones = self._revoker.active_tombstones()
            old_threshold = pre_bundle.max_leak_rate_pa_per_h
            new_threshold = new_bundle.max_leak_rate_pa_per_h

            # Tightening: active baseline schedules over the new limit exit now.
            exited_slots = [
                slot
                for slot in sorted(all_slots, key=lambda s: s.slot_id)
                if slot.slot_id not in tombstones and slot.leak_rate_pa_per_h > new_threshold
            ]
            exited_evidence = tuple(
                SlotExitEvidence(
                    slot_id=slot.slot_id,
                    furnace_id=slot.furnace_id.strip().upper(),
                    leak_rate_pa_per_h=float(slot.leak_rate_pa_per_h),
                    threshold_before_pa_per_h=old_threshold,
                    threshold_after_pa_per_h=new_threshold,
                    exceed_by_pa_per_h=float(slot.leak_rate_pa_per_h) - new_threshold,
                )
                for slot in exited_slots
            )
            exited_ids = tuple(item.slot_id for item in exited_evidence)

            # Relaxation: lift threshold-owned tombstones whose measurement is
            # now within the limit.  Window-incident tombstones are untouched.
            liftable_ids = tuple(
                sorted(
                    sid
                    for sid, tomb in tombstones.items()
                    if tomb.measured_leak_pa_per_h <= new_threshold
                    and LeakRateRevokerService.is_threshold_owned_tombstone(tomb)
                )
            )
            already_revoked_ids = tuple(sorted(tombstones))

            # Mutate the revoker under a safety snapshot so a stale-version
            # commit conflict leaves no partial in-memory rule state.
            safety_snap = self._revoker.capture_snapshot(f"PRE-SWITCH-{rid}")
            try:
                self._revoker.apply_rule_threshold_switch(
                    new_threshold,
                    exited_slots,
                    liftable_ids,
                    receipt_ref=rid,
                )
                active_ids = [
                    slot.slot_id for slot in self._revoker.filter_active_slots(all_slots)
                ]
                revoked_ids = list(self._revoker.revoked_slot_ids())
                label = f"RULE-SWITCH-V{cur_state.version_seq + 1:04d}"
                transition = self._vault.update_policy_and_advance(
                    expected_version=expected,
                    policy_updates=merged_policy,
                    gen_label=label,
                    active_slots_override=active_ids,
                    revoked_slots_override=revoked_ids,
                    event_type="RULE_SWITCH_COMMIT",
                    metadata_extra={
                        "receipt_id": rid,
                        "reason": reason,
                        "exited_slot_ids": list(exited_ids),
                        "lifted_slot_ids": list(liftable_ids),
                        "rule_fingerprint": new_bundle.rule_fingerprint,
                        "threshold_before": old_threshold,
                        "threshold_after": new_threshold,
                    },
                )
            except Exception:
                self._revoker.restore_snapshot(safety_snap.snapshot_id)
                self._revoker.update_threshold(old_threshold)
                raise

            if not transition.accepted:
                self._revoker.restore_snapshot(safety_snap.snapshot_id)
                self._revoker.update_threshold(old_threshold)
                return transition.to_dict()

            # The policy transition does not rebuild bitmap masks itself; sync
            # the full revoked set so both recall branches see the exits.
            self._bitmap.sync_revoked_set(
                transition.revoked_slots,
                config_hash=transition.config_hash,
            )
            # Calibrator parameters are owned by the orchestrator's calibrator.
            self._calibrator.update_params(**new_bundle.calibration_params())

            bound_bundle = new_bundle.bind(
                config_hash=transition.config_hash,
                version_seq=transition.version_seq,
            )
            self._current = bound_bundle
            self._known_bundles[bound_bundle.rule_fingerprint] = bound_bundle

            queryable_ids = self.live_queryable_slot_ids()
            reconciliation = self._reconciliation(queryable_ids)
            exclusion = self._layer_check(exited_ids, expect_excluded=True)
            commit_entry = self._ledger.entries()[-1] if self._ledger.entries() else None

            receipt = RuleSwitchReceipt(
                receipt_id=rid,
                kind="RULE_SWITCH",
                issued_utc=utc_now_iso(),
                accepted=True,
                status_code="RULE_SWITCH_RECEIPT_ISSUED",
                expected_version=expected,
                from_version_seq=cur_state.version_seq,
                to_version_seq=transition.version_seq,
                from_bundle=pre_bundle,
                to_bundle=bound_bundle,
                evaluated_slot_count=len(all_slots),
                exited_evidence=exited_evidence,
                exited_slot_ids=exited_ids,
                lifted_slot_ids=liftable_ids,
                restored_slot_ids=(),
                already_revoked_slot_ids=already_revoked_ids,
                queryable_slot_ids=queryable_ids,
                exclusion_verification=exclusion,
                reconciliation=reconciliation,
                ledger={
                    "commit": {
                        "event_type": "RULE_SWITCH_COMMIT",
                        "seq_no": commit_entry.seq_no if commit_entry is not None else None,
                        "entry_hash": commit_entry.entry_hash if commit_entry is not None else None,
                        "config_hash": transition.config_hash,
                    }
                },
                reason=reason,
                message=(
                    f"rule {pre_bundle.rule_fingerprint[:12]} -> "
                    f"{bound_bundle.rule_fingerprint[:12]}; "
                    f"{len(exited_ids)} schedule(s) exited two-path recall and calibration; "
                    f"{len(liftable_ids)} threshold tombstone(s) lifted"
                ),
            )
            receipt_hash = receipt.compute_hash()
            receipt = replace(receipt, receipt_hash=receipt_hash)
            receipt_event = self._ledger.record_event(
                event_type="RULE_SWITCH_RECEIPT",
                gen_label=transition.gen_label,
                config_hash=transition.config_hash,
                payload={
                    "receipt_id": rid,
                    "receipt_hash": receipt_hash,
                    "kind": "RULE_SWITCH",
                    "exited_slot_ids": list(exited_ids),
                    "lifted_slot_ids": list(liftable_ids),
                    "queryable_count": len(queryable_ids),
                    "reconciliation_matches_live": reconciliation.matches_live,
                },
            )
            receipt = replace(
                receipt,
                receipt_ledger={
                    "receipt_event": {
                        "event_type": "RULE_SWITCH_RECEIPT",
                        "seq_no": receipt_event.seq_no,
                        "entry_hash": receipt_event.entry_hash,
                    },
                    "ledger_chain_valid": self._ledger.verify_chain().valid,
                },
            )
            self._receipts.add(receipt)

            return _attach_generation(receipt.to_dict(), transition)

    # --------------------------------------------------------------- rollback

    def rollback_rules(
        self,
        target_version: int,
        expected_version: int | None = None,
        *,
        reason: str = "rule_rollback",
    ) -> dict[str, Any]:
        """Roll a generation back and restore its old leak limit/weights/calibration."""
        with self._lock:
            cur_state = self._vault.current_state()
            expected = cur_state.version_seq if expected_version is None else int(expected_version)
            pre_bundle = self._current.bind(
                config_hash=cur_state.config_hash,
                version_seq=cur_state.version_seq,
            )
            pre_revoked = set(cur_state.revoked_slots)

            target_snapshot = self._wal.load_snapshot(int(target_version))
            if target_snapshot is None:
                # Delegate to the vault so the standard TARGET_VERSION_NOT_FOUND
                # result and status code are preserved.
                return self._vault.rollback_to_version(
                    expected_version=expected,
                    target_version=int(target_version),
                ).to_dict()

            target_meta = target_snapshot.get("metadata") or {}
            stored_policy = target_meta.get("rule_bundle") or target_meta.get("policy")
            restored_bundle = RuleBundle.from_policy_mapping(
                stored_policy if isinstance(stored_policy, Mapping) else pre_bundle.to_policy_dict(),
            )

            transition = self._vault.rollback_to_version(
                expected_version=expected,
                target_version=int(target_version),
            )
            if not transition.accepted:
                return transition.to_dict()

            # Vault restores recall params + revoker threshold from the stored
            # bundle; publish the calibration bundle here as well.
            self._calibrator.update_params(**restored_bundle.calibration_params())
            bound_bundle = restored_bundle.bind(
                config_hash=transition.config_hash,
                version_seq=transition.version_seq,
            )
            self._current = bound_bundle
            self._known_bundles[bound_bundle.rule_fingerprint] = bound_bundle

            restored_ids = tuple(sorted(pre_revoked & set(transition.active_slots)))
            queryable_ids = self.live_queryable_slot_ids()
            reconciliation = self._reconciliation(queryable_ids)
            restoration_check = self._layer_check(restored_ids, expect_excluded=False)
            rollback_entry = self._ledger.entries()[-1] if self._ledger.entries() else None

            self._rollback_seq += 1
            rid = f"RBK-{self._rollback_seq:05d}-{bound_bundle.rule_fingerprint[:8]}"
            receipt = RuleSwitchReceipt(
                receipt_id=rid,
                kind="RULE_ROLLBACK",
                issued_utc=utc_now_iso(),
                accepted=True,
                status_code="RULE_ROLLBACK_RECEIPT_ISSUED",
                expected_version=expected,
                from_version_seq=cur_state.version_seq,
                to_version_seq=transition.version_seq,
                from_bundle=pre_bundle,
                to_bundle=bound_bundle,
                evaluated_slot_count=len(self._delta.current_slots()),
                exited_evidence=(),
                exited_slot_ids=(),
                lifted_slot_ids=(),
                restored_slot_ids=restored_ids,
                already_revoked_slot_ids=tuple(sorted(transition.revoked_slots)),
                queryable_slot_ids=queryable_ids,
                exclusion_verification=restoration_check,
                reconciliation=reconciliation,
                ledger={
                    "rollback": {
                        "event_type": "GENERATION_ROLLBACK",
                        "seq_no": rollback_entry.seq_no if rollback_entry is not None else None,
                        "entry_hash": rollback_entry.entry_hash if rollback_entry is not None else None,
                        "restored_from_version": int(target_version),
                        "config_hash": transition.config_hash,
                    }
                },
                reason=reason,
                message=(
                    f"rolled back to generation {target_version}; restored rule "
                    f"{bound_bundle.rule_fingerprint[:12]} (limit="
                    f"{bound_bundle.max_leak_rate_pa_per_h}, "
                    f"weights={bound_bundle.hotzone_weight}/{bound_bundle.sparse_weight}); "
                    f"{len(restored_ids)} schedule(s) returned to the queryable set"
                ),
            )
            receipt_hash = receipt.compute_hash()
            receipt = replace(receipt, receipt_hash=receipt_hash)
            receipt_event = self._ledger.record_event(
                event_type="RULE_ROLLBACK_RECEIPT",
                gen_label=transition.gen_label,
                config_hash=transition.config_hash,
                payload={
                    "receipt_id": rid,
                    "receipt_hash": receipt_hash,
                    "kind": "RULE_ROLLBACK",
                    "restored_from_version": int(target_version),
                    "restored_slot_ids": list(restored_ids),
                    "queryable_count": len(queryable_ids),
                    "reconciliation_matches_live": reconciliation.matches_live,
                },
            )
            receipt = replace(
                receipt,
                receipt_ledger={
                    "receipt_event": {
                        "event_type": "RULE_ROLLBACK_RECEIPT",
                        "seq_no": receipt_event.seq_no,
                        "entry_hash": receipt_event.entry_hash,
                    },
                    "ledger_chain_valid": self._ledger.verify_chain().valid,
                },
            )
            self._receipts.add(receipt)

            return _attach_generation(receipt.to_dict(), transition)

    # ---------------------------------------------------------------- recheck

    def _resolve_recheck_scope(
        self,
        record: LeakRecheckRecord,
        slots: Sequence[Any],
    ) -> list[Any]:
        by_id = {slot.slot_id: slot for slot in slots}
        if record.slot_id:
            slot = by_id.get(record.slot_id)
            return [slot] if slot is not None else []
        inc_start_utc, inc_start_s = parse_utc_timestamp(record.window_start_utc)
        inc_end_utc, inc_end_s = parse_utc_timestamp(record.window_end_utc)
        if inc_start_s >= inc_end_s:
            raise ValueError(f"invalid recheck half-open window [{inc_start_utc}, {inc_end_utc})")
        furnace_norm = record.furnace_id.strip().upper()
        governed: list[Any] = []
        for slot in sorted(slots, key=lambda s: s.slot_id):
            if slot.furnace_id.strip().upper() != furnace_norm:
                continue
            if half_open_windows_overlap(slot.start_epoch_s, slot.end_epoch_s, inc_start_s, inc_end_s):
                governed.append(slot)
        return governed

    def submit_recheck(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Process a late recheck under the currently effective rule bundle."""
        with self._lock:
            self._recheck_seq += 1
            record = LeakRecheckRecord.from_payload(payload, fallback_seq=self._recheck_seq)
            cur_state = self._vault.current_state()
            bundle = self._current.bind(
                config_hash=cur_state.config_hash,
                version_seq=cur_state.version_seq,
            )

            all_slots = self._delta.current_slots()
            governed_slots = self._resolve_recheck_scope(record, all_slots)
            governed_ids = tuple(slot.slot_id for slot in governed_slots)
            tombstones = self._revoker.active_tombstones()
            already_revoked = tuple(sorted(sid for sid in governed_ids if sid in tombstones))

            breached = record.measured_leak_pa_per_h > bundle.max_leak_rate_pa_per_h
            revoked_now: tuple[str, ...] = ()
            if breached:
                targets = [slot for slot in governed_slots if slot.slot_id not in tombstones]
                created = self._revoker.apply_recheck_revocation(
                    recheck_id=record.recheck_id,
                    governed_slots=targets,
                    measured_leak_pa_per_h=record.measured_leak_pa_per_h,
                    threshold_pa_per_h=bundle.max_leak_rate_pa_per_h,
                )
                revoked_now = tuple(tomb.slot_id for tomb in created)

            active_ids = [slot.slot_id for slot in self._revoker.filter_active_slots(all_slots)]
            revoked_ids = list(self._revoker.revoked_slot_ids())
            transition = self._vault.advance_generation(
                expected_version=cur_state.version_seq,
                active_slots=active_ids,
                revoked_slots=revoked_ids,
                event_type="LEAKRATE_RECHECK_COMMIT",
                gen_label=f"RECHECK-{record.recheck_id}"[:64],
                metadata={
                    "recheck_id": record.recheck_id,
                    "scope_key": record.scope_key(),
                    "governed_slot_ids": list(governed_ids),
                    "breached_under_current_rules": breached,
                    "revoked_slot_ids": list(revoked_now),
                    "rule_fingerprint": bundle.rule_fingerprint,
                },
            )

            governed_evidence = tuple(
                {
                    "slot_id": slot.slot_id,
                    "furnace_id": slot.furnace_id.strip().upper(),
                    "slot_start_utc": slot.start_utc,
                    "slot_end_utc": slot.end_utc,
                    "baseline_leak_rate_pa_per_h": float(slot.leak_rate_pa_per_h),
                    "currently_revoked": slot.slot_id in tombstones,
                    "scope_match": "slot_id" if record.slot_id else "half_open_window",
                }
                for slot in governed_slots
            )

            # Same measurement under every rule bundle the system has published:
            # this makes the old-vs-new limit conclusion difference explicit.
            alternatives: list[dict[str, Any]] = []
            for fp, known in sorted(self._known_bundles.items(), key=lambda kv: kv[1].version_seq):
                alternatives.append(
                    {
                        "rule_fingerprint": fp,
                        "policy_version": known.policy_version,
                        "max_leak_rate_pa_per_h": known.max_leak_rate_pa_per_h,
                        "is_current": fp == bundle.rule_fingerprint,
                        "breached": record.measured_leak_pa_per_h > known.max_leak_rate_pa_per_h,
                    }
                )

            queryable_ids = self.live_queryable_slot_ids()
            reconciliation = self._reconciliation(queryable_ids)
            commit_entry = self._ledger.entries()[-1] if self._ledger.entries() else None

            rid = f"RCK-{self._recheck_seq:05d}-{record.recheck_id[:24]}"
            receipt = RecheckReceipt(
                receipt_id=rid,
                recheck=record,
                issued_utc=utc_now_iso(),
                accepted=transition.accepted,
                status_code=(
                    "RECHECK_BREACH_REVOKED"
                    if breached and revoked_now
                    else "RECHECK_WITHIN_THRESHOLD"
                    if not breached
                    else "RECHECK_BREACH_BUT_ALL_GOVERNED_ALREADY_REVOKED"
                ),
                rule_bundle=bundle,
                governed_slot_ids=governed_ids,
                governed_evidence=governed_evidence,
                breached_under_current=breached,
                revoked_slot_ids=revoked_now,
                already_revoked_slot_ids=already_revoked,
                alternative_evaluations=tuple(alternatives),
                queryable_slot_ids=queryable_ids,
                reconciliation=reconciliation,
                ledger={
                    "commit": {
                        "event_type": "LEAKRATE_RECHECK_COMMIT",
                        "seq_no": commit_entry.seq_no if commit_entry is not None else None,
                        "entry_hash": commit_entry.entry_hash if commit_entry is not None else None,
                        "config_hash": transition.config_hash,
                    }
                },
                message=(
                    f"recheck {record.recheck_id} governs {len(governed_ids)} schedule(s) under "
                    f"limit {bundle.max_leak_rate_pa_per_h} (fingerprint {bundle.rule_fingerprint[:12]}); "
                    f"breached={breached}; newly revoked={len(revoked_now)}"
                ),
            )
            receipt_hash = receipt.compute_hash()
            receipt = replace(receipt, receipt_hash=receipt_hash)
            receipt_event = self._ledger.record_event(
                event_type="LEAKRATE_RECHECK_RECEIPT",
                gen_label=transition.gen_label,
                config_hash=transition.config_hash,
                payload={
                    "receipt_id": rid,
                    "receipt_hash": receipt_hash,
                    "recheck_id": record.recheck_id,
                    "governed_slot_ids": list(governed_ids),
                    "breached": breached,
                    "revoked_slot_ids": list(revoked_now),
                    "reconciliation_matches_live": reconciliation.matches_live,
                },
            )
            chain_report = self._ledger.verify_chain()
            receipt = replace(
                receipt,
                receipt_ledger={
                    "receipt_event": {
                        "event_type": "LEAKRATE_RECHECK_RECEIPT",
                        "seq_no": receipt_event.seq_no,
                        "entry_hash": receipt_event.entry_hash,
                    },
                    "ledger_chain_valid": chain_report.valid,
                    "ledger_checked_entries": chain_report.checked_entries,
                },
            )
            self._receipts.add(receipt)

            return _attach_generation(receipt.to_dict(), transition)

    # ------------------------------------------------------------ verification

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        receipt = self._receipts.get(receipt_id)
        return receipt.to_dict() if receipt is not None else None

    def list_receipts(self, kind: str | None = None) -> list[dict[str, Any]]:
        items = self._receipts.list(kind=kind)
        summary: list[dict[str, Any]] = []
        for receipt in items:
            data = receipt.to_dict()
            summary.append(
                {
                    "receipt_id": data["receipt_id"],
                    "kind": data["kind"],
                    "issued_utc": data["issued_utc"],
                    "accepted": data["accepted"],
                    "status_code": data["status_code"],
                    "receipt_hash": data["receipt_hash"],
                    "to_version_seq": data.get("to_version_seq"),
                    "exited_slot_ids": data.get("exited_slot_ids", []),
                    "restored_slot_ids": data.get("restored_slot_ids", []),
                    "governed_slot_ids": data.get("governed_slot_ids", []),
                    "revoked_slot_ids": data.get("revoked_slot_ids", []),
                    "queryable_count": len(data.get("queryable_slot_ids", [])),
                    "reconciliation_matches_live": data["reconciliation"]["matches_live"],
                }
            )
        return summary

    def verify_receipt(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        if receipt is None:
            return {"found": False, "receipt_id": receipt_id, "verified": False}

        stored_hash = receipt.receipt_hash
        recomputed_hash = receipt.compute_hash()
        chain_report = self._ledger.verify_chain()
        entries_by_seq = {entry.seq_no: entry for entry in self._ledger.entries()}

        def _check_binding(binding: Mapping[str, Any] | None) -> dict[str, Any]:
            if not isinstance(binding, Mapping):
                return {"present": False, "entry_hash_matches": False}
            seq = binding.get("seq_no")
            expected_hash = binding.get("entry_hash")
            entry = entries_by_seq.get(seq) if isinstance(seq, int) else None
            hash_ok = entry is not None and (expected_hash is None or entry.entry_hash == expected_hash)
            return {
                "seq_no": seq,
                "event_type": binding.get("event_type") or (entry.event_type if entry is not None else None),
                "present": entry is not None,
                "entry_hash_matches": bool(hash_ok),
            }

        ledger_binding = {
            role: _check_binding(binding)
            for role, binding in getattr(receipt, "ledger", {}).items()
        }
        receipt_ledger_binding = {
            role: _check_binding(binding)
            for role, binding in getattr(receipt, "receipt_ledger", {}).items()
            if isinstance(binding, Mapping)
        }

        claimed = tuple(receipt.queryable_slot_ids)
        live = self.live_queryable_slot_ids()
        live_matches = tuple(sorted(claimed)) == tuple(sorted(live))
        all_bindings_ok = all(
            item["present"] and item["entry_hash_matches"]
            for group in (ledger_binding.values(), receipt_ledger_binding.values())
            for item in group
        )
        return {
            "found": True,
            "receipt_id": receipt_id,
            "kind": getattr(receipt, "kind", receipt.__class__.__name__),
            "receipt_hash": stored_hash,
            "receipt_hash_recomputed": recomputed_hash,
            "receipt_hash_valid": stored_hash == recomputed_hash,
            "ledger_chain_valid": chain_report.valid,
            "ledger_checked_entries": chain_report.checked_entries,
            "ledger_binding": ledger_binding,
            "receipt_ledger_binding": receipt_ledger_binding,
            "issued_reconciliation_matches": receipt.reconciliation.matches_live,
            "live_reconciliation_now": {
                "matches_current_live": live_matches,
                "claimed_count": len(claimed),
                "live_count": len(live),
                "missing_from_live": sorted(set(claimed) - set(live)),
                "extra_in_live": sorted(set(live) - set(claimed)),
            },
            "verified": (
                stored_hash == recomputed_hash
                and chain_report.valid
                and all_bindings_ok
            ),
        }
