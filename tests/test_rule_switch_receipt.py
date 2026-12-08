"""Tests for the vacuum-furnace rule switching entry point and reconciled receipts.

Covers the issue narrative:
* tightening the leak limit evicts over-limit existing schedules from both
  RRF recall paths and calibration, with a per-slot verifiable receipt;
* concurrent searches colliding with a switch always use one rule bundle for
  the candidate list and the calibration scores;
* rollback restores the old leak limit, recall weights and calibration params;
* late leak-recheck records are scoped to the schedules they still govern and
  their receipt reconciles with the actually queryable slots.
"""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path

from vacuum_furnace_index import VacuumFurnaceOrchestrator
from vacuum_furnace_index.cli import main as cli_main
from vacuum_furnace_index.charge_fit_calibrator.service import shifted_softmax
from vacuum_furnace_index.quench_slot_search.contracts import QuenchSearchQuery
from vacuum_furnace_index.quench_slot_search import compute_rrf_score
from vacuum_furnace_index.rule_switch import RuleBundle, rule_fingerprint
from vacuum_furnace_index.server import create_http_server

TIGHT_LIMIT = 0.30
# Seed schedules whose baseline leak sits in the ambiguous band (0.30, 0.67].
TIGHT_EXITS = ("VF01-20261206-0800", "VF03-20261206-0900")
ALL_SEED_SLOTS = (
    "VF01-20261206-0600",
    "VF01-20261206-0800",
    "VF01-20261206-1000",
    "VF02-20261206-0800",
    "VF03-20261206-0900",
    "VF04-20261206-1300",
)


def _http_json(url: str, method: str = "GET", payload: dict | None = None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {} if payload is None else {"Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _build_orch(tmpdir: Path | None = None) -> VacuumFurnaceOrchestrator:
    if tmpdir is None:
        return VacuumFurnaceOrchestrator(db_path=":memory:")
    db_path = tmpdir / "rule_switch.sqlite"
    export_path = tmpdir / "rule_ledger.json"
    return VacuumFurnaceOrchestrator(db_path=db_path, ledger_export_path=export_path)


class TestRuleSwitchReceiptNarrative(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmp.name)
        self.orch = _build_orch(self.tmpdir)

    def tearDown(self) -> None:
        self.orch.close()
        self._tmp.cleanup()

    def test_tightening_evicts_existing_slots_from_recall_and_calibration(self) -> None:
        self.assertEqual(self.orch.live_queryable_slots()["queryable_count"], 6)
        self.assertEqual(self.orch.gen_vault.current_state().version_seq, 1)

        receipt = self.orch.switch_rules(
            {
                "max_leak_rate_pa_per_h": TIGHT_LIMIT,
                "hotzone_weight": 0.90,
                "sparse_weight": 0.10,
                "rrf_k": 120,
                "ips_decay_gamma": 0.5,
                "calibrator_temperature": 2.0,
                "feature_weights": {
                    "thermal_match": 0.50,
                    "vacuum_margin": 0.20,
                    "fixture_utilization": 0.10,
                    "leak_safety_margin": 0.20,
                },
            },
            expected_version=1,
            reason="limit-tightening-2026-12",
        )

        self.assertTrue(receipt["accepted"])
        self.assertEqual(receipt["status_code"], "RULE_SWITCH_RECEIPT_ISSUED")
        self.assertEqual(receipt["to_version_seq"], 2)
        self.assertEqual(tuple(receipt["exited_slot_ids"]), TIGHT_EXITS)
        self.assertEqual(receipt["threshold_before"], 0.67)
        self.assertEqual(receipt["threshold_after"], 0.30)
        evidence = {item["slot_id"]: item for item in receipt["exited_evidence"]}
        self.assertAlmostEqual(evidence["VF01-20261206-0800"]["leak_rate_pa_per_h"], 0.31)
        self.assertAlmostEqual(evidence["VF01-20261206-0800"]["exceed_by_pa_per_h"], 0.01, places=6)
        self.assertAlmostEqual(evidence["VF03-20261206-0900"]["exceed_by_pa_per_h"], 0.15, places=6)

        # The receipt's claimed universe exactly matches the live stores.
        self.assertTrue(receipt["reconciliation"]["matches_live"])
        self.assertEqual(set(receipt["queryable_slot_ids"]), set(ALL_SEED_SLOTS) - set(TIGHT_EXITS))
        self.assertTrue(receipt["exclusion_verification"]["all_as_expected"])
        for sid in TIGHT_EXITS:
            check = receipt["exclusion_verification"]["slots"][sid]
            self.assertFalse(check["bitmap_active_record"])
            self.assertTrue(check["revoker_tombstoned"])
            self.assertTrue(check["hotzone_recall_excluded"])
            self.assertTrue(check["sparse_recall_excluded"])
            self.assertTrue(check["calibration_excluded"])

        # Downstream services actually published the new rule bundle.
        self.assertEqual(self.orch.revoker.max_leak_rate_pa_per_h, 0.30)
        self.assertEqual(self.orch.search_service.hotzone_weight, 0.90)
        self.assertEqual(self.orch.search_service.sparse_weight, 0.10)
        self.assertEqual(self.orch.search_service.rrf_k, 120)
        self.assertEqual(self.orch.search_service.ips_decay_gamma, 0.5)
        self.assertAlmostEqual(self.orch.calibrator.temperature, 2.0)
        self.assertAlmostEqual(self.orch.calibrator.feature_weights["thermal_match"], 0.50)

        # Live retrieval + calibration no longer return the evicted schedules.
        search_vf01 = self.orch.search_slots("GH4169", 995.0, 0.02, "N2", top_k=10)
        rrf_ids = [c["slot_id"] for c in search_vf01["rrf_candidates"]]
        cal_ids = [c["slot_id"] for c in search_vf01["calibrated_ranking"]["candidates"]]
        self.assertNotIn("VF01-20261206-0800", rrf_ids)
        self.assertNotIn("VF01-20261206-0800", cal_ids)
        self.assertEqual(set(rrf_ids), set(cal_ids))
        self.assertEqual(search_vf01["rule"]["max_leak_rate_pa_per_h"], 0.30)
        self.assertEqual(search_vf01["rule_fingerprint"], receipt["to_bundle"]["rule_fingerprint"])

        search_vf03 = self.orch.search_slots("TC4", 930.0, 0.05, "Ar", top_k=10)
        rrf_ids_vf03 = [c["slot_id"] for c in search_vf03["rrf_candidates"]]
        cal_ids_vf03 = [c["slot_id"] for c in search_vf03["calibrated_ranking"]["candidates"]]
        self.assertNotIn("VF03-20261206-0900", rrf_ids_vf03)
        self.assertNotIn("VF03-20261206-0900", cal_ids_vf03)
        self.assertEqual(set(rrf_ids_vf03), set(cal_ids_vf03))

        # The receipt is independently verifiable: hash + chain + bindings.
        report = self.orch.verify_rule_receipt(receipt["receipt_id"])
        self.assertTrue(report["found"])
        self.assertTrue(report["receipt_hash_valid"])
        self.assertTrue(report["ledger_chain_valid"])
        self.assertTrue(report["verified"])
        self.assertTrue(report["issued_reconciliation_matches"])
        self.assertTrue(self.orch.ledger.verify_chain().valid)

        # The ledger exported view carries the receipt event with the same hash.
        ledger = self.orch.ledger
        event_types = [e.event_type for e in ledger.entries()]
        self.assertIn("RULE_SWITCH_COMMIT", event_types)
        self.assertIn("RULE_SWITCH_RECEIPT", event_types)
        receipt_event = [e for e in ledger.entries() if e.event_type == "RULE_SWITCH_RECEIPT"][-1]
        self.assertEqual(receipt_event.payload["receipt_hash"], receipt["receipt_hash"])

    def test_stale_switch_version_is_rejected_without_partial_mutation(self) -> None:
        self.orch.switch_rules({"max_leak_rate_pa_per_h": 0.30}, expected_version=1)
        stale = self.orch.switch_rules({"max_leak_rate_pa_per_h": 0.20}, expected_version=1)
        self.assertFalse(stale["accepted"])
        self.assertEqual(stale["status_code"], "STALE_GENERATION_CONFLICT")
        # The rejected switch must not have moved the threshold or added tombstones.
        self.assertEqual(self.orch.revoker.max_leak_rate_pa_per_h, 0.30)
        self.assertEqual(set(self.orch.revoker.revoked_slot_ids()), set(TIGHT_EXITS))
        # Current generation stays at v2.
        self.assertEqual(self.orch.gen_vault.current_state().version_seq, 2)

    def test_rollback_restores_old_limit_weights_and_calibration(self) -> None:
        switch = self.orch.switch_rules(
            {
                "max_leak_rate_pa_per_h": 0.30,
                "hotzone_weight": 0.90,
                "sparse_weight": 0.10,
                "rrf_k": 120,
                "calibrator_temperature": 2.0,
                "feature_weights": {"leak_safety_margin": 0.40},
            },
            expected_version=1,
        )
        self.assertEqual(switch["to_version_seq"], 2)

        rollback = self.orch.rollback(target_version=1, expected_version=2)
        self.assertTrue(rollback["accepted"])
        self.assertEqual(rollback["kind"], "RULE_ROLLBACK")
        self.assertEqual(tuple(rollback["restored_slot_ids"]), TIGHT_EXITS)
        self.assertTrue(rollback["reconciliation"]["matches_live"])
        report = self.orch.verify_rule_receipt(rollback["receipt_id"])
        self.assertTrue(report["verified"], report)

        # All rule dimensions restored to the v1 bundle.
        self.assertAlmostEqual(self.orch.revoker.max_leak_rate_pa_per_h, 0.67)
        self.assertAlmostEqual(self.orch.search_service.hotzone_weight, 0.62)
        self.assertAlmostEqual(self.orch.search_service.sparse_weight, 0.38)
        self.assertEqual(self.orch.search_service.rrf_k, 60)
        self.assertAlmostEqual(self.orch.search_service.ips_decay_gamma, 0.35)
        self.assertAlmostEqual(self.orch.calibrator.temperature, 1.25)
        self.assertAlmostEqual(self.orch.calibrator.feature_weights["leak_safety_margin"], 0.20)
        self.assertEqual(self.orch.live_queryable_slots()["queryable_count"], 6)

        after = self.orch.search_slots("GH4169", 985.0, 0.02, "N2", top_k=10)
        ids = [c["slot_id"] for c in after["rrf_candidates"]]
        self.assertIn("VF01-20261206-0800", ids)
        self.assertEqual(after["rule"]["max_leak_rate_pa_per_h"], 0.67)
        self.assertEqual(after["rule_fingerprint"], rule_fingerprint(
            {
                "policy_version": "2026.12-vac-v1",
                "max_leak_rate_pa_per_h": 0.67,
                "rrf_k": 60,
                "hotzone_weight": 0.62,
                "sparse_weight": 0.38,
                "ips_decay_gamma": 0.35,
                "ips_min_propensity": 0.15,
                "calibrator_temperature": 1.25,
                "welford_eps": 1e-8,
                "feature_weights": {
                    "thermal_match": 0.35,
                    "vacuum_margin": 0.28,
                    "fixture_utilization": 0.17,
                    "leak_safety_margin": 0.20,
                },
            }
        ))

    def test_late_recheck_after_rollback_uses_restored_limit_and_reconciles(self) -> None:
        self.orch.switch_rules({"max_leak_rate_pa_per_h": 0.30}, expected_version=1)
        self.orch.rollback(target_version=1, expected_version=2)

        # 0.50 Pa/h is over the tightened 0.30 limit but within the restored 0.67.
        recheck = self.orch.submit_leak_recheck(
            {
                "recheck_id": "RC-LATE-001",
                "slot_id": "VF03-20261206-0900",
                "measured_leak_pa_per_h": 0.50,
                "arrived_utc": "2026-12-08T09:00:00Z",
                "note": "post-repair re-inspection arriving after rollback",
            }
        )
        self.assertTrue(recheck["accepted"])
        self.assertEqual(recheck["kind"], "LEAK_RECHECK")
        self.assertEqual(tuple(recheck["governed_slot_ids"]), ("VF03-20261206-0900",))
        self.assertFalse(recheck["breached_under_current_rules"])
        self.assertEqual(recheck["status_code"], "RECHECK_WITHIN_THRESHOLD")
        self.assertEqual(tuple(recheck["revoked_slot_ids"]), ())
        self.assertEqual(recheck["rule_bundle"]["max_leak_rate_pa_per_h"], 0.67)
        self.assertTrue(recheck["reconciliation"]["matches_live"])
        report = self.orch.verify_rule_receipt(recheck["receipt_id"])
        self.assertTrue(report["verified"], report)

        # Counterfactual: the same record would have breached under the tight bundle.
        alt = {item["max_leak_rate_pa_per_h"]: item for item in recheck["alternative_evaluations"]}
        self.assertTrue(alt[0.30]["breached"])
        self.assertFalse(alt[0.67]["breached"])
        self.assertTrue(alt[0.67]["is_current"])

        # The governed schedule remains actually queryable.
        search = self.orch.search_slots("TC4", 930.0, 0.05, "Ar", top_k=10)
        self.assertIn("VF03-20261206-0900", [c["slot_id"] for c in search["rrf_candidates"]])

    def test_recheck_window_scope_governs_only_half_open_overlapping_slots(self) -> None:
        recheck = self.orch.submit_leak_recheck(
            {
                "recheck_id": "RC-WINDOW-1",
                "furnace_id": "VAC-01",
                "measured_leak_pa_per_h": 0.40,
                "window_start_utc": "2026-12-06T06:00:00Z",
                "window_end_utc": "2026-12-06T12:00:00Z",
            }
        )
        self.assertEqual(
            tuple(recheck["governed_slot_ids"]),
            ("VF01-20261206-0600", "VF01-20261206-0800", "VF01-20261206-1000"),
        )
        # 0.40 <= 0.67 old limit -> no revocation.
        self.assertFalse(recheck["breached_under_current_rules"])
        self.assertTrue(recheck["reconciliation"]["matches_live"])

        # A window that only touches boundaries still uses half-open semantics:
        # [08:00, 10:00) governs exactly the middle cycle.
        adjacent = self.orch.submit_leak_recheck(
            {
                "recheck_id": "RC-WINDOW-2",
                "furnace_id": "VAC-01",
                "measured_leak_pa_per_h": 0.90,
                "window_start_utc": "2026-12-06T08:00:00Z",
                "window_end_utc": "2026-12-06T10:00:00Z",
            }
        )
        self.assertEqual(tuple(adjacent["governed_slot_ids"]), ("VF01-20261206-0800",))
        self.assertTrue(adjacent["breached_under_current_rules"])
        self.assertEqual(tuple(adjacent["revoked_slot_ids"]), ("VF01-20261206-0800",))
        self.assertTrue(self.orch.revoker.is_revoked("VF01-20261206-0800"))
        search = self.orch.search_slots("Inconel 718", 995.0, 0.02, "N2", top_k=10)
        self.assertNotIn("VF01-20261206-0800", [c["slot_id"] for c in search["rrf_candidates"]])
        self.assertTrue(adjacent["reconciliation"]["matches_live"])

    def test_recheck_for_unknown_slot_issues_reconciling_empty_scope_receipt(self) -> None:
        receipt = self.orch.submit_leak_recheck(
            {"recheck_id": "RC-GHOST", "slot_id": "VF99-NOPE", "measured_leak_pa_per_h": 5.0}
        )
        self.assertEqual(tuple(receipt["governed_slot_ids"]), ())
        self.assertEqual(tuple(receipt["revoked_slot_ids"]), ())
        self.assertTrue(receipt["reconciliation"]["matches_live"])
        self.assertEqual(self.orch.live_queryable_slots()["queryable_count"], 6)

    def test_relaxation_switch_lifts_rule_owned_tombstones(self) -> None:
        self.orch.switch_rules({"max_leak_rate_pa_per_h": 0.30}, expected_version=1)
        tight_receipt = self.orch.list_rule_receipts(kind="RULE_SWITCH")[0]
        self.assertEqual(set(tight_receipt["exited_slot_ids"]), set(TIGHT_EXITS))

        relaxed = self.orch.switch_rules({"max_leak_rate_pa_per_h": 0.67}, expected_version=2)
        self.assertTrue(relaxed["accepted"])
        self.assertEqual(set(relaxed["lifted_slot_ids"]), set(TIGHT_EXITS))
        self.assertEqual(self.orch.live_queryable_slots()["queryable_count"], 6)
        self.assertTrue(relaxed["reconciliation"]["matches_live"])
        search = self.orch.search_slots("GH4169", 985.0, 0.02, "N2", top_k=10)
        self.assertIn("VF01-20261206-0800", [c["slot_id"] for c in search["rrf_candidates"]])


class TestRuleBundlePinning(unittest.TestCase):
    def test_fingerprint_is_order_independent_and_sensitive(self) -> None:
        base = {
            "max_leak_rate_pa_per_h": 0.67,
            "rrf_k": 60,
            "hotzone_weight": 0.62,
            "sparse_weight": 0.38,
            "feature_weights": {
                "thermal_match": 0.35,
                "vacuum_margin": 0.28,
                "fixture_utilization": 0.17,
                "leak_safety_margin": 0.20,
            },
        }
        fp1 = rule_fingerprint(base)
        reordered = {
            "sparse_weight": 0.38,
            "rrf_k": 60,
            "max_leak_rate_pa_per_h": 0.67,
            "hotzone_weight": 0.62,
            "feature_weights": {
                "leak_safety_margin": 0.20,
                "fixture_utilization": 0.17,
                "vacuum_margin": 0.28,
                "thermal_match": 0.35,
            },
        }
        self.assertEqual(fp1, rule_fingerprint(reordered))
        tighter = dict(base, max_leak_rate_pa_per_h=0.30)
        self.assertNotEqual(fp1, rule_fingerprint(tighter))

    def test_invalid_bundle_params_rejected(self) -> None:
        with self.assertRaises(ValueError):
            RuleBundle.from_policy_mapping({"max_leak_rate_pa_per_h": 0.0})
        with self.assertRaises(ValueError):
            RuleBundle.from_policy_mapping({"hotzone_weight": -1.0})
        with self.assertRaises(ValueError):
            RuleBundle.from_policy_mapping({"feature_weights": {"unknown_feat": 1.0}})
        with self.assertRaises(ValueError):
            RuleBundle.from_policy_mapping({"ips_min_propensity": 1.5})

    def test_pinned_bundle_changes_search_scores_and_leak_feature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            orch = _build_orch(Path(tmp))
            try:
                q = QuenchSearchQuery(
                    target_temp_c=985.0,
                    required_vacuum_pa=0.02,
                    quench_gas="N2",
                    canonical_alloy="AMS 5662",
                    top_k=5,
                )
                old_bundle = RuleBundle.from_policy_mapping(
                    {"max_leak_rate_pa_per_h": 0.67, "rrf_k": 60, "hotzone_weight": 0.62, "sparse_weight": 0.38}
                )
                tight_bundle = RuleBundle.from_policy_mapping(
                    {"max_leak_rate_pa_per_h": 0.30, "rrf_k": 10, "hotzone_weight": 0.9, "sparse_weight": 0.1}
                )
                old_resp = orch.search_service.search(q, config_hash="pin-old", rule_bundle=old_bundle)
                tight_resp = orch.search_service.search(q, config_hash="pin-tight", rule_bundle=tight_bundle)
                old_by_id = {c.slot_id: c for c in old_resp.candidates}
                tight_by_id = {c.slot_id: c for c in tight_resp.candidates}
                # Tight bundle excludes the 0.31-leak slot via the revoker? The
                # revoker still has no tombstone here; pinning only changes the
                # leak feature normalization + fusion params, so compare scores.
                common = set(old_by_id) & set(tight_by_id)
                self.assertTrue(common)
                for sid in common:
                    self.assertNotAlmostEqual(
                        old_by_id[sid].rrf_score,
                        tight_by_id[sid].rrf_score,
                        places=9,
                    )
                # leak_safety_feat under tight limit is more punitive for leaky slots.
                leaky = "VF01-20261206-0800"
                if leaky in old_by_id and leaky in tight_by_id:
                    self.assertLess(
                        tight_by_id[leaky].leak_safety_feat,
                        old_by_id[leaky].leak_safety_feat,
                    )
                # Recompute RRF exactly from the response rank ingredients.
                for cand in old_resp.candidates:
                    expected = compute_rrf_score(
                        hotzone_rank=cand.hotzone_rank,
                        sparse_rank=cand.sparse_rank,
                        rrf_k=old_bundle.rrf_k,
                        hotzone_weight=old_bundle.hotzone_weight,
                        sparse_weight=old_bundle.sparse_weight,
                        ips_weight=cand.ips_weight,
                    )
                    self.assertAlmostEqual(expected, cand.rrf_score, places=7)
            finally:
                orch.close()


class TestRuleSwitchConcurrency(unittest.TestCase):
    def test_concurrent_searches_and_switches_always_share_one_bundle(self) -> None:
        orch = _build_orch()
        errors: list[BaseException] = []
        observed: list[dict] = []
        observed_lock = threading.Lock()

        queries = (
            ("GH4169", 985.0, 0.02, "N2"),
            ("TC4", 930.0, 0.05, "Ar"),
            ("GH3030", 1120.0, 0.002, "He"),
        )
        searches_per_worker = 30

        def search_worker(worker_id: int) -> None:
            try:
                for i in range(searches_per_worker):
                    alloy, temp, vac, gas = queries[(worker_id + i) % len(queries)]
                    res = orch.search_slots(alloy, temp, vac, gas, top_k=8)
                    with observed_lock:
                        observed.append(res)
            except BaseException as exc:  # pragma: no cover - recorded for assertion
                errors.append(exc)

        def switch_worker() -> None:
            try:
                thresholds = (0.30, 0.67)
                for i in range(24):
                    orch.switch_rules({"max_leak_rate_pa_per_h": thresholds[i % 2]})
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=search_worker, args=(wid,)) for wid in range(6)]
        sw = threading.Thread(target=switch_worker)
        for t in threads:
            t.start()
        sw.start()
        sw.join(timeout=120)
        for t in threads:
            t.join(timeout=120)

        self.assertFalse(errors, msg=[repr(e) for e in errors])
        self.assertEqual(len(observed), 6 * searches_per_worker)

        history_hashes = {item["policy_digest"] for item in orch.wal_store.list_history(limit=1000)}
        for res in observed:
            rule = res["rule"]
            self.assertIn(rule["max_leak_rate_pa_per_h"], (0.30, 0.67))
            self.assertTrue(rule["rule_fingerprint"])
            self.assertIn(res["config_hash"], history_hashes)

            rrf_ids = [c["slot_id"] for c in res["rrf_candidates"]]
            cal_cands = res["calibrated_ranking"]["candidates"]
            cal_ids = [c["slot_id"] for c in cal_cands]
            # Same candidate list feeds calibration, under the same pinned bundle.
            self.assertEqual(set(rrf_ids), set(cal_ids))

            # RRF scores reproduce with the response's pinned rule parameters.
            rrf_by_id = {c["slot_id"]: c for c in res["rrf_candidates"]}
            for cand in res["rrf_candidates"]:
                recomputed = compute_rrf_score(
                    hotzone_rank=cand["hotzone_rank"],
                    sparse_rank=cand["sparse_rank"],
                    rrf_k=rule["rrf_k"],
                    hotzone_weight=rule["hotzone_weight"],
                    sparse_weight=rule["sparse_weight"],
                    ips_weight=cand["ips_weight"],
                )
                self.assertAlmostEqual(recomputed, cand["rrf_score"], places=6)

            # Calibration probabilities reproduce with the pinned temperature
            # and the raw utilities embed the pinned feature weights + RRF prior.
            probs = shifted_softmax(
                [c["raw_utility"] for c in cal_cands],
                temperature=rule["calibrator_temperature"],
            )
            for cal, prob in zip(cal_cands, probs):
                self.assertAlmostEqual(cal["calibrated_prob"], prob, places=6)
                rrf_prior = rrf_by_id[cal["slot_id"]]["rrf_score"]
                weighted_z = sum(
                    rule["feature_weights"][feat] * cal["z_features"][feat]
                    for feat in (
                        "thermal_match",
                        "vacuum_margin",
                        "fixture_utilization",
                        "leak_safety_margin",
                    )
                )
                self.assertAlmostEqual(cal["raw_utility"], weighted_z + 2.5 * rrf_prior, places=4)

            # Tight-bundle responses must never carry the evicted schedules.
            if rule["max_leak_rate_pa_per_h"] == 0.30:
                self.assertNotIn("VF01-20261206-0800", rrf_ids)
                self.assertNotIn("VF03-20261206-0900", rrf_ids)

        orch.close()


class TestRuleSwitchHttpApi(unittest.TestCase):
    def setUp(self) -> None:
        self.orch = _build_orch()
        self.server = create_http_server(host="127.0.0.1", port=0, orchestrator=self.orch)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.orch.close()
        self.thread.join(timeout=5)

    def test_routes_manifest_lists_rule_endpoints(self) -> None:
        st, routes = _http_json(f"{self.base}/routes")
        self.assertEqual(st, 200)
        paths = {item["path"] for item in routes["routes"]}
        for expected in (
            "/api/rules/switch",
            "/api/rules/rollback",
            "/api/rules/receipts",
            "/api/rules/receipts/{receipt_id}",
            "/api/leakrate/recheck",
            "/api/rules/receipts/verify",
            "/api/rules/queryable-slots",
        ):
            self.assertIn(expected, paths)
        self.assertGreaterEqual(len(routes["routes"]), 14)

    def test_switch_receipt_fetch_verify_rollback_and_recheck_over_http(self) -> None:
        st, queryable = _http_json(f"{self.base}/api/rules/queryable-slots")
        self.assertEqual(st, 200)
        self.assertEqual(queryable["queryable_count"], 6)

        st, sw = _http_json(
            f"{self.base}/api/rules/switch",
            method="POST",
            payload={"expected_version": 1, "reason": "http-tighten", "policy_updates": {"max_leak_rate_pa_per_h": 0.30}},
        )
        self.assertEqual(st, 200, sw)
        self.assertTrue(sw["accepted"])
        rid = sw["receipt_id"]
        self.assertEqual(tuple(sw["exited_slot_ids"]), TIGHT_EXITS)

        st, fetched = _http_json(f"{self.base}/api/rules/receipts/{rid}")
        self.assertEqual(st, 200)
        self.assertEqual(fetched["receipt_hash"], sw["receipt_hash"])

        st, verified = _http_json(
            f"{self.base}/api/rules/receipts/verify", method="POST", payload={"receipt_id": rid}
        )
        self.assertEqual(st, 200)
        self.assertTrue(verified["verified"], verified)

        st, listed = _http_json(f"{self.base}/api/rules/receipts")
        self.assertEqual(st, 200)
        self.assertIn(rid, {item["receipt_id"] for item in listed["receipts"]})

        # Roll back to the seed generation (v1) before the ambiguous recheck.
        st, rb = _http_json(
            f"{self.base}/api/rules/rollback", method="POST", payload={"target_version": 1}
        )
        self.assertEqual(st, 200, rb)
        self.assertEqual(tuple(rb["restored_slot_ids"]), TIGHT_EXITS)
        st, queryable_after = _http_json(f"{self.base}/api/rules/queryable-slots")
        self.assertEqual(queryable_after["queryable_count"], 6)

        st, rc = _http_json(
            f"{self.base}/api/leakrate/recheck",
            method="POST",
            payload={"recheck_id": "RC-HTTP-1", "slot_id": "VF03-20261206-0900", "measured_leak_pa_per_h": 0.50},
        )
        self.assertEqual(st, 200, rc)
        self.assertEqual(tuple(rc["governed_slot_ids"]), ("VF03-20261206-0900",))
        self.assertFalse(rc["breached_under_current_rules"])
        self.assertTrue(rc["reconciliation"]["matches_live"])

        # Legacy epoch policy entry still returns the receipt-shaped conflict on stale version.
        st, conflict = _http_json(
            f"{self.base}/api/epoch/transition",
            method="POST",
            payload={"mode": "policy", "expected_version": 0, "policy_updates": {"rrf_k": 25}},
        )
        self.assertEqual(st, 409)
        self.assertEqual(conflict["status_code"], "STALE_GENERATION_CONFLICT")

        # Unknown receipt -> 404 on both fetch and verify.
        st, missing = _http_json(f"{self.base}/api/rules/receipts/RSW-DOES-NOT-EXIST")
        self.assertEqual(st, 404)
        self.assertEqual(missing["error"], "RECEIPT_NOT_FOUND")
        st, missing_verify = _http_json(
            f"{self.base}/api/rules/receipts/verify", method="POST", payload={"receipt_id": "NOPE"}
        )
        self.assertEqual(st, 404)
        self.assertFalse(missing_verify["verified"])

        # Invalid rule payload -> 400.
        st, bad = _http_json(
            f"{self.base}/api/rules/switch",
            method="POST",
            payload={"policy_updates": {"hotzone_weight": -3.0}},
        )
        self.assertEqual(st, 400)
        self.assertEqual(bad["error"], "INVALID_REQUEST")

    def test_http_concurrent_search_during_switch_uses_consistent_rules(self) -> None:
        errors: list[str] = []

        def searcher() -> None:
            try:
                for _ in range(12):
                    st, body = _http_json(
                        f"{self.base}/api/slots/search",
                        method="POST",
                        payload={
                            "alloy_code": "GH4169",
                            "target_temp_c": 985.0,
                            "required_vacuum_pa": 0.02,
                            "quench_gas": "N2",
                        },
                    )
                    if st != 200:
                        errors.append(f"search status {st}: {body}")
                    elif not body.get("rule_fingerprint"):
                        errors.append("missing rule fingerprint")
            except Exception as exc:  # pragma: no cover
                errors.append(repr(exc))

        def switcher() -> None:
            for threshold in (0.30, 0.67, 0.30, 0.67):
                st, body = _http_json(
                    f"{self.base}/api/rules/switch",
                    method="POST",
                    payload={"policy_updates": {"max_leak_rate_pa_per_h": threshold}},
                )
                if st != 200 or not body.get("accepted"):
                    errors.append(f"switch status {st}: {body}")

        threads = [threading.Thread(target=searcher) for _ in range(4)]
        sw = threading.Thread(target=switcher)
        for t in threads:
            t.start()
        sw.start()
        sw.join(timeout=60)
        for t in threads:
            t.join(timeout=60)
        self.assertEqual(errors, [])


class TestRuleCliCommands(unittest.TestCase):
    def _run_cli_json(self, argv: list[str]) -> dict:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(argv)
        self.assertEqual(rc, 0, buf.getvalue())
        return json.loads(buf.getvalue())

    def test_rules_switch_cli_emits_receipt(self) -> None:
        parsed = self._run_cli_json(
            ["rules", "--action", "switch", "--max-leak-rate", "0.30", "--expected-version", "1"]
        )
        self.assertTrue(parsed["accepted"])
        self.assertTrue(parsed["receipt_id"].startswith("RSW-"))
        self.assertEqual(tuple(parsed["exited_slot_ids"]), TIGHT_EXITS)
        self.assertTrue(parsed["reconciliation"]["matches_live"])

    def test_rules_queryable_cli_reports_seed_universe(self) -> None:
        parsed = self._run_cli_json(["rules", "--action", "queryable"])
        self.assertEqual(parsed["queryable_count"], 6)

    def test_epoch_advance_cli_uses_receipt_switch_entry(self) -> None:
        parsed = self._run_cli_json(
            ["epoch", "--action", "advance", "--max-leak-rate", "0.30", "--rrf-k", "40", "--expected-version", "1"]
        )
        self.assertTrue(parsed["accepted"])
        self.assertIn("receipt_hash", parsed)
        self.assertEqual(tuple(parsed["exited_slot_ids"]), TIGHT_EXITS)
        self.assertEqual(parsed["to_bundle"]["rrf_k"], 40)


if __name__ == "__main__":
    unittest.main()
