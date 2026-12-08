"""Structured JSON CLI for vacuum_furnace_index."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from .pipeline import VacuumFurnaceOrchestrator


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vacuum_furnace_index",
        description="Aerospace vacuum furnace schedule incremental index and leak-rate rollback CLI",
    )
    parser.add_argument(
        "--config-dir",
        default=os.environ.get("VFI_CONFIG_DIR", ""),
        help="Path to furnace policy and seed config directory",
    )
    parser.add_argument(
        "--db-path",
        default=os.environ.get("VFI_WAL_DB", ":memory:"),
        help="SQLite WAL file path (or :memory:)",
    )
    parser.add_argument(
        "--export-path",
        default=os.environ.get("VFI_LEDGER_EXPORT", ""),
        help="Target path for atomic ledger JSON export",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run full incremental index, leak-rate revocation, and rollback demo")
    sub.add_parser("degraded", help="Run dirty-input and blocked-path fallback degradation scenario")

    search_p = sub.add_parser("search", help="Search and calibrate candidate vacuum furnace slots")
    search_p.add_argument("--alloy", required=True, help="Alloy code or alias (e.g. 'Inconel 718', 'GH4169')")
    search_p.add_argument("--temp-c", type=float, required=True, help="Target hot-zone temperature in Celsius")
    search_p.add_argument("--vacuum-pa", type=float, required=True, help="Required ultimate vacuum in Pascals")
    search_p.add_argument("--gas", required=True, help="Quench gas (N2, Ar, He)")
    search_p.add_argument("--process", default="", help="Optional heat-treatment process route")
    search_p.add_argument("--fixture", default="", help="Optional fixture type")
    search_p.add_argument("--top-k", type=int, default=5, help="Maximum candidates to return")

    epoch_p = sub.add_parser("epoch", help="Inspect or transition furnace schedule generation")
    epoch_p.add_argument("--action", choices=["status", "advance", "rollback", "history"], default="status")
    epoch_p.add_argument("--expected-version", type=int, default=None)
    epoch_p.add_argument("--target-version", type=int, default=None)
    epoch_p.add_argument("--rrf-k", type=int, default=None)
    epoch_p.add_argument("--max-leak-rate", type=float, default=None)
    epoch_p.add_argument("--hotzone-weight", type=float, default=None)
    epoch_p.add_argument("--sparse-weight", type=float, default=None)
    epoch_p.add_argument("--calibrator-temperature", type=float, default=None)
    epoch_p.add_argument("--feature-weight", action="append", default=[], help="Calibration weight as key=value (repeatable)")
    epoch_p.add_argument("--reason", default="cli_epoch_advance")

    rules_p = sub.add_parser("rules", help="Switch rule bundles, issue/verify schedule receipts, and submit rechecks")
    rules_p.add_argument(
        "--action",
        choices=["switch", "rollback", "recheck", "receipt", "verify", "list", "queryable"],
        default="status",
    )
    rules_p.add_argument("--expected-version", type=int, default=None)
    rules_p.add_argument("--target-version", type=int, default=None)
    rules_p.add_argument("--receipt-id", default=None)
    rules_p.add_argument("--reason", default="cli_rule_switch")
    rules_p.add_argument("--policy-version", default=None)
    rules_p.add_argument("--max-leak-rate", type=float, default=None)
    rules_p.add_argument("--rrf-k", type=int, default=None)
    rules_p.add_argument("--hotzone-weight", type=float, default=None)
    rules_p.add_argument("--sparse-weight", type=float, default=None)
    rules_p.add_argument("--ips-gamma", type=float, default=None)
    rules_p.add_argument("--ips-min-propensity", type=float, default=None)
    rules_p.add_argument("--calibrator-temperature", type=float, default=None)
    rules_p.add_argument("--welford-eps", type=float, default=None)
    rules_p.add_argument("--feature-weight", action="append", default=[], help="Calibration weight key=value (repeatable)")
    rules_p.add_argument("--recheck-id", default=None)
    rules_p.add_argument("--slot-id", default=None)
    rules_p.add_argument("--furnace-id", default=None)
    rules_p.add_argument("--measured-leak", type=float, default=None)
    rules_p.add_argument("--window-start", default=None)
    rules_p.add_argument("--window-end", default=None)
    rules_p.add_argument("--note", default="")

    eval_p = sub.add_parser("eval", help="Run offline retrieval evaluation metrics")
    eval_p.add_argument("--input", default="", help="Path to JSON list of evaluation queries")
    eval_p.add_argument("--k", type=int, default=5, help="Cutoff k for NDCG@k and Recall@k")
    return parser


def _parse_feature_weights(items: Sequence[str]) -> dict[str, float]:
    weights: dict[str, float] = {}
    for item in items:
        if "=" not in item:
            raise SystemExit(f"--feature-weight expects key=value, got {item!r}")
        key, raw_value = item.split("=", 1)
        weights[key.strip()] = float(raw_value)
    return weights


def _rule_updates_from_args(args: argparse.Namespace) -> dict[str, object]:
    updates: dict[str, object] = {}
    if getattr(args, "max_leak_rate", None) is not None:
        updates["max_leak_rate_pa_per_h"] = args.max_leak_rate
    if getattr(args, "rrf_k", None) is not None:
        updates["rrf_k"] = args.rrf_k
    if getattr(args, "hotzone_weight", None) is not None:
        updates["hotzone_weight"] = args.hotzone_weight
    if getattr(args, "sparse_weight", None) is not None:
        updates["sparse_weight"] = args.sparse_weight
    if getattr(args, "ips_gamma", None) is not None:
        updates["ips_decay_gamma"] = args.ips_gamma
    if getattr(args, "ips_min_propensity", None) is not None:
        updates["ips_min_propensity"] = args.ips_min_propensity
    if getattr(args, "calibrator_temperature", None) is not None:
        updates["calibrator_temperature"] = args.calibrator_temperature
    if getattr(args, "welford_eps", None) is not None:
        updates["welford_eps"] = args.welford_eps
    feature_weights = _parse_feature_weights(getattr(args, "feature_weight", []) or [])
    if feature_weights:
        updates["feature_weights"] = feature_weights
    return updates


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    config_dir = args.config_dir or None
    export_path = args.export_path or None

    orch = VacuumFurnaceOrchestrator(
        config_dir=config_dir,
        db_path=args.db_path,
        ledger_export_path=export_path,
    )
    try:
        if args.command == "demo":
            result = orch.run_demo_scenario()
        elif args.command == "degraded":
            result = orch.run_degraded_scenario()
        elif args.command == "search":
            result = orch.search_slots(
                alloy_code=args.alloy,
                target_temp_c=args.temp_c,
                required_vacuum_pa=args.vacuum_pa,
                quench_gas=args.gas,
                process_route=args.process,
                fixture_type=args.fixture,
                top_k=args.top_k,
            )
        elif args.command == "epoch":
            if args.action == "status":
                result = orch.gen_vault.current_state().to_dict()
            elif args.action == "history":
                result = {"history": orch.wal_store.list_history(limit=20)}
            elif args.action == "advance":
                updates = _rule_updates_from_args(args)
                if not updates:
                    parser.error("epoch --action advance requires at least one rule update flag")
                result = orch.switch_rules(
                    policy_updates=updates,
                    expected_version=args.expected_version,
                    reason=args.reason,
                )
            else:
                if args.target_version is None:
                    parser.error("--target-version is required for --action rollback")
                result = orch.rollback(
                    target_version=args.target_version,
                    expected_version=args.expected_version,
                )
        elif args.command == "rules":
            result = _run_rules_command(orch, args, parser)
        elif args.command == "eval":
            eval_path = (
                Path(args.input)
                if args.input
                else Path(__file__).resolve().parents[2] / "sample_data" / "eval_queries_dirty.json"
            )
            cases = json.loads(eval_path.read_text(encoding="utf-8"))
            result = orch.evaluate_queries(cases, k=args.k)
        else:
            parser.error(f"unknown command: {args.command}")
            return 2

        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    finally:
        orch.close()


def _run_rules_command(orch: VacuumFurnaceOrchestrator, args: argparse.Namespace, parser: argparse.ArgumentParser) -> dict[str, object]:
    action = args.action
    if action == "switch":
        updates = _rule_updates_from_args(args)
        if not updates:
            parser.error("rules --action switch requires at least one rule parameter flag")
        return orch.switch_rules(
            policy_updates=updates,
            expected_version=args.expected_version,
            reason=args.reason,
            policy_version=args.policy_version,
            receipt_id=args.receipt_id,
        )
    if action == "rollback":
        if args.target_version is None:
            parser.error("rules --action rollback requires --target-version")
        return orch.rollback(
            target_version=args.target_version,
            expected_version=args.expected_version,
        )
    if action == "recheck":
        if args.measured_leak is None:
            parser.error("rules --action recheck requires --measured-leak")
        payload: dict[str, object] = {
            "recheck_id": args.recheck_id or "",
            "measured_leak_pa_per_h": args.measured_leak,
            "note": args.note,
        }
        if args.slot_id:
            payload["slot_id"] = args.slot_id
        if args.furnace_id:
            payload["furnace_id"] = args.furnace_id
        if args.window_start and args.window_end:
            payload["window_start_utc"] = args.window_start
            payload["window_end_utc"] = args.window_end
        return orch.submit_leak_recheck(payload)
    if action == "receipt":
        if not args.receipt_id:
            parser.error("rules --action receipt requires --receipt-id")
        receipt = orch.get_rule_receipt(args.receipt_id)
        if receipt is None:
            parser.error(f"receipt not found: {args.receipt_id}")
        return receipt
    if action == "verify":
        if not args.receipt_id:
            parser.error("rules --action verify requires --receipt-id")
        return orch.verify_rule_receipt(args.receipt_id)
    if action == "list":
        return {"receipts": orch.list_rule_receipts(), "count": len(orch.list_rule_receipts())}
    if action == "queryable":
        return orch.live_queryable_slots()
    parser.error(f"unknown rules action: {action}")
    return {}


if __name__ == "__main__":
    sys.exit(main())
