"""Pure-stdlib ThreadingHTTPServer JSON API for vacuum_furnace_index."""

from __future__ import annotations

import argparse
import json
import os
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .pipeline import VacuumFurnaceOrchestrator

ROUTE_MANIFEST = (
    {"method": "GET", "path": "/healthz", "summary": "Liveness probe with WAL and ledger status"},
    {"method": "GET", "path": "/routes", "summary": "List available HTTP JSON endpoints"},
    {"method": "GET", "path": "/api/epoch/status", "summary": "Current generation version, config_hash, and slots"},
    {"method": "GET", "path": "/api/ledger", "summary": "Hash-chained publish/rollback ledger entries"},
    {"method": "GET", "path": "/api/rules/queryable-slots", "summary": "Live queryable schedule set under the current rule bundle"},
    {"method": "GET", "path": "/api/rules/receipts", "summary": "List verifiable rule-switch/rollback/recheck receipts"},
    {"method": "GET", "path": "/api/rules/receipts/{receipt_id}", "summary": "Fetch one rule-switch receipt"},
    {"method": "GET", "path": "/api/rules/receipts/{receipt_id}/verify", "summary": "Re-verify receipt hash, ledger chain, and live reconciliation"},
    {"method": "POST", "path": "/api/deltas/ingest", "summary": "Ingest incremental charge-lot deltas"},
    {"method": "POST", "path": "/api/leakrate/revoke", "summary": "Revoke overlapping slots on pressure-rise violation"},
    {"method": "POST", "path": "/api/leakrate/recheck", "summary": "Submit a late leak-rate recheck and get its governed-schedule receipt"},
    {"method": "POST", "path": "/api/slots/search", "summary": "Multi-signal RRF search + batch-invariant calibration"},
    {"method": "POST", "path": "/api/rules/switch", "summary": "Switch leak limit/recall weights/calibration params with a reconciled receipt"},
    {"method": "POST", "path": "/api/rules/rollback", "summary": "Roll back rules and slots to a generation with a receipt"},
    {"method": "POST", "path": "/api/rules/receipts/verify", "summary": "Verify a receipt by id (hash, ledger chain, live slot reconciliation)"},
    {"method": "POST", "path": "/api/epoch/transition", "summary": "Advance policy or rollback to target generation"},
    {"method": "POST", "path": "/api/ledger/export", "summary": "Atomic fsync+replace JSON export of audit ledger"},
    {"method": "POST", "path": "/api/eval/run", "summary": "Offline MRR/NDCG@k/Recall@k evaluation"},
)


class FurnaceHttpHandler(BaseHTTPRequestHandler):
    """HTTP JSON request dispatcher backed by a shared VacuumFurnaceOrchestrator."""

    orchestrator: VacuumFurnaceOrchestrator

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length", "")
        if not length_header:
            raise ValueError("Content-Length header is required")
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if length <= 0 or length > 2_000_000:
            raise ValueError("request body size out of bounds")
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"malformed JSON payload: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be an object")
        return parsed

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/api/rule-receipts":
            path = "/api/rules/receipts"
        elif path.startswith("/api/rule-receipts/"):
            path = "/api/rules/receipts/" + path[len("/api/rule-receipts/"):]
        if path == "/healthz":
            state = self.orchestrator.gen_vault.current_state()
            verify = self.orchestrator.ledger.verify_chain()
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "version_seq": state.version_seq,
                    "gen_label": state.gen_label,
                    "config_hash": state.config_hash,
                    "wal_degraded": state.wal_degraded,
                    "ledger_valid": verify.valid,
                },
            )
            return
        if path == "/routes":
            self._send_json(HTTPStatus.OK, {"routes": list(ROUTE_MANIFEST)})
            return
        if path == "/api/epoch/status":
            state = self.orchestrator.gen_vault.current_state()
            self._send_json(
                HTTPStatus.OK,
                {
                    "state": state.to_dict(),
                    "history": self.orchestrator.wal_store.list_history(limit=10),
                },
            )
            return
        if path == "/api/ledger":
            summary = self.orchestrator.ledger.get_summary()
            verify = self.orchestrator.ledger.verify_chain()
            self._send_json(
                HTTPStatus.OK,
                {
                    "valid": verify.valid,
                    "entry_count": summary.entry_count,
                    "tail_hash": summary.tail_hash,
                    "event_counts": summary.event_counts,
                    "entries": [e.to_dict() for e in self.orchestrator.ledger.entries()],
                },
            )
            return
        if path == "/api/rules/queryable-slots":
            self._send_json(HTTPStatus.OK, self.orchestrator.live_queryable_slots())
            return
        if path == "/api/rules/receipts":
            kind = self.headers.get("X-Receipt-Kind", "") or None
            receipts = self.orchestrator.list_rule_receipts(kind=kind)
            self._send_json(HTTPStatus.OK, {"receipts": receipts, "count": len(receipts)})
            return
        if path.startswith("/api/rules/receipts/"):
            suffix = path[len("/api/rules/receipts/"):]
            if suffix.endswith("/verify"):
                receipt_id = suffix[: -len("/verify")]
                report = self.orchestrator.verify_rule_receipt(receipt_id)
                status = HTTPStatus.OK if report.get("found") else HTTPStatus.NOT_FOUND
                self._send_json(status, report)
                return
            receipt_id = suffix
            receipt = self.orchestrator.get_rule_receipt(receipt_id)
            if receipt is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "RECEIPT_NOT_FOUND", "receipt_id": receipt_id},
                )
                return
            self._send_json(HTTPStatus.OK, receipt)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "path": path})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/api/policy/switch":
            path = "/api/rules/switch"
        elif path == "/api/leakrate/rechecks":
            path = "/api/leakrate/recheck"
        elif path == "/api/rule-receipts/verify":
            path = "/api/rules/receipts/verify"
        try:
            body = self._read_json_body()
            if path == "/api/deltas/ingest":
                records = body.get("records")
                if not isinstance(records, list):
                    raise ValueError("records must be a JSON array")
                expected_ver = body.get("expected_version")
                res = self.orchestrator.ingest_deltas(records=records, expected_version=expected_ver)
                status = HTTPStatus.CONFLICT if not res["generation"]["accepted"] else HTTPStatus.OK
                self._send_json(status, res)
                return

            if path == "/api/leakrate/revoke":
                for req_key in ("furnace_id", "measured_leak_pa_per_h", "window_start_utc", "window_end_utc"):
                    if req_key not in body:
                        raise ValueError(f"missing required field: {req_key}")
                expected_ver = body.get("expected_version")
                res = self.orchestrator.revoke_leak_incident(body, expected_version=expected_ver)
                status = HTTPStatus.CONFLICT if not res["generation"]["accepted"] else HTTPStatus.OK
                self._send_json(status, res)
                return

            if path == "/api/leakrate/recheck":
                if isinstance(body.get("records"), list):
                    receipts = [self.orchestrator.submit_leak_recheck(record) for record in body["records"]]
                    self._send_json(
                        HTTPStatus.OK,
                        {"count": len(receipts), "recheck_receipts": receipts},
                    )
                    return
                res = self.orchestrator.submit_leak_recheck(body)
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/rules/switch":
                updates = body.get("policy_updates")
                if updates is None and isinstance(body.get("rules"), dict):
                    updates = body["rules"]
                if updates is None:
                    updates = {
                        key: body[key]
                        for key in (
                            "max_leak_rate_pa_per_h",
                            "rrf_k",
                            "hotzone_weight",
                            "sparse_weight",
                            "ips_decay_gamma",
                            "ips_min_propensity",
                            "calibrator_temperature",
                            "welford_eps",
                            "feature_weights",
                            "policy_version",
                        )
                        if key in body
                    }
                if not isinstance(updates, dict) or not updates:
                    raise ValueError("policy_updates must be a non-empty object")
                res = self.orchestrator.switch_rules(
                    policy_updates=updates,
                    expected_version=body.get("expected_version"),
                    reason=str(body.get("reason", "http_rule_switch")),
                    policy_version=body.get("policy_version") or None,
                    receipt_id=body.get("receipt_id"),
                )
                status = HTTPStatus.CONFLICT if not res.get("accepted") else HTTPStatus.OK
                self._send_json(status, res)
                return

            if path == "/api/rules/rollback":
                if "target_version" not in body:
                    raise ValueError("target_version is required for rule rollback")
                res = self.orchestrator.rollback(
                    target_version=int(body["target_version"]),
                    expected_version=body.get("expected_version"),
                )
                status = HTTPStatus.CONFLICT if not res.get("accepted") else HTTPStatus.OK
                self._send_json(status, res)
                return

            if path == "/api/rules/receipts/verify":
                receipt_id = body.get("receipt_id")
                if not receipt_id:
                    raise ValueError("receipt_id is required")
                report = self.orchestrator.verify_rule_receipt(str(receipt_id))
                status = HTTPStatus.OK if report.get("found") else HTTPStatus.NOT_FOUND
                self._send_json(status, report)
                return

            if path == "/api/slots/search":
                for req_key in ("alloy_code", "target_temp_c", "required_vacuum_pa", "quench_gas"):
                    if req_key not in body:
                        raise ValueError(f"missing required field: {req_key}")
                res = self.orchestrator.search_slots(
                    alloy_code=str(body["alloy_code"]),
                    target_temp_c=float(body["target_temp_c"]),
                    required_vacuum_pa=float(body["required_vacuum_pa"]),
                    quench_gas=str(body["quench_gas"]),
                    process_route=str(body.get("process_route", "")),
                    fixture_type=str(body.get("fixture_type", "")),
                    top_k=int(body.get("top_k", 5)),
                )
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/epoch/transition":
                mode = str(body.get("mode", "")).strip().lower()
                expected_ver = body.get("expected_version")
                if mode == "rollback":
                    if "target_version" not in body:
                        raise ValueError("target_version is required for rollback")
                    res = self.orchestrator.rollback(
                        target_version=int(body["target_version"]),
                        expected_version=expected_ver,
                    )
                elif mode == "policy":
                    updates = body.get("policy_updates")
                    if not isinstance(updates, dict) or not updates:
                        raise ValueError("policy_updates must be a non-empty object")
                    res = self.orchestrator.update_policy(updates=updates, expected_version=expected_ver)
                else:
                    raise ValueError("mode must be 'rollback' or 'policy'")
                status = HTTPStatus.CONFLICT if not res["accepted"] else HTTPStatus.OK
                self._send_json(status, res)
                return

            if path == "/api/ledger/export":
                target = body.get("target_path")
                res = self.orchestrator.export_ledger(target_path=target)
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/eval/run":
                cases = body.get("queries")
                if not isinstance(cases, list):
                    raise ValueError("queries must be a JSON array")
                k = int(body.get("k", 5))
                res = self.orchestrator.evaluate_queries(cases, k=k)
                self._send_json(HTTPStatus.OK, res)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "path": path})
        except (ValueError, TypeError, KeyError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_REQUEST", "detail": str(exc)})


def create_http_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    orchestrator: VacuumFurnaceOrchestrator | None = None,
) -> ThreadingHTTPServer:
    orch = orchestrator or VacuumFurnaceOrchestrator(
        config_dir=os.environ.get("VFI_CONFIG_DIR") or None,
        db_path=os.environ.get("VFI_WAL_DB") or ":memory:",
        ledger_export_path=os.environ.get("VFI_LEDGER_EXPORT") or None,
    )

    class BoundHandler(FurnaceHttpHandler):
        pass

    BoundHandler.orchestrator = orch
    server = ThreadingHTTPServer((host, port), BoundHandler)
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="Start vacuum_furnace_index HTTP server")
    parser.add_argument("--host", default=os.environ.get("VFI_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("VFI_PORT", "8000")))
    args = parser.parse_args()

    srv = create_http_server(host=args.host, port=args.port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
