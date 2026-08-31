"""SQLite append-only event/checkpoint ledger with content-addressed receipts."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, sha256_bytes, sha256_json


ZERO_HASH = "0" * 64


class LedgerIntegrityError(RuntimeError):
    pass


class SQLiteLedger:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path, timeout=10, isolation_level=None)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA foreign_keys=ON")
        self._create_schema()

    def _create_schema(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                fixture_id TEXT NOT NULL,
                context_json TEXT NOT NULL,
                context_sha256 TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                run_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                previous_sha256 TEXT NOT NULL,
                event_sha256 TEXT NOT NULL,
                PRIMARY KEY (run_id, sequence),
                FOREIGN KEY (run_id) REFERENCES runs(run_id)
            );
            CREATE TABLE IF NOT EXISTS receipts (
                run_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                receipt_json TEXT NOT NULL,
                receipt_sha256 TEXT NOT NULL,
                PRIMARY KEY (run_id, task_id),
                UNIQUE (idempotency_key),
                FOREIGN KEY (run_id) REFERENCES runs(run_id)
            );
            """
        )

    def close(self) -> None:
        self.connection.close()

    def ensure_run(self, run_id: str, fixture_id: str, context: dict[str, Any]) -> None:
        serialized = canonical_bytes(context).decode("utf-8")
        context_sha256 = sha256_bytes(serialized.encode("utf-8"))
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            existing = self.connection.execute(
                "SELECT fixture_id, context_sha256 FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if existing is None:
                self.connection.execute(
                    "INSERT INTO runs(run_id, fixture_id, context_json, context_sha256) "
                    "VALUES (?, ?, ?, ?)",
                    (run_id, fixture_id, serialized, context_sha256),
                )
            elif existing["fixture_id"] != fixture_id or existing["context_sha256"] != context_sha256:
                raise LedgerIntegrityError("run ID is already bound to different immutable inputs")
            self.connection.execute("COMMIT")
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    def head(self, run_id: str) -> tuple[int, str]:
        row = self.connection.execute(
            "SELECT sequence, event_sha256 FROM events WHERE run_id = ? "
            "ORDER BY sequence DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        return (0, ZERO_HASH) if row is None else (int(row["sequence"]), str(row["event_sha256"]))

    def append_event(self, run_id: str, event_type: str, payload: dict[str, Any]) -> str:
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            sequence, previous = self.head(run_id)
            next_sequence = sequence + 1
            envelope = {
                "run_id": run_id,
                "sequence": next_sequence,
                "event_type": event_type,
                "payload": payload,
                "previous_sha256": previous,
            }
            event_sha256 = sha256_json(envelope)
            self.connection.execute(
                "INSERT INTO events(run_id, sequence, event_type, payload_json, "
                "previous_sha256, event_sha256) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    next_sequence,
                    event_type,
                    canonical_bytes(payload).decode("utf-8"),
                    previous,
                    event_sha256,
                ),
            )
            self.connection.execute("COMMIT")
            return event_sha256
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    def get_receipt(self, run_id: str, task_id: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT receipt_json, receipt_sha256 FROM receipts WHERE run_id = ? AND task_id = ?",
            (run_id, task_id),
        ).fetchone()
        if row is None:
            return None
        receipt = json.loads(row["receipt_json"])
        if receipt.get("receipt_sha256") != row["receipt_sha256"]:
            raise LedgerIntegrityError("stored receipt hash column disagrees with payload")
        unsigned = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
        if sha256_json(unsigned) != row["receipt_sha256"]:
            raise LedgerIntegrityError("stored receipt content failed hash verification")
        return receipt

    def record_receipt(self, run_id: str, receipt: dict[str, Any]) -> bool:
        receipt_hash = receipt.get("receipt_sha256")
        unsigned = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
        if not isinstance(receipt_hash, str) or sha256_json(unsigned) != receipt_hash:
            raise LedgerIntegrityError("receipt is not correctly hash-bound")
        serialized = canonical_bytes(receipt).decode("utf-8")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            existing = self.connection.execute(
                "SELECT receipt_sha256 FROM receipts WHERE idempotency_key = ?",
                (receipt["idempotency_key"],),
            ).fetchone()
            if existing is not None:
                if existing["receipt_sha256"] != receipt_hash:
                    raise LedgerIntegrityError(
                        "idempotency key collision attempted with different receipt"
                    )
                self.connection.execute("COMMIT")
                return False
            self.connection.execute(
                "INSERT INTO receipts(run_id, task_id, idempotency_key, receipt_json, "
                "receipt_sha256) VALUES (?, ?, ?, ?, ?)",
                (
                    run_id,
                    receipt["task_id"],
                    receipt["idempotency_key"],
                    serialized,
                    receipt_hash,
                ),
            )
            self.connection.execute("COMMIT")
            return True
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    def receipts(self, run_id: str) -> list[dict[str, Any]]:
        rows = self.connection.execute(
            "SELECT task_id FROM receipts WHERE run_id = ? ORDER BY task_id", (run_id,)
        ).fetchall()
        return [self.get_receipt(run_id, row["task_id"]) for row in rows]

    def events(self, run_id: str) -> list[dict[str, Any]]:
        rows = self.connection.execute(
            "SELECT * FROM events WHERE run_id = ? ORDER BY sequence", (run_id,)
        ).fetchall()
        return [
            {
                "run_id": row["run_id"],
                "sequence": row["sequence"],
                "event_type": row["event_type"],
                "payload": json.loads(row["payload_json"]),
                "previous_sha256": row["previous_sha256"],
                "event_sha256": row["event_sha256"],
            }
            for row in rows
        ]

    def verify_chain(self, run_id: str) -> str:
        previous = ZERO_HASH
        last_sequence = 0
        for event in self.events(run_id):
            if event["sequence"] != last_sequence + 1 or event["previous_sha256"] != previous:
                raise LedgerIntegrityError("event chain sequence or previous hash is invalid")
            envelope = {
                "run_id": run_id,
                "sequence": event["sequence"],
                "event_type": event["event_type"],
                "payload": event["payload"],
                "previous_sha256": event["previous_sha256"],
            }
            if sha256_json(envelope) != event["event_sha256"]:
                raise LedgerIntegrityError("event content failed hash verification")
            previous = event["event_sha256"]
            last_sequence = event["sequence"]
        return previous
