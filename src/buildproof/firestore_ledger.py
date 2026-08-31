"""Firestore-backed event/checkpoint ledger for the real Google Cloud path.

This module is not evidence that Firestore has been used. Evidence exists only
after a live run records project, database, document paths, timestamps, and
hashes. The local SQLite ledger remains an explicitly labelled offline mode.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .canonical import canonical_bytes, sha256_bytes, sha256_json
from .ledger import LedgerIntegrityError, ZERO_HASH


SAFE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,180}$")


def _safe_id(value: str, label: str) -> str:
    if not SAFE_ID.fullmatch(value) or value in {".", ".."}:
        raise ValueError(f"unsafe {label}: {value!r}")
    return value


class FirestoreLedger:
    """Transactional ledger whose API matches :class:`SQLiteLedger`."""

    def __init__(
        self,
        *,
        project: str,
        database: str = "(default)",
        namespace: str = "buildproof_demo_v1",
        client: Any | None = None,
    ) -> None:
        _safe_id(project, "project")
        _safe_id(namespace, "namespace")
        if client is None:
            try:
                from google.cloud import firestore
            except ImportError as exc:
                raise RuntimeError(
                    "google-cloud-firestore is required for the cloud ledger"
                ) from exc
            client = firestore.Client(project=project, database=database)
        self.client = client
        self.project = project
        self.database = database
        self.namespace = namespace
        self._runs = client.collection(f"{namespace}_runs")
        self._keys = client.collection(f"{namespace}_idempotency_keys")

    def close(self) -> None:
        close = getattr(self.client, "close", None)
        if callable(close):
            close()

    def _run_ref(self, run_id: str) -> Any:
        return self._runs.document(_safe_id(run_id, "run_id"))

    def ensure_run(self, run_id: str, fixture_id: str, context: dict[str, Any]) -> None:
        _safe_id(fixture_id, "fixture_id")
        run_ref = self._run_ref(run_id)
        serialized = canonical_bytes(context).decode("utf-8")
        context_sha256 = sha256_bytes(serialized.encode("utf-8"))
        transaction = self.client.transaction(max_attempts=5)

        from google.cloud import firestore

        @firestore.transactional
        def apply(tx: Any) -> None:
            snapshot = run_ref.get(transaction=tx)
            if not snapshot.exists:
                tx.create(
                    run_ref,
                    {
                        "run_id": run_id,
                        "fixture_id": fixture_id,
                        "context_json": serialized,
                        "context_sha256": context_sha256,
                        "head_sequence": 0,
                        "head_sha256": ZERO_HASH,
                    },
                )
                return
            existing = snapshot.to_dict() or {}
            if (
                existing.get("fixture_id") != fixture_id
                or existing.get("context_sha256") != context_sha256
            ):
                raise LedgerIntegrityError(
                    "run ID is already bound to different immutable inputs"
                )

        apply(transaction)

    def head(self, run_id: str) -> tuple[int, str]:
        snapshot = self._run_ref(run_id).get()
        if not snapshot.exists:
            return 0, ZERO_HASH
        value = snapshot.to_dict() or {}
        return int(value.get("head_sequence", 0)), str(value.get("head_sha256", ZERO_HASH))

    def append_event(self, run_id: str, event_type: str, payload: dict[str, Any]) -> str:
        run_ref = self._run_ref(run_id)
        transaction = self.client.transaction(max_attempts=5)

        from google.cloud import firestore

        @firestore.transactional
        def apply(tx: Any) -> str:
            snapshot = run_ref.get(transaction=tx)
            if not snapshot.exists:
                raise LedgerIntegrityError("run must exist before appending an event")
            run = snapshot.to_dict() or {}
            sequence = int(run.get("head_sequence", 0)) + 1
            previous = str(run.get("head_sha256", ZERO_HASH))
            envelope = {
                "run_id": run_id,
                "sequence": sequence,
                "event_type": event_type,
                "payload": payload,
                "previous_sha256": previous,
            }
            event_sha256 = sha256_json(envelope)
            event_ref = run_ref.collection("events").document(f"{sequence:08d}")
            tx.create(
                event_ref,
                {
                    **envelope,
                    "payload_json": canonical_bytes(payload).decode("utf-8"),
                    "event_sha256": event_sha256,
                },
            )
            tx.update(
                run_ref,
                {"head_sequence": sequence, "head_sha256": event_sha256},
            )
            return event_sha256

        return apply(transaction)

    def get_receipt(self, run_id: str, task_id: str) -> dict[str, Any] | None:
        snapshot = (
            self._run_ref(run_id)
            .collection("receipts")
            .document(_safe_id(task_id, "task_id"))
            .get()
        )
        if not snapshot.exists:
            return None
        stored = snapshot.to_dict() or {}
        receipt = json.loads(stored["receipt_json"])
        receipt_hash = stored["receipt_sha256"]
        if receipt.get("receipt_sha256") != receipt_hash:
            raise LedgerIntegrityError("stored receipt hash field disagrees with payload")
        unsigned = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
        if sha256_json(unsigned) != receipt_hash:
            raise LedgerIntegrityError("stored receipt content failed hash verification")
        return receipt

    def record_receipt(self, run_id: str, receipt: dict[str, Any]) -> bool:
        receipt_hash = receipt.get("receipt_sha256")
        unsigned = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
        if not isinstance(receipt_hash, str) or sha256_json(unsigned) != receipt_hash:
            raise LedgerIntegrityError("receipt is not correctly hash-bound")
        task_id = _safe_id(str(receipt["task_id"]), "task_id")
        key = _safe_id(str(receipt["idempotency_key"]), "idempotency_key")
        task_ref = self._run_ref(run_id).collection("receipts").document(task_id)
        key_ref = self._keys.document(key)
        transaction = self.client.transaction(max_attempts=5)

        from google.cloud import firestore

        @firestore.transactional
        def apply(tx: Any) -> bool:
            key_snapshot = key_ref.get(transaction=tx)
            if key_snapshot.exists:
                stored = key_snapshot.to_dict() or {}
                if stored.get("receipt_sha256") != receipt_hash:
                    raise LedgerIntegrityError(
                        "idempotency key collision attempted with different receipt"
                    )
                return False
            serialized = canonical_bytes(receipt).decode("utf-8")
            tx.create(
                task_ref,
                {
                    "task_id": task_id,
                    "idempotency_key": key,
                    "receipt_json": serialized,
                    "receipt_sha256": receipt_hash,
                },
            )
            tx.create(
                key_ref,
                {
                    "run_id": run_id,
                    "task_id": task_id,
                    "receipt_sha256": receipt_hash,
                },
            )
            return True

        return apply(transaction)

    def receipts(self, run_id: str) -> list[dict[str, Any]]:
        documents = (
            self._run_ref(run_id)
            .collection("receipts")
            .order_by("task_id")
            .stream()
        )
        return [self.get_receipt(run_id, document.id) for document in documents]

    def events(self, run_id: str) -> list[dict[str, Any]]:
        documents = (
            self._run_ref(run_id)
            .collection("events")
            .order_by("sequence")
            .stream()
        )
        events: list[dict[str, Any]] = []
        for document in documents:
            value = document.to_dict() or {}
            events.append(
                {
                    "run_id": value["run_id"],
                    "sequence": int(value["sequence"]),
                    "event_type": value["event_type"],
                    "payload": json.loads(value["payload_json"]),
                    "previous_sha256": value["previous_sha256"],
                    "event_sha256": value["event_sha256"],
                }
            )
        return events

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
        head_sequence, head_sha256 = self.head(run_id)
        if head_sequence != last_sequence or head_sha256 != previous:
            raise LedgerIntegrityError("run head disagrees with event chain")
        return previous
