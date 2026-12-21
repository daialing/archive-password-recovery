import json
import sys
import unittest
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.domain import (
    ArchiveFormat,
    ArchiveStatus,
    CandidateLayer,
    EncryptionKind,
    HardwareSnapshot,
    QuarantineReason,
    StageResult,
    validate_transition,
)
from archrecover.events import (
    ArchiveDiscovered,
    ArchiveQuarantined,
    ErrorRaised,
    EventBus,
    ExtractFinished,
    ExtractProgress,
    ExtractStarted,
    HardwareUpdated,
    HitFound,
    RunFinished,
    RunStarted,
    ScanProgress,
    StageFinished,
    StageProgress,
    StageStarted,
    VerifyFinished,
    WarningRaised,
)


def sample_events():
    moment = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    return [
        RunStarted(run_id="r1", root=Path("D:/tmp"), occurred_at=moment),
        RunFinished(run_id="r1", occurred_at=moment),
        ScanProgress(root=Path("D:/tmp"), scanned=1, discovered=1, occurred_at=moment),
        ArchiveDiscovered(
            archive_id="a1",
            paths=(Path("D:/tmp/a.zip"),),
            format=ArchiveFormat.ZIP,
            encryption=EncryptionKind.ZIPCRYPTO,
            occurred_at=moment,
        ),
        ArchiveQuarantined(
            archive_id="a1",
            paths=(Path("D:/tmp/a.zip"),),
            reason=QuarantineReason.CORRUPTED,
            occurred_at=moment,
        ),
        StageStarted(
            stage_id="s1",
            layer=CandidateLayer.USER_BOOK,
            occurred_at=moment,
        ),
        StageProgress(stage_id="s1", tested=10, occurred_at=moment),
        StageFinished(
            stage_id="s1",
            result=StageResult(
                stage_id="s1",
                layer=CandidateLayer.USER_BOOK,
                candidate_count=10,
                elapsed_seconds=1.5,
            ),
            occurred_at=moment,
        ),
        HitFound(
            archive_id="a1",
            hash_id="h1",
            password=b"TopSecret!",
            layer=CandidateLayer.USER_BOOK,
            source_name="book",
            found_at=moment,
            occurred_at=moment,
        ),
        VerifyFinished(
            archive_id="a1",
            hash_id="h1",
            verified=True,
            tool="7z",
            occurred_at=moment,
        ),
        ExtractStarted(
            archive_id="a1",
            paths=(Path("D:/tmp/a.zip"),),
            occurred_at=moment,
        ),
        ExtractProgress(archive_id="a1", files_done=1, occurred_at=moment),
        ExtractFinished(
            archive_id="a1",
            success=True,
            verified=True,
            deleted=True,
            occurred_at=moment,
        ),
        HardwareUpdated(
            snapshot=HardwareSnapshot(cpu_name="cpu", cpu_logical_cores=8),
            occurred_at=moment,
        ),
        WarningRaised(code="W1", message="warn", occurred_at=moment),
        ErrorRaised(code="E1", message="err", occurred_at=moment),
    ]


class TestEvents(unittest.TestCase):
    def test_events_are_immutable(self):
        for event in sample_events():
            with self.subTest(event=type(event).__name__):
                with self.assertRaises(FrozenInstanceError):
                    event.occurred_at = datetime.now(timezone.utc)  # type: ignore[misc]
                with self.assertRaises((FrozenInstanceError, AttributeError)):
                    event.extra_field = 1  # type: ignore[attr-defined]

    def test_hit_found_redacts_password_in_serialization_and_repr(self):
        secret = b"TopSecretPassword!"
        event = HitFound(
            archive_id="a1",
            hash_id="h1",
            password=secret,
            layer=CandidateLayer.USER_BOOK,
            source_name="pass/default.txt",
            found_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
        )
        data = event.to_dict()
        text = json.dumps(data, ensure_ascii=False)
        self.assertEqual(data["event_type"], "HitFound")
        self.assertEqual(data["password"], "***")
        self.assertNotIn(secret.decode(), text)
        self.assertNotIn(secret.hex(), text)
        self.assertNotIn(secret.decode(), repr(event))

    def test_event_to_dict_is_json_safe(self):
        for event in sample_events():
            with self.subTest(event=type(event).__name__):
                data = event.to_dict()
                self.assertEqual(data["event_type"], type(event).__name__)
                json.dumps(data, ensure_ascii=False)

    def test_event_bus_isolates_subscriber_errors(self):
        captured = []
        calls = []

        def broken(event):
            calls.append("broken")
            raise RuntimeError("subscriber boom")

        def healthy(event):
            calls.append("healthy")

        bus = EventBus(on_error=lambda exc, event: captured.append((str(exc), type(event).__name__)))
        bus.subscribe(broken)
        bus.subscribe(healthy)
        errors = bus.publish(WarningRaised(code="W1", message="warn"))

        self.assertEqual(calls, ["broken", "healthy"])
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], RuntimeError)
        self.assertEqual(captured, [("subscriber boom", "WarningRaised")])

    def test_event_bus_unsubscribe(self):
        calls = []

        def handler(event):
            calls.append(event)

        bus = EventBus()
        bus.subscribe(handler)
        bus.publish(WarningRaised(code="W1", message="one"))
        bus.unsubscribe(handler)
        bus.publish(WarningRaised(code="W2", message="two"))
        self.assertEqual(len(calls), 1)

    def test_state_machine_still_available_via_domain(self):
        self.assertEqual(
            validate_transition(ArchiveStatus.READY, ArchiveStatus.CRACKING),
            ArchiveStatus.CRACKING,
        )


if __name__ == "__main__":
    unittest.main()
