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
    ArchiveInfo,
    ArchiveStatus,
    CandidateBatch,
    CandidateLayer,
    EncryptionKind,
    HashRecord,
    HitEvent,
    PerformanceMode,
    PerformanceProfile,
    QuarantineReason,
    allowed_next_statuses,
    can_transition,
    redact_password,
    validate_transition,
)
from archrecover.errors import InvalidTransitionError


class TestEnums(unittest.TestCase):
    def test_required_enum_members_exist(self):
        self.assertEqual(
            [item.name for item in ArchiveFormat],
            ["ZIP", "RAR3", "RAR5", "SEVEN_ZIP", "UNKNOWN"],
        )
        self.assertEqual(
            [item.name for item in EncryptionKind],
            [
                "NONE",
                "ZIPCRYPTO",
                "WINZIP_AES_128",
                "WINZIP_AES_192",
                "WINZIP_AES_256",
                "RAR3",
                "RAR5",
                "SEVEN_ZIP_AES",
                "UNSUPPORTED",
            ],
        )
        self.assertEqual(
            [item.name for item in ArchiveStatus],
            [
                "DISCOVERED",
                "READY",
                "QUARANTINED",
                "CRACKING",
                "SOLVED",
                "EXTRACTING",
                "DONE",
                "FAILED",
                "SUSPENDED_SPACE",
                "DUPLICATE",
                "ABANDONED",
            ],
        )
        self.assertEqual(
            [item.name for item in CandidateLayer],
            ["KNOWN", "USER_BOOK", "PASSWORD_DB", "RULES", "CLUES", "MASK"],
        )
        self.assertEqual(
            [item.name for item in PerformanceMode],
            ["ECO", "BALANCED", "MAX"],
        )


class TestStateMachine(unittest.TestCase):
    def test_legal_transitions(self):
        legal = [
            (ArchiveStatus.DISCOVERED, ArchiveStatus.READY),
            (ArchiveStatus.DISCOVERED, ArchiveStatus.QUARANTINED),
            (ArchiveStatus.DISCOVERED, ArchiveStatus.DUPLICATE),
            (ArchiveStatus.READY, ArchiveStatus.CRACKING),
            (ArchiveStatus.READY, ArchiveStatus.SUSPENDED_SPACE),
            (ArchiveStatus.CRACKING, ArchiveStatus.SOLVED),
            (ArchiveStatus.CRACKING, ArchiveStatus.SUSPENDED_SPACE),
            (ArchiveStatus.SOLVED, ArchiveStatus.EXTRACTING),
            (ArchiveStatus.EXTRACTING, ArchiveStatus.SOLVED),
            (ArchiveStatus.EXTRACTING, ArchiveStatus.DONE),
            (ArchiveStatus.EXTRACTING, ArchiveStatus.SUSPENDED_SPACE),
            (ArchiveStatus.SUSPENDED_SPACE, ArchiveStatus.READY),
            (ArchiveStatus.READY, ArchiveStatus.FAILED),
            # 重扫重新探针后可恢复：隔离/失败 → READY；环境退化：READY/CRACKING → QUARANTINED
            (ArchiveStatus.QUARANTINED, ArchiveStatus.READY),
            (ArchiveStatus.FAILED, ArchiveStatus.READY),
            (ArchiveStatus.FAILED, ArchiveStatus.QUARANTINED),
            (ArchiveStatus.READY, ArchiveStatus.QUARANTINED),
            (ArchiveStatus.CRACKING, ArchiveStatus.QUARANTINED),
        ]
        for current, target in legal:
            with self.subTest(current=current.name, target=target.name):
                self.assertTrue(can_transition(current, target))
                self.assertIn(target, allowed_next_statuses(current))
                self.assertEqual(validate_transition(current, target), target)

    def test_illegal_transitions_raise_with_details(self):
        illegal = [
            (ArchiveStatus.DISCOVERED, ArchiveStatus.DONE),
            (ArchiveStatus.DISCOVERED, ArchiveStatus.CRACKING),
            (ArchiveStatus.READY, ArchiveStatus.DONE),
            (ArchiveStatus.CRACKING, ArchiveStatus.EXTRACTING),
            (ArchiveStatus.SOLVED, ArchiveStatus.DONE),
            (ArchiveStatus.DONE, ArchiveStatus.READY),
            (ArchiveStatus.DUPLICATE, ArchiveStatus.CRACKING),
            (ArchiveStatus.CRACKING, ArchiveStatus.CRACKING),
            (ArchiveStatus.EXTRACTING, ArchiveStatus.CRACKING),
        ]
        for current, target in illegal:
            with self.subTest(current=current.name, target=target.name):
                self.assertFalse(can_transition(current, target))
                with self.assertRaises(InvalidTransitionError) as ctx:
                    validate_transition(current, target)
                err = ctx.exception
                self.assertEqual(err.code, "INVALID_STATE_TRANSITION")
                self.assertEqual(err.details["from"], current.value)
                self.assertEqual(err.details["to"], target.value)
                self.assertIn(current.value, err.message)
                self.assertIn(target.value, err.message)
                self.assertIsInstance(err, ValueError)

    def test_non_enum_status_rejected(self):
        with self.assertRaises(TypeError):
            can_transition("READY", ArchiveStatus.CRACKING)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            allowed_next_statuses("READY")  # type: ignore[arg-type]


class TestRedaction(unittest.TestCase):
    def test_redact_password_hides_complete_password(self):
        secrets = [
            b"CorrectHorseBatteryStaple!",
            "密码123456",
            b"a",
            "x",
            b"\x00\xffsecret",
        ]
        for secret in secrets:
            with self.subTest(secret_type=type(secret).__name__):
                redacted = redact_password(secret)
                expected_text = (
                    secret.decode("utf-8", "ignore") if isinstance(secret, bytes) else secret
                )
                self.assertNotIn(expected_text, redacted)
                if isinstance(secret, bytes):
                    self.assertNotIn(secret.hex(), redacted)
                self.assertEqual(redacted, "***")

    def test_redact_empty_and_none(self):
        self.assertEqual(redact_password(None), "<none>")
        self.assertEqual(redact_password(b""), "<empty>")
        self.assertEqual(redact_password(""), "<empty>")
        self.assertEqual(redact_password(bytearray()), "<empty>")
        self.assertEqual(redact_password(memoryview(b"")), "<empty>")

    def test_hit_event_to_dict_redacts_password(self):
        secret = b"CorrectHorseBatteryStaple!"
        hit = HitEvent(
            archive_id="a-1",
            hash_id="h-1",
            password=secret,
            layer=CandidateLayer.USER_BOOK,
            source_name="pass/default.txt",
            found_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        )
        serialized = hit.to_dict()
        text = json.dumps(serialized, ensure_ascii=False)
        self.assertEqual(serialized["password"], "***")
        self.assertNotIn(secret.decode(), text)
        self.assertNotIn(secret.hex(), text)
        self.assertNotIn(secret.decode(), repr(hit))
        self.assertEqual(serialized["layer"], "USER_BOOK")
        self.assertTrue(serialized["found_at"].startswith("2026-01-02T03:04:05"))

    def test_candidate_batch_to_dict_does_not_leak_candidates(self):
        batch = CandidateBatch(
            source_name="book",
            layer=CandidateLayer.USER_BOOK,
            candidates=[b"secret-one", b"secret-two"],
            estimated_count=2,
            source_ref="pass/book.txt",
        )
        serialized = batch.to_dict()
        text = json.dumps(serialized, ensure_ascii=False)
        self.assertNotIn("secret-one", text)
        self.assertNotIn("secret-two", text)
        self.assertEqual(serialized["candidates"], "<redacted>")
        self.assertNotIn("secret-one", repr(batch))


class TestRecords(unittest.TestCase):
    def test_archive_info_serialization(self):
        info = ArchiveInfo(
            archive_id="arch-1",
            paths=(Path("D:/tmp/a.zip"),),
            format=ArchiveFormat.ZIP,
            encryption=EncryptionKind.ZIPCRYPTO,
            header_encrypted=False,
            codec_ids=("deflate",),
            total_size=123,
            unpacked_size=456,
            file_count=2,
            fingerprint="sha256:abc",
            extension_mismatch=True,
            quarantine_reason=None,
        )
        data = info.to_dict()
        self.assertEqual(data["paths"], [str(Path("D:/tmp/a.zip"))])
        self.assertEqual(data["format"], "ZIP")
        self.assertEqual(data["encryption"], "ZIPCRYPTO")
        self.assertEqual(data["codec_ids"], ["deflate"])
        self.assertIsNone(data["quarantine_reason"])
        with self.assertRaises(FrozenInstanceError):
            info.total_size = 999  # type: ignore[misc]

    def test_hash_record_serialization(self):
        record = HashRecord(
            archive_id="arch-1",
            hashcat_mode=13600,
            normalized_hash=b"\x01\x02",
            extractor="zip2john",
            raw_output_ref="logs/run-1/zip2john.txt",
        )
        data = record.to_dict()
        self.assertEqual(data["hashcat_mode"], 13600)
        self.assertEqual(data["normalized_hash"], "0102")
        self.assertEqual(data["raw_output_ref"], "logs/run-1/zip2john.txt")
        with self.assertRaises(FrozenInstanceError):
            record.extractor = "other"  # type: ignore[misc]

    def test_quarantine_reason_and_performance_profile(self):
        info = ArchiveInfo(
            archive_id="arch-2",
            quarantine_reason=QuarantineReason.UNSUPPORTED_ENCRYPTION,
        )
        self.assertEqual(
            info.to_dict()["quarantine_reason"], "UNSUPPORTED_ENCRYPTION"
        )
        profile = PerformanceProfile(
            mode=PerformanceMode.BALANCED,
            max_workers=4,
            gpu_enabled=True,
        )
        self.assertEqual(profile.to_dict()["mode"], "BALANCED")
        with self.assertRaises(FrozenInstanceError):
            profile.notes = "x"  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
