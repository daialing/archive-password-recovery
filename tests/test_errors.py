import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.errors import (
    ArchRecoverError,
    CandidateSourceError,
    ConfigError,
    ExtractionError,
    InvalidStateTransitionError,
    InvalidTransitionError,
    ProbeError,
    QuarantineError,
    SpaceInsufficientError,
    StoreError,
    ToolFailedError,
    ToolMissingError,
    UserAbort,
    VerificationError,
)


class TestErrorClassification(unittest.TestCase):
    def test_all_errors_have_stable_codes(self):
        cases = [
            (ConfigError, "CONFIG_ERROR"),
            (ToolMissingError, "TOOL_MISSING"),
            (ToolFailedError, "TOOL_FAILED"),
            (ProbeError, "PROBE_ERROR"),
            (QuarantineError, "QUARANTINE_ERROR"),
            (StoreError, "STORE_ERROR"),
            (CandidateSourceError, "CANDIDATE_SOURCE_ERROR"),
            (ExtractionError, "EXTRACTION_ERROR"),
            (VerificationError, "VERIFICATION_ERROR"),
            (SpaceInsufficientError, "SPACE_INSUFFICIENT"),
            (UserAbort, "USER_ABORT"),
            (InvalidTransitionError, "INVALID_STATE_TRANSITION"),
        ]
        for cls, expected_code in cases:
            with self.subTest(cls=cls.__name__):
                err = cls("消息", details={"key": "值"})
                self.assertIsInstance(err, ArchRecoverError)
                self.assertEqual(err.code, expected_code)
                self.assertEqual(err.message, "消息")
                self.assertEqual(err.details, {"key": "值"})
                self.assertEqual(
                    err.to_dict(),
                    {
                        "code": expected_code,
                        "message": "消息",
                        "details": {"key": "值"},
                    },
                )

    def test_default_message_and_override_code(self):
        err = ConfigError()
        self.assertEqual(err.code, "CONFIG_ERROR")
        self.assertTrue(err.message)
        custom = ConfigError("自定义", code="CONFIG_CUSTOM")
        self.assertEqual(custom.code, "CONFIG_CUSTOM")
        self.assertEqual(str(custom), "自定义")

    def test_invalid_transition_is_value_error_alias(self):
        self.assertIs(InvalidStateTransitionError, InvalidTransitionError)
        err = InvalidTransitionError("bad")
        self.assertIsInstance(err, ValueError)
        self.assertIsInstance(err, ArchRecoverError)


if __name__ == "__main__":
    unittest.main()
