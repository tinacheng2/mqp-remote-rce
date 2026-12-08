
import tempfile
import unittest
from pathlib import Path

from enforcement.dynamic_validator import (
    load_bitmap,
    syscall_allowed,
    parse_strace,
    parse_thread_marked_trace,
    parse_thread_marked_executions,
    resolve_callsite_bitmap,
)

class TestDynamicValidator(unittest.TestCase):

    def test_valid_bitmap(self):
        """A 64-byte bitmap should load successfully."""

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.bin"
            path.write_bytes(bytes(64))

            bitmap = load_bitmap(str(path))

            self.assertEqual(len(bitmap), 64)

    def test_invalid_bitmap_size(self):
        """A bitmap with the wrong size should be rejected."""

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.bin"
            path.write_bytes(bytes(32))

            with self.assertRaises(ValueError):
                load_bitmap(str(path))

    def test_syscall_permissions(self):
        """Check syscall permissions using our bitmap encoding."""

        bitmap = bytearray(64)

        # Enable syscall 0 (read).
        bitmap[0] |= 1 << 0

        # Enable syscall 257 (openat).
        bitmap[257 // 8] |= 1 << (257 % 8)

        self.assertTrue(syscall_allowed(bitmap, 0))
        self.assertTrue(syscall_allowed(bitmap, 257))

        # Syscall 217 (getdents64) should remain disabled.
        self.assertFalse(syscall_allowed(bitmap, 217))


    def test_parse_strace(self):
        """Extract syscall names from strace output."""

        trace = """
[pid 1234] openat(AT_FDCWD, "/tmp", O_RDONLY) = 3
[pid 1234] getdents64(3, 0x1234, 32768) = 80
[pid 1234] close(3) = 0
"""

        observed = parse_strace(trace)

        self.assertEqual(
            observed,
            ["openat", "getdents64", "close"]
        )

    def test_complete_operation_markers(self):
        """Capture syscalls between matching BEGIN and END markers."""

        trace = r"""
[pid 1234] openat(AT_FDCWD, "/startup", O_RDONLY) = 3
[pid 1234] write(2, "DFA_BEGIN:11\n", 13) = 13
[pid 1234] openat(AT_FDCWD, "/tmp", O_RDONLY) = 3
[pid 1234] getdents64(3, 0x1234, 32768) = 80
[pid 1234] write(2, "DFA_END:11\n", 11) = 11
[pid 1234] close(3) = 0
"""

        observed = parse_thread_marked_trace(trace, "11")

        self.assertEqual(
            observed,
            ["openat", "getdents64"]
        )

    def test_missing_end_marker(self):
        """Reject a trace with an unmatched BEGIN marker."""

        trace = r"""
[pid 1234] write(2, "DFA_BEGIN:11\n", 13) = 13
[pid 1234] openat(AT_FDCWD, "/tmp", O_RDONLY) = 3
"""

        with self.assertRaises(ValueError):
            parse_thread_marked_trace(trace, "11")

    def test_repeated_executions(self):
        """Preserve syscall observations across multiple invocations."""

        trace = r"""
[pid 1234] write(2, "DFA_BEGIN:15\n", 13) = 13
[pid 1234] openat(AT_FDCWD, "/tmp/a", O_RDONLY) = 3
[pid 1234] close(3) = 0
[pid 1234] write(2, "DFA_END:15\n", 11) = 11
[pid 1234] write(2, "DFA_BEGIN:15\n", 13) = 13
[pid 1234] getdents64(3, 0x1234, 32768) = 80
[pid 1234] close(3) = 0
[pid 1234] write(2, "DFA_END:15\n", 11) = 11
"""

        executions = parse_thread_marked_executions(trace, "15")

        self.assertEqual(
            executions,
            [
                ["openat", "close"],
                ["getdents64", "close"]
            ]
        )

    
    def test_callsite_bitmap_resolution(self):
        """Resolve a call-site ID to its global DFA state and bitmap."""

        state_id, bitmap_path = resolve_callsite_bitmap(
            "output/stress_demo",
            11
        )

        self.assertEqual(state_id, 22)
        self.assertTrue(Path(bitmap_path).is_file())
        self.assertEqual(len(load_bitmap(bitmap_path)), 64)

    def test_unknown_callsite(self):
        """Reject a call-site ID that does not exist."""

        with self.assertRaises(ValueError):
            resolve_callsite_bitmap(
                "output/stress_demo",
                999999
            )




if __name__ == "__main__":
    unittest.main()
