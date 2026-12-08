import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from enforcement.bitmap_compiler import (
    BitmapCompilationError,
    find_syscall_header,
)


class HeaderDetectionTests(unittest.TestCase):
    def test_fedora_or_wsl_header_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            debian = Path(tmp) / "debian" / "unistd_64.h"
            fedora = Path(tmp) / "fedora" / "unistd_64.h"
            fedora.parent.mkdir(parents=True)
            fedora.write_text("#define __NR_read 0\\n")
            with patch("enforcement.bitmap_compiler.HEADER_CANDIDATES", (debian, fedora)):
                self.assertEqual(find_syscall_header(), fedora)
                debian.parent.mkdir(parents=True)
                debian.write_text("#define __NR_read 0\\n")
                self.assertEqual(find_syscall_header(), debian)

    def test_explicit_override_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            override = Path(tmp) / "unistd_64.h"
            override.write_text("#define __NR_read 0\\n")
            with patch("enforcement.bitmap_compiler.HEADER_CANDIDATES", ()):
                self.assertEqual(find_syscall_header(override), override)

    def test_explicit_missing_file_fails_not_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "present.h"
            existing.write_text("#define __NR_read 0\\n")
            with patch("enforcement.bitmap_compiler.HEADER_CANDIDATES", (existing,)):
                with self.assertRaises(BitmapCompilationError):
                    find_syscall_header(Path(tmp) / "missing.h")

    def test_missing_all_headers_has_helpful_error(self):
        with patch("enforcement.bitmap_compiler.HEADER_CANDIDATES", ()):
            with self.assertRaisesRegex(BitmapCompilationError, "Fedora"):
                find_syscall_header()


if __name__ == "__main__":
    unittest.main()
