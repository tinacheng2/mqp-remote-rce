#!/usr/bin/env python3 
"""Validate observed Linux syscalls against a DFA state's bitmap"""

from pathlib import Path 
import re

def load_bitmap(path: str) -> bytes: 
    """Load and validate a 512-bit syscall bitmap"""
    bitmap = Path(path).read_bytes()

    if len(bitmap) != 64: 
        raise ValueError(
            f"Expected 64-byte bitmap, got {len(bitmap)} bytes"
        )

    return bitmap 


def parse_strace(trace: str) -> list[str]:
    """Extract syscall names from strace output."""
    syscalls = []

    pattern = re.compile(
        r"^\s*(?:\[pid\s+\d+\]\s+)?"
        r"(?:\d+\.\d+\s+)?"
        r"([a-zA-Z_][a-zA-Z0-9_]*)\("
    )

    for line in trace.splitlines():
        match = pattern.match(line)

        if match:
            syscalls.append(match.group(1))

    return syscalls


def syscall_allowed(bitmap: bytes, number: int) -> bool: 
    """Check whether a Linux syscall number is permitted"""
    if number < 0 or number >= 512:
        raise ValueError(f"Unsupported syscall number: {number}")

    return bool(
        bitmap[number // 8] & (1 << (number % 8))
    )