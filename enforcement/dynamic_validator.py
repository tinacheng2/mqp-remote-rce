#!/usr/bin/env python3 
"""Validate observed Linux syscalls against a DFA state's bitmap"""

from pathlib import Path 

def load_bitmap(path: str) -> bytes: 
    """Load and validate a 512-bit syscall bitmap"""
    bitmap = Path(path).read_bytes()

    if len(bitmap) != 64: 
        raise ValueError(
            f"Expected 64-byte bitmap, got {len(bitmap)} bytes"
        )

    return bitmap 

def syscall_allowed(bitmap: bytes, number: int) -> bool: 
    """Check whether a Linux syscall number is permitted"""
    if number < 0 or number >= 512:
        raise ValueError(f"Unsupported syscall number: {number}")

    return bool(
        bitmap[number // 8] & (1 << (number % 8))
    )