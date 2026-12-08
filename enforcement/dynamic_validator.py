#!/usr/bin/env python3 
"""Validate observed Linux syscalls against a DFA state's bitmap"""

from pathlib import Path 
import re
import subprocess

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


def load_syscall_numbers(
    header_path: str = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
) -> dict[str, int]:
    """Load Linux x86-64 syscall numbers from the system header."""

    syscall_numbers = {}

    pattern = re.compile(
        r"^\s*#define\s+__NR_(\w+)\s+(\d+)\s*$"
    )

    with open(header_path) as f:
        for line in f:
            match = pattern.match(line)

            if match:
                name = match.group(1)
                number = int(match.group(2))
                syscall_numbers[name] = number

    return syscall_numbers



def syscall_allowed(bitmap: bytes, number: int) -> bool: 
    """Check whether a Linux syscall number is permitted"""
    if number < 0 or number >= 512:
        raise ValueError(f"Unsupported syscall number: {number}")

    return bool(
        bitmap[number // 8] & (1 << (number % 8))
    )


def validate_trace(bitmap_path: str, trace: str) -> None:
    """Compare observed syscalls against a static DFA bitmap."""

    bitmap = load_bitmap(bitmap_path)
    syscall_numbers = load_syscall_numbers()
    observed = sorted(set(parse_strace(trace)))

    allowed = []
    missing = []
    unknown = []

    for name in observed:
        number = syscall_numbers.get(name)

        if number is None or number >= 512:
            unknown.append(name)
            continue

        if syscall_allowed(bitmap, number):
            allowed.append(name)
        else:
            missing.append(name)

    print("\nDynamic Syscall Validation")
    print("=" * 40)
    print(f"Bitmap: {bitmap_path}")
    print(f"Unique observed syscalls: {len(observed)}")

    print("\nALLOWED:")
    for name in allowed:
        print(f"  {name}")

    print("\nMISSING FROM STATIC BITMAP:")
    for name in missing:
        print(f"  {name}")

    print("\nUNKNOWN / UNSUPPORTED:")
    for name in unknown:
        print(f"  {name}")


def trace_application(command: list[str]) -> str:
    """Run an application under strace and return its syscall trace."""

    result = subprocess.run(
        [
            "strace",
            "-f",
            "-e", "trace=all",
            "--",
            *command
        ],
        capture_output=True,
        text=True,
        check=False
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Application or strace exited with code {result.returncode}\n"
            f"{result.stderr[-1000:]}"
        )

    return result.stderr


def validate_application(bitmap_path: str, command: list[str]) -> None:
    """Trace an application and compare observed syscalls with a bitmap."""

    print("Running dynamic syscall analysis...")

    trace = trace_application(command)

    validate_trace(bitmap_path, trace)
