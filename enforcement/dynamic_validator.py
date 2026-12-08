#!/usr/bin/env python3 
"""Validate observed Linux syscalls against a DFA state's bitmap"""

from pathlib import Path 
import re
import subprocess
import json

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


def parse_marked_trace(
    trace: str,
    operation: str
) -> list[str]:
    """Extract syscalls between markers for a synchronous operation."""

    begin_marker = f"DFA_BEGIN:{operation}"
    end_marker = f"DFA_END:{operation}"

    inside = False
    observed = []

    for line in trace.splitlines():
        if begin_marker in line:
            inside = True
            continue

        if end_marker in line:
            inside = False
            break

        if inside:
            observed.extend(parse_strace(line))

    return observed


def parse_thread_marked_trace(
    trace: str,
    operation: str
) -> list[str]:
    """Extract syscalls occurring on the marker thread within an operation."""

    begin_marker = f"DFA_BEGIN:{operation}"
    end_marker = f"DFA_END:{operation}"

    pid_pattern = re.compile(r"^\[pid\s+(\d+)\]")

    marker_tid = None
    inside = False
    observed = []

    for line in trace.splitlines():
        pid_match = pid_pattern.match(line)
        tid = pid_match.group(1) if pid_match else None

        if begin_marker in line:
            marker_tid = tid
            inside = True
            continue

        if end_marker in line and tid == marker_tid:
            break

        if inside and tid == marker_tid:
            observed.extend(parse_strace(line))

    return observed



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


def validate_marked_operation(
    bitmap_path: str,
    command: list[str],
    operation: str
) -> None:
    """Validate syscalls observed inside a marked synchronous operation."""

    print(f"Tracing operation: {operation}")

    trace = trace_application(command)
    observed = parse_thread_marked_trace(trace, operation)

    if not observed:
        print("No syscalls observed inside the operation boundaries.")
        return

    bitmap = load_bitmap(bitmap_path)
    syscall_numbers = load_syscall_numbers()

    allowed = []
    missing = []
    unknown = []

    for name in sorted(set(observed)):
        number = syscall_numbers.get(name)

        if number is None or number >= 512:
            unknown.append(name)
        elif syscall_allowed(bitmap, number):
            allowed.append(name)
        else:
            missing.append(name)

    print("\nMarked Operation Validation")
    print("=" * 40)
    print(f"Operation: {operation}")
    print(f"Unique observed syscalls: {len(set(observed))}")

    print("\nALLOWED:")
    for name in allowed:
        print(f"  {name}")

    print("\nMISSING FROM STATIC BITMAP:")
    for name in missing:
        print(f"  {name}")

    print("\nUNKNOWN / UNSUPPORTED:")
    for name in unknown:
        print(f"  {name}")


def resolve_callsite_bitmap(
    output_dir: str,
    callsite_id: int
) -> tuple[int, str]:
    """Resolve a call-site ID to its global state ID and bitmap path."""

    output = Path(output_dir)

    with open(output / "callsites.json") as f:
        manifest = json.load(f)

    with open(output / "bitmap_index.json") as f:
        index = json.load(f)

    callsite = next(
        (c for c in manifest["callsites"]
         if c["callsite_id"] == callsite_id),
        None
    )

    if callsite is None:
        raise ValueError(f"Unknown call-site ID: {callsite_id}")

    global_state_id = callsite["state_id"]

    state = next(
        (s for s in index["states"]
         if s["state_id"] == global_state_id),
        None
    )

    if state is None:
        raise ValueError(f"Unknown global state ID: {global_state_id}")

    if not state["bitmap_available"]:
        raise ValueError(
            f"No bitmap available for global state {global_state_id}"
        )

    bitmap_path = output / state["bitmap_path"]

    # Reuse our existing 64-byte validation.
    load_bitmap(str(bitmap_path))

    return global_state_id, str(bitmap_path)


def validate_callsite(
    output_dir: str,
    callsite_id: int,
    command: list[str]
) -> None:
    """Validate syscalls observed within a marked call site."""

    # Find the state and bitmap using our existing manifests.
    global_state_id, bitmap_path = resolve_callsite_bitmap(
        output_dir,
        callsite_id
    )

    print(f"Tracing call-site #{callsite_id}...")

    # Execute the application and capture syscall observations.
    trace = trace_application(command)

    # Our markers use the call-site ID as the operation name.
    observed = parse_thread_marked_trace(
        trace,
        str(callsite_id)
    )

    if not observed:
        print("No syscalls observed within call-site markers.")
        return

    bitmap = load_bitmap(bitmap_path)
    syscall_numbers = load_syscall_numbers()

    allowed = []
    missing = []
    unknown = []

    for name in sorted(set(observed)):
        number = syscall_numbers.get(name)

        if number is None or number >= 512:
            unknown.append(name)
        elif syscall_allowed(bitmap, number):
            allowed.append(name)
        else:
            missing.append(name)

    print("\nCall-site Dynamic Validation")
    print("=" * 40)
    print(f"Call-site ID: {callsite_id}")
    print(f"Global state ID: {global_state_id}")
    print(f"Bitmap: {bitmap_path}")
    print(f"Unique observed syscalls: {len(set(observed))}")

    print("\nALLOWED:")
    for name in allowed:
        print(f"  {name}")

    print("\nMISSING FROM STATIC BITMAP:")
    for name in missing:
        print(f"  {name}")

    print("\nUNKNOWN / UNSUPPORTED:")
    for name in unknown:
        print(f"  {name}")
