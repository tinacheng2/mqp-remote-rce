import argparse 
import json 
import platform 
import re 
from pathlib import Path 

# Known x86-64 syscall-header locations on Debian/Ubuntu/WSL and Fedora.
# Do not use asm-generic/unistd.h: it is not the x86-64 syscall ABI.
HEADER_CANDIDATES = (
    Path("/usr/include/x86_64-linux-gnu/asm/unistd_64.h"),
    Path("/usr/include/asm/unistd_64.h"),
)

def find_syscall_header(header: Path | None = None) -> Path:
    """Locate the Linux x86-64 syscall-number header.

    An explicit --header path takes precedence; no silent fallback if it
    is wrong. Auto-detection is used only when --header is omitted.
    """
    if header is not None:
        if not header.is_file():
            raise BitmapCompilationError(
                f"Explicit syscall header does not exist: {header}"
            )
        return header

    for candidate in HEADER_CANDIDATES:
        if candidate.is_file():
            return candidate

    searched = ", ".join(str(p) for p in HEADER_CANDIDATES)
    raise BitmapCompilationError(
        "Cannot find the Linux x86-64 syscall header. "
        f"Searched: {searched}. "
        "Install the distribution's Linux development headers "
        "(Fedora: sudo dnf install kernel-headers; "
        "Debian/Ubuntu/WSL: sudo apt install linux-libc-dev), "
        "or provide --header /path/to/unistd_64.h."
    )

PATTERN = re.compile(
    r"^\s*#\s*define\s+__NR_([A-Za-z0-9_]+)\s+(\d+)\s*$"
)

class BitmapCompilationError(ValueError):
    pass 

def load_syscall_table(header: Path) -> dict[str, int]:
    """Read syscall names and numbers from x86-64 header."""
    table = {}

    for line in header.read_text(
        encoding="utf-8"
    ).splitlines():
        match = PATTERN.match(line)

        if match:
            name = match.group(1)
            number = int(match.group(2))

            if name in table and table[name] != number:
                raise BitmapCompilationError(
                    f"Conflicting syscall number for {name}"
                )

            table[name] = number 

    if not table:
        raise BitmapCompilationError(
            f"No numberic __NR_ entries in {header}"
        )

    return table 

def encode_bitmap(numbers: set[int], bit_count: int) -> bytes:
    """Encode syscall numbers into a bitmap"""

    if bit_count <= 0 or bit_count % 8:
        raise BitmapCompilationError(
            "Bitmap bits must be positive and divisible by 8"
        )

    output = bytearray(bit_count // 8)

    for nr in numbers:
        if not isinstance(nr, int) or not 0 <= nr < bit_count: 
            raise BitmapCompilationError(
                f"Syscall number {nr} outside bitmap range"
            )

        # One bit per syscall number. 
        byte_index = nr // 8
        bit_index = nr % 8

        output[byte_index] |= 1 << bit_index 

    return bytes(output)

def compile_dfa(
    dfa: dict, 
    table: dict[str, int],
    bits: int = 512
) -> dict: 
    """Compile each resolved DFA state into a syscall bitmap"""

    if (
        not isinstance(dfa, dict)
        or not isinstance(dfa.get("states"), dict)
    ):
        raise BitmapCompilationError(
            "Expected DFA with states object"
        )

    if not isinstance(table, dict) or not table: 
        raise BitmapCompilationError(
            "Syscall lookup table is empty"
        )

    # Validate width even if no states can be compiled
    encode_bitmap(set(), bits)

    result = {
            "format": "dfa-syscall-bitmaps-v1",
            "architecture": "x86_64",
            "bitmap_bits": bits,
            "byte_order": (
                "syscall n -> byte[n//8], bit[n%8] (LSB first)"
            ),
            "initial_state": dfa.get("initial_state"),
            "transitions": dfa.get("transitions"),
            "states": {},
            "enforcement_ready": False
        }

    for state_id, state in dfa["states"].items():
        if not isinstance(state, dict):
            raise BitmapCompilationError(
                f"{state_id}: state is not an object"
            )

        status = state.get(
            "mapping_status", "not_resolved"
        )

        names = state.get("allowed_syscalls")

        entry = {
            "mapping_status": status, 
            "bitmap_hex": None, 
            "syscall_count": None, 
            "errors": []
        }

        # Do not compile incomplete syscall mappings
        if status != "resolved" or not isinstance(names, list):
            entry["errors"].append(
                "State does not have a resolved syscall list"
            )

        elif not all(isinstance(name, str) for name in names):
            entry["errors"].append(
                "Syscall list contains non-string entries"
            )

        else: 
            # Every syscall must exist in our target ABI 
            missing = sorted(
                set(names) - table.keys()
            )

            too_large = sorted({
                name for name in names 
                if name in table and table[name] >= bits
            })

            if missing: 
                entry["errors"].append(
                    "Unknown syscall names: "
                    + ", ".join(missing)
                )

            if too_large: 
                entry["errors"].append(
                    "Outside bitmap range: "
                    + ", ".join(too_large)
                )

            if not entry["errors"]:
                numbers = {
                    table[name] for name in names
                }

                bitmap = encode_bitmap(numbers, bits)

                entry["bitmap_hex"] = bitmap.hex()
                entry["syscall_count"] = len(numbers)

        result["states"][state_id] = entry 

        compiled = sum(
            state["bitmap_hex"] is not None
            for state in result["states"].values()
        )

        result["summary"] = {
            "states_total": len(result["states"]),
            "states_compiled": compiled, 
            "states_skipped": len(result["states"]) - compiled 
        }

    return result


def export_individual_bitmaps(compiled_dfa, output_dir):
    """
    Export one 64-byte binary bitmap per resolved DFA state.

    States with incomplete mappings are skipped.
    """

    if compiled_dfa["bitmap_bits"] != 512:
        raise BitmapCompilationError(
            "Expected 512-bit (64-byte) bitmaps"
        )

    output_dir = Path(output_dir)

    exported = []
    skipped = []
    files = {}

    for state_id, state in compiled_dfa["states"].items():

        # Validate IDs before using them as filenames.
        if not re.fullmatch(r"q\d+", state_id):
            raise BitmapCompilationError(
                f"Invalid state ID: {state_id}"
            )

        bitmap_hex = state.get("bitmap_hex")

        if bitmap_hex is None:
            skipped.append(state_id)
            continue

        bitmap = bytes.fromhex(bitmap_hex)

        if len(bitmap) != 64:
            raise BitmapCompilationError(
                f"{state_id}: expected 64 bytes, "
                f"got {len(bitmap)}"
            )

        files[state_id] = bitmap

    # All exportable data has been checked.
    output_dir.mkdir(parents=True, exist_ok=True)

    # Remove old qN.bin files so they cannot be mistaken
    # for valid policies from the current compilation.
    for path in output_dir.glob("q*.bin"):
        if re.fullmatch(r"q\d+\.bin", path.name):
            path.unlink()

    # Write the current compilation's valid bitmaps.
    for state_id, bitmap in files.items():
        path = output_dir / f"{state_id}.bin"
        path.write_bytes(bitmap)
        exported.append(state_id)

    return {
        "exported": sorted(exported),
        "skipped": sorted(skipped)
    }



def main():
    parser = argparse.ArgumentParser(
        description="Compile per-state Linux x86-64 syscall bitmaps"
    )

    parser.add_argument(
        "--input", type=Path, required=True
    )

    parser.add_argument(
        "--output", type=Path, required=True
    )

    parser.add_argument(
        "--header", type=Path, default=None,
        help="Override auto-detected x86-64 syscall header"
    )

    parser.add_argument(
        "--bits", type=int, default=512
    )

    
    parser.add_argument(
    "--bitmap-dir",
    type=Path,
    default=Path("automata/output/bitmaps"),
    help="Directory for individual 64-byte bitmap files"
    )


    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any state cannot be compiled"
    )

    args = parser.parse_args()

    if (
        platform.system() != "Linux"
        or platform.machine() not in ("x86_64", "AMD64")
    ):
        parser.error(
            "This implementation uses a native Linux x86-64 syscall table"
        )

    try:
        dfa = json.loads(
            args.input.read_text(encoding="utf-8")
        )

        table = load_syscall_table(find_syscall_header(args.header))

        result = compile_dfa(
            dfa, table, args.bits
        )

    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    args.output.parent.mkdir(
        parents=True, exist_ok=True
    )

    args.output.write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8"
    )

    export_summary = export_individual_bitmaps(
        result, 
        args.bitmap_dir
    )

    print("Exported bitmaps:", export_summary["exported"])
    print("Skipped states:", export_summary["skipped"])

    print(json.dumps(result["summary"], indent=2))
    print("Bitmap output:", args.output)

    if args.strict and result["summary"]["states_skipped"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
