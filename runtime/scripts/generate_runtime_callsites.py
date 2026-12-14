#!/usr/bin/env python3
"""Convert pipeline callsites.json into a Node.js runtime TSV."""

import argparse
import json
import sys
from pathlib import Path


def convert(input_path: Path, output_path: Path) -> int:
    data = json.loads(input_path.read_text())

    if data.get("schema_version") != 2:
        raise ValueError("Expected callsites.json schema_version 2")

    source = data["source"]
    script = Path(source).name
    callsites = data["callsites"]

    if not isinstance(callsites, list):
        raise ValueError("'callsites' must be an array")

    rows = []
    seen_ids = set()

    for entry in callsites:
        callsite_id = entry["callsite_id"]
        state_id = entry["state_id"]

        if callsite_id in seen_ids:
            raise ValueError(f"Duplicate callsite ID: {callsite_id}")
        seen_ids.add(callsite_id)

        loc = entry["exact_call_expression_location"]

        if loc is None:
            print(
                f"SKIPPED callsite={callsite_id} "
                f"state={state_id}: no exact call-expression location",
                file=sys.stderr,
            )
            continue

        start = loc["start"]
        end = loc["end"]

        values = (
            start["line"],
            start["column"],
            end["line"],
            end["column"],
        )

        if any(type(v) is not int or v < 0 for v in values):
            raise ValueError(
                f"Invalid source location for callsite {callsite_id}"
            )

        if values[0] < 1 or values[2] < values[0]:
            raise ValueError(
                f"Invalid line range for callsite {callsite_id}"
            )

        if values[0] == values[2] and values[3] < values[1]:
            raise ValueError(
                f"Invalid column range for callsite {callsite_id}"
            )

        rows.append(
            (
                script,
                *values,
                callsite_id,
                state_id,
            )
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w") as file:
        file.write(
            "script\tstart_line\tstart_col\tend_line\t"
            "end_col\tcallsite_id\tstate_id\n"
        )

        for row in rows:
            file.write("\t".join(map(str, row)) + "\n")

    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    try:
        count = convert(args.input, args.output)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"Exported {count} runtime callsites")
    print(f"Output: {args.output}")


if __name__ == "__main__":
    main()
