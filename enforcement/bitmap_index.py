import argparse 
import json 
from pathlib import Path 


def generate_bitmap_index(output_dir):
    output_dir = Path(output_dir).resolve()

    # Load app-wide state identifiers 
    callsites_path = output_dir / "callsites.json"

    with callsites_path.open() as f:
        manifest = json.load(f)

    # Associate function IDs with their policy.
    function_policies = {}

    for function in manifest["functions"]:
        function_id = function["function_id"]
        policy_path = output_dir / function["policy_path"]

        with policy_path.open() as f:
                    function_policies[function_id] = {
                        "function": function,
                        "policy": json.load(f)
                    }

    # Generate one lookup entry per global DFA state

    entries = []

    for state in manifest["states"]:
        state_id = state["state_id"]
        function_id = state["function_id"]
        local_state = state["local_state"]

        function_data = function_policies[function_id]
        function = function_data["function"]
        policy = function_data["policy"]

        local_info = policy["states"][local_state]

        # Locate the expected binary bitmap.
        policy_dir = (
            output_dir / function["policy_path"]
        ).parent

        bitmap_path = (
            policy_dir / "bitmaps" / f"{local_state}.bin"
        )

        # Only accept correctly sized, resolved bitmaps.
        available = (
            local_info["mapping_status"] == "resolved"
            and bitmap_path.is_file()
            and bitmap_path.stat().st_size == 64
        )

        entries.append({
                    "state_id": state_id,
                    "function_id": function_id,
                    "local_state": local_state,
                    "mapping_status": local_info["mapping_status"],
                    "bitmap_available": available,
                    "bitmap_path": (
                        bitmap_path.relative_to(output_dir).as_posix()
                        if available else None
                    )
                })

    result = {
        "schema_version": 1,
        "bitmap_size_bytes": 64,
        "enforcement_ready": False,
        "states": entries,
        "summary": {
            "total_states": len(entries),
            "bitmaps_available": sum(
                entry["bitmap_available"] for entry in entries
            ),
            "bitmaps_missing": sum(
                not entry["bitmap_available"] for entry in entries
            )
        }
    }

    destination = output_dir / "bitmap_index.json"

    with destination.open("w") as f:
        json.dump(result, f, indent=2)

    return result 

def main():
    parser = argparse.ArgumentParser(
        description="Generate global DFA state-to-bitmap lookup"
    )

    parser.add_argument(
        "--output-dir",
        required=True,
        help="Application output directory"
    )

    args = parser.parse_args()

    result = generate_bitmap_index(args.output_dir)

    print("Bitmap index generated successfully.")
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
