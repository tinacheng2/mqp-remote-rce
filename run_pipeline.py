
"""
Run the complete static DFA construction pipeline.

Examples:
    python3 run_pipeline.py examples/demo.js

    python3 run_pipeline.py examples/stress_demo.js \
        --function inspectDirectory
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
OUTPUT_ROOT = ROOT / "output"
MARKER = ".generated_by_dfa_pipeline"


def run(command, cwd, env=None):
    """Execute one pipeline component."""

    result = subprocess.run(
        [str(arg) for arg in command],
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed:\n"
            f"{' '.join(str(arg) for arg in command)}\n\n"
            f"{result.stdout}\n{result.stderr}"
        )

    return result.stdout


def run_module(module, arguments, cwd, env):
    """Run one of our Python enforcement modules."""

    return run(
        [sys.executable, "-m", module, *arguments],
        cwd=cwd,
        env=env
    )


def analyze_function(cfg_path, workdir, env):
    """
    Process one function CFG through the complete pipeline.

    Everything is generated inside a temporary directory.
    """

    name = "__global__" if cfg_path.name == "cfg.json" else cfg_path.stem
    function_dir = workdir / "results" / name
    function_dir.mkdir(parents=True, exist_ok=True)

    dfa_path = function_dir / "dfa.json"
    policy_path = function_dir / "policy.json"
    validation_path = function_dir / "validation.json"
    bitmaps_json = function_dir / "bitmaps.json"
    bitmap_dir = function_dir / "bitmaps"

    # CFG -> DFA
    run_module(
        "enforcement.cfg_adapter",
        [
            "--input", str(cfg_path),
            "--output", str(dfa_path)
        ],
        workdir,
        env
    )

    # API and syscall mapping.
    run_module(
        "enforcement.syscall_resolver",
        [
            "--input", str(dfa_path),
            "--output", str(policy_path)
        ],
        workdir,
        env
    )

    # Structural validation.
    run_module(
        "enforcement.dfa_validator",
        [
            "--input", str(policy_path),
            "--report", str(validation_path)
        ],
        workdir,
        env
    )

    # Compile and export raw bitmaps.
    run_module(
        "enforcement.bitmap_compiler",
        [
            "--input", str(policy_path),
            "--output", str(bitmaps_json),
            "--bitmap-dir", str(bitmap_dir)
        ],
        workdir,
        env
    )

    # Read summaries.
    validation = json.loads(
        validation_path.read_text(encoding="utf-8")
    )

    compiled = json.loads(
        bitmaps_json.read_text(encoding="utf-8")
    )

    stats = validation["stats"]
    bitmap_stats = compiled["summary"]

    # Keep only useful final results.
    dfa_path.unlink()
    bitmaps_json.unlink()

    return {
        "function": name,
        "states": stats["state_count"],
        "transitions": stats["transition_count"],
        "valid": validation["valid"],
        "bitmaps": bitmap_stats["states_compiled"],
        "skipped": bitmap_stats["states_skipped"]
    }


def main():
    parser = argparse.ArgumentParser(
        description="Build DFA policies and raw syscall bitmaps"
    )

    parser.add_argument(
        "source",
        type=Path,
        help="JavaScript source file"
    )

    parser.add_argument(
        "--function",
        help="Analyze one named function (default: all)"
    )

    args = parser.parse_args()

    source = args.source.resolve()

    if not source.is_file() or source.suffix != ".js":
        parser.error("Source must be an existing .js file")

    if args.function and not re.fullmatch(
        r"[A-Za-z_$][A-Za-z0-9_$]*",
        args.function
    ):
        parser.error("Invalid function name")

    # The scripts are part of this repository.
    ast_script = ROOT / "source_to_apis" / "ast.js"
    cfg_script = ROOT / "source_to_apis" / "cfg.js"

    if not ast_script.exists() or not cfg_script.exists():
        parser.error("Cannot locate AST or CFG generator")

    # Make enforcement modules importable from the
    # temporary working directory.
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        filter(None, [
            str(ROOT),
            env.get("PYTHONPATH", "")
        ])
    )

    print(f"\nAnalyzing: {source.name}")

    # All intermediate artifacts are isolated here.
    with tempfile.TemporaryDirectory(
        prefix="dfa_pipeline_"
    ) as temporary:
        workdir = Path(temporary)

        # Generate AST.
        print("Generating AST...")
        run(
            ["node", ast_script, source],
            workdir
        )

        # Generate per-function CFGs.
        print("Generating CFGs...")
        run(
            ["node", cfg_script, workdir / "ast.json"],
            workdir
        )

        if args.function:
            cfg_files = [
                workdir / ("cfg.json" if args.function == "__global__"
                           else f"{args.function}.json")
            ]
        else:
            # Include the program's top-level CFG as an execution context.
            # AST is an intermediate input, not a CFG.
            cfg_files = [workdir / "cfg.json"] + sorted(
                p for p in workdir.glob("*.json")
                if p.name not in {"ast.json", "cfg.json"}
            )

        if not cfg_files or any(
            not p.is_file() for p in cfg_files
        ):
            parser.error(
                "No matching function CFG found. "
                "Check the function name and CFG output."
            )

        summaries = []

        for cfg_path in cfg_files:
            print(f"Processing {'__global__' if cfg_path.name == 'cfg.json' else cfg_path.stem}...")

            summary = analyze_function(
                cfg_path, workdir, env
            )

            summaries.append(summary)

        # Publish results only after all functions succeed.
        OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)

        destination = OUTPUT_ROOT / source.stem

        # Prevent accidental deletion of an unrelated folder.
        if destination.exists():
            if not (destination / MARKER).is_file():
                parser.error(
                    f"Refusing to overwrite unowned directory: "
                    f"{destination}"
                )

            shutil.rmtree(destination)

        shutil.copytree(
            workdir / "results",
            destination
        )

        (destination / MARKER).write_text(
            "Generated by run_pipeline.py\n",
            encoding="utf-8"
        )

        # Generate app-wide API call-site IDs
        run_module(
            "enforcement.callsite_manifest",
            [
                "--policies", str(destination),
                "--source", str(source),
                "--ast", str(workdir / "ast.json"),
                "--output", str(destination / "callsites.json"),
            ],
            ROOT,
            env,
        )

        # Generate global state-to-bitmap lookup 

        run_module(
            "enforcement.bitmap_index",
            [
                "--output-dir", str(destination)
            ],
            ROOT, 
            env, 
        )

    # TemporaryDirectory automatically removes AST,
    # CFG, and other intermediate JSON files.

    print("\nPIPELINE SUMMARY")
    print("=" * 60)

    for summary in summaries:
        print(f"\nFunction: {summary['function']}")
        print(f"  States: {summary['states']}")
        print(f"  Transitions: {summary['transitions']}")
        print(f"  Structurally valid: {summary['valid']}")
        print(f"  Bitmaps exported: {summary['bitmaps']}")
        print(f"  States skipped: {summary['skipped']}")

    print(f"\nResults: {destination}")
    print("Temporary files cleaned automatically.")


if __name__ == "__main__":
    main()
