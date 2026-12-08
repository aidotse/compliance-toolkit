# /// script
# requires-python = ">=3.11"
# dependencies = ["scancode-toolkit", "requests", "pyyaml", "license-expression", "tqdm"]
# ///
"""Scan a project for licenses, check its installed dependencies and write compliance reports.

Usage: uv run python3 compliance_tool.py path/to/project [--apply] [--setup]
Reports are written to analyses/<project>-<date>/.
"""

import argparse
import sys
from dataclasses import replace
from datetime import date
from pathlib import Path

import requests
from tqdm import tqdm

from src.actions import fetch_license_text, fill_license_template, write_workflow
from src.classification import assess
from src.dependencies import Environment, Workspace, collect_dependencies, discover_workspace
from src.reports import analysis_dir, console_report, license_report, technical_report, write_yaml
from src.scan import ScanError, file_expressions, own_code_matches, run_scancode

ANALYSES_DIR = Path(__file__).resolve().parent / "analyses"
ORG_NAME = "Your Org Name"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="License compliance check and recommendation.")
    parser.add_argument("target", nargs="?", default=".", type=Path, help="project directory to scan")
    parser.add_argument("--apply", action="store_true", help="write the recommended LICENSE file")
    parser.add_argument("--setup", action="store_true", help="add the compliance GitHub workflow")
    parser.add_argument("--include-deps", action="store_true",
                        help="also file-scan dependency directories (.venv, node_modules, ...)")
    parser.add_argument("--deps-env", type=Path,
                        help="check only this Python environment (default: every .venv, venv, "
                             "virtualenv and node_modules under TARGET)")
    return parser.parse_args(argv)


def progress(items: list, label: str) -> tqdm:
    """Progress bar on stderr; hidden when stderr is not a terminal or there is nothing to do."""
    return tqdm(items, desc=f"Reading {label}", unit="pkg", disable=None if items else True)


def find_workspace(target: Path, deps_env: Path | None) -> Workspace:
    workspace = discover_workspace(target)
    if deps_env is None:
        return workspace
    return replace(workspace, environments=(Environment("python", deps_env.resolve(), target),))


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    target = args.target.resolve()
    if not target.is_dir():
        sys.exit(f"Not a directory: {target}")
    out_dir = analysis_dir(ANALYSES_DIR, target, date.today())
    out_dir.mkdir(parents=True, exist_ok=True)

    workspace = find_workspace(target, args.deps_env)
    try:
        scan, had_scan_errors = run_scancode(target, out_dir / "results.json", args.include_deps,
                                             environments=[env.path for env in workspace.environments],
                                             show_progress=sys.stderr.isatty())
    except ScanError as error:
        sys.exit(str(error))
    matches = own_code_matches(scan, target)
    dependencies = collect_dependencies(workspace, track=progress)
    environments = [f"{workspace.label(env.path)} ({env.kind})" for env in workspace.environments]
    verdict = assess(file_expressions(scan), (d.expression for d in dependencies if d.expression))

    write_yaml(out_dir / "technical_report.yaml", technical_report(matches, dependencies))
    write_yaml(out_dir / "license_report.yaml", license_report(matches, dependencies))

    if had_scan_errors:
        print(f"Warning: ScanCode reported errors for some files; see 'scan_errors' in {out_dir / 'results.json'}.")
    print(console_report(matches, dependencies, environments, verdict, out_dir))

    if args.setup:
        print(f"Created {write_workflow(target)}. Commit it to enable automatic license checks.")
        return 0

    if args.apply:
        try:
            text = fetch_license_text(verdict.recommendation)
        except (requests.RequestException, KeyError, ValueError) as error:
            sys.exit(f"Could not fetch the {verdict.recommendation} license text from SPDX: {error}")
        license_path = target / "LICENSE"
        license_path.write_text(fill_license_template(text, ORG_NAME, date.today().year))
        print(f"Created {license_path} from the {verdict.recommendation} template.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
