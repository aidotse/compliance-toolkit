"""Run ScanCode on the project's own files and read license matches from its output."""

import json
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from src.classification import Rank, expression_rank

# A pattern without "/" is matched against every path segment, so ".venv" is skipped at any depth.
DEPENDENCY_DIRS = (".venv", "venv", "node_modules", "site-packages", ".tox", ".git")


class ScanError(RuntimeError):
    pass


@dataclass(frozen=True)
class Match:
    """One license match in the project's own files."""

    expression: str
    path: str
    location: Path
    start_line: int
    end_line: int
    rule: str
    score: float
    matched_text: str = ""

    @property
    def rank(self) -> Rank:
        return expression_rank(self.expression)


def environment_ignores(target: Path, environments: Iterable[Path]) -> list[str]:
    """Ignore patterns for environments whose name is not already covered by DEPENDENCY_DIRS.

    ScanCode matches patterns containing "/" against paths that start with the target's name.
    """
    patterns = []
    for env in environments:
        if env.name not in DEPENDENCY_DIRS and env.is_relative_to(target):
            path = f"{target.name}/{env.relative_to(target).as_posix()}"
            patterns += [path, f"{path}/*"]
    return patterns


def run_scancode(target: Path, results: Path, include_dependencies: bool,
                 environments: Iterable[Path] = (), show_progress: bool = False) -> tuple[dict, bool]:
    """Scan `target`, write the JSON to `results` and return (scan data, had file errors).

    With `show_progress`, ScanCode's own progress bar and messages go straight to stderr;
    otherwise they are captured and only reported if the scan fails.
    """
    patterns = [] if include_dependencies else [*DEPENDENCY_DIRS, *environment_ignores(target, environments)]
    ignore_args = [arg for pattern in patterns for arg in ("--ignore", pattern)]
    results.unlink(missing_ok=True)
    process = subprocess.run(
        ["scancode", "--license", "--license-text", *ignore_args, "--json-pp", str(results), str(target)],
        check=False, stdout=subprocess.DEVNULL, stderr=None if show_progress else subprocess.PIPE,
        text=True,
    )
    if not results.is_file():
        details = process.stderr[-2000:] if process.stderr else "see the ScanCode output above."
        raise ScanError(f"ScanCode failed (exit {process.returncode}): {details}")
    return json.loads(results.read_text()), process.returncode != 0


def file_expressions(scan: dict) -> set[str]:
    """The distinct license expressions detected per file."""
    expressions = (f.get("detected_license_expression_spdx") or f.get("detected_license_expression")
                   for f in scan.get("files", []))
    return {e for e in expressions if e}


def own_code_matches(scan: dict, target: Path) -> list[Match]:
    """ScanCode paths start with the scanned directory's name, so they are relative to its parent."""
    root = target.resolve().parent
    return [
        Match(
            expression=m.get("license_expression_spdx") or m.get("license_expression") or "",
            path=f["path"].split("/", 1)[-1],
            location=root / f["path"],
            start_line=m.get("start_line", 0),
            end_line=m.get("end_line", 0),
            rule=m.get("rule_identifier") or "",
            score=m.get("score") or 0,
            matched_text=m.get("matched_text") or "",
        )
        for f in scan.get("files", [])
        for detection in f.get("license_detections") or []
        for m in detection.get("matches", [])
    ]
