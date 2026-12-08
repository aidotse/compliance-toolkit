"""Build the console summary and the license and technical YAML reports."""

from collections import defaultdict
from collections.abc import Iterable
from datetime import date
from pathlib import Path

import yaml

from src.classification import Verdict, is_unknown, license_terms
from src.dependencies import Dependency
from src.scan import Match


def analysis_dir(analyses_root: Path, target: Path, day: date) -> Path:
    return analyses_root / f"{target.resolve().name}-{day:%Y-%m-%d}"


def dependency_line(dep: Dependency) -> str:
    marker = "direct    " if dep.direct else "transitive"
    line = f"- [{marker}] [{dep.expression or 'no license found'}] package={dep.id} [from {dep.source}]"
    return line if dep.project == "." else f"{line} [project={dep.project}]"


def _by_rank(items: Iterable) -> list[tuple]:
    groups = defaultdict(list)
    for item in items:
        groups[item.rank].append(item)
    return sorted(groups.items(), reverse=True)


def _sorted_dependencies(deps: Iterable[Dependency]) -> list[Dependency]:
    return sorted(deps, key=lambda d: (not d.direct, d.name.lower()))


def console_report(matches: list[Match], deps: list[Dependency], environments: list[str],
                   verdict: Verdict, out_dir: Path, max_paths: int = 5) -> str:
    lines = ["", "## Own code (ScanCode file scan)"]
    if not matches:
        lines.append("  No license notices detected.")
    for rank, group in _by_rank(matches):
        lines.append(f"  {rank.label}: {len(group)} match(es)")
        lines += [f"    - [{m.expression}] {m.path}:{m.start_line}" for m in group[:max_paths]]
        if len(group) > max_paths:
            lines.append(f"    ... and {len(group) - max_paths} more (see technical_report.yaml)")

    lines += ["", "## Dependencies (installed package metadata)"]
    if environments:
        lines.append(f"  Environments checked: {', '.join(environments)}")
        lines.append(f"  {len(deps)} packages, {sum(d.direct for d in deps)} declared directly by a project")
    else:
        lines += ["  No installed dependencies found. Install them first (e.g. `uv sync`, `npm ci`)",
                  "  or pass --deps-env PATH; otherwise dependency licenses are NOT checked."]
    for rank, group in _by_rank(deps):
        lines.append(f"  {rank.label}: {len(group)}")
        lines += [f"    {dependency_line(dep)}" for dep in _sorted_dependencies(group)]

    lines += ["", f"Recommendation: {verdict.recommendation}",
              f"Commercial release possible: {'yes' if verdict.commercial_ok else 'no'}"]
    if verdict.blockers:
        lines.append(f"Blockers: {', '.join(verdict.blockers)}")
    if verdict.review:
        lines.append(f"Needs manual review in own code: {len(verdict.review)} expression(s)")
    lines += ["", f"Results and reports written to {out_dir}"]
    return "\n".join(lines)


def _index_by_licence(records: Iterable[tuple[str | None, object, dict]]) -> tuple[dict, list]:
    """Group (expression, entry, unknown entry) records into ({licence: entries}, unknown entries).

    Each licence of a compound expression is listed separately. Unknown licences are kept
    out of the per-licence lists and returned separately for manual inspection.
    """
    index, unknown = defaultdict(list), []
    for expression, entry, unknown_entry in records:
        terms = license_terms(expression)
        for term in terms:
            if not is_unknown(term):
                index[term].append(entry)
        if any(map(is_unknown, terms)):
            unknown.append({**unknown_entry, "manual_inspections": None})
    return dict(sorted(index.items())), unknown


def _in_report_order(matches: list[Match], deps: list[Dependency]):
    return (sorted(matches, key=lambda m: (m.path, m.start_line)),
            sorted(deps, key=lambda d: d.name.lower()))


def license_report(matches: list[Match], deps: list[Dependency]) -> dict:
    """Every licence found and the packages and project files that use it."""
    matches, deps = _in_report_order(matches, deps)
    index, unknown = _index_by_licence([
        *((m.expression, f"file:{m.path}", {"file": m.path, "expression": m.expression})
          for m in matches),
        *((d.expression, d.id, {"package": d.id, "expression": d.expression}) for d in deps),
    ])
    return {"all_licenses": list(index),
            "licenses": [{"licence": term, "packages": _without_repeats(entries)}
                         for term, entries in index.items()],
            "unknown_licences": _without_repeats(unknown)}


def _without_repeats(entries: list) -> list:
    """The same package used by several projects is listed once."""
    unique = []
    for entry in entries:
        if entry not in unique:
            unique.append(entry)
    return unique


def _technical_match(m: Match) -> dict:
    return {"file": m.path, "lines": f"{m.start_line}-{m.end_line}", "expression": m.expression,
            "path": f"{m.location}:{m.start_line}", "rule": m.rule, "score": m.score,
            "matched_text": m.matched_text}


def _technical_dependency(d: Dependency) -> dict:
    entry = {"package": d.id, "project": d.project, "direct": d.direct,
             "expression": d.expression, "source": d.source, "paths": list(d.evidence)}
    return {**entry, "bundled_in": d.bundled_in} if d.bundled_in else entry


def technical_report(matches: list[Match], deps: list[Dependency]) -> dict:
    """Every licence with the full expression and the file each licence is defined in."""
    matches, deps = _in_report_order(matches, deps)
    entries = [*((m.expression, _technical_match(m)) for m in matches),
               *((d.expression, _technical_dependency(d)) for d in deps)]
    index, unknown = _index_by_licence((expression, entry, entry) for expression, entry in entries)
    return {"all_licences": list(index), **index, "unknown_licences": unknown}


class _NoAliasDumper(yaml.SafeDumper):
    """Write repeated entries in full instead of as YAML anchors."""

    def ignore_aliases(self, data):
        return True


def _represent_str(dumper: yaml.SafeDumper, text: str) -> yaml.Node:
    style = "|" if "\n" in text else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", text, style=style)


_NoAliasDumper.add_representer(str, _represent_str)


def write_yaml(path: Path, data: dict) -> None:
    path.write_text(yaml.dump(data, Dumper=_NoAliasDumper, sort_keys=False,
                              allow_unicode=True, width=120))
