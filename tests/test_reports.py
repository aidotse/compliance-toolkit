from datetime import date
from pathlib import Path

from src.classification import Verdict
from src.dependencies import Dependency
from src.reports import (
    analysis_dir,
    console_report,
    dependency_line,
    license_report,
    technical_report,
    write_yaml,
)
from src.scan import file_expressions, own_code_matches

SCAN = {"files": [
    {"path": "cool-repo/src/vendored.py", "detected_license_expression_spdx": "GPL-3.0-only",
     "license_detections": [{"matches": [
         {"license_expression_spdx": "GPL-3.0-only", "start_line": 3, "end_line": 5,
          "rule_identifier": "gpl-3.0_1.RULE", "score": 100.0,
          "matched_text": "This program is free software:\nGNU General Public License"}]}]},
    {"path": "cool-repo/src/plain.py", "detected_license_expression_spdx": None},
]}

DEPS = [
    Dependency("python", "aiostream", "0.7.1", "GPL-3.0-or-later", "License-Expression",
               True, ("/env/aiostream-0.7.1.dist-info/METADATA",)),
    Dependency("python", "tqdm", "4.67.1", "MPL-2.0 AND MIT", "License/classifiers"),
    Dependency("python", "wcwidth", "0.2.14", "MIT", "License/classifiers"),
    Dependency("python", "traitlets", "5.14.3", "BSD-3-Clause AND LicenseRef-scancode-unknown",
               "License/classifiers", False, ("/env/traitlets-5.14.3.dist-info/METADATA",)),
    Dependency("python", "mystery", "1.0", None, "none found"),
]


def test_analysis_dir_is_named_after_target_and_date():
    assert analysis_dir(Path("/out"), Path("/x/cool-repo"), date(2026, 12, 2)) == Path("/out/cool-repo-2026-12-02")


def test_file_expressions():
    assert file_expressions(SCAN) == {"GPL-3.0-only"}


def test_dependency_line_format():
    assert dependency_line(DEPS[3]) == ("- [transitive] [BSD-3-Clause AND LicenseRef-scancode-unknown] "
                                        "package=python:traitlets 5.14.3 [from License/classifiers]")
    assert dependency_line(Dependency("npm", "x", "1", None, "none found", direct=True)) == (
        "- [direct    ] [no license found] package=npm:x 1 [from none found]")


def test_license_report():
    matches = own_code_matches(SCAN, Path("/tmp/cool-repo"))
    assert license_report(matches, DEPS) == {
        "all_licenses": ["BSD-3-Clause", "GPL-3.0-only", "GPL-3.0-or-later", "MIT", "MPL-2.0"],
        "licenses": [
            {"licence": "BSD-3-Clause", "packages": ["python:traitlets 5.14.3"]},
            {"licence": "GPL-3.0-only", "packages": ["file:src/vendored.py"]},
            {"licence": "GPL-3.0-or-later", "packages": ["python:aiostream 0.7.1"]},
            {"licence": "MIT", "packages": ["python:tqdm 4.67.1", "python:wcwidth 0.2.14"]},
            {"licence": "MPL-2.0", "packages": ["python:tqdm 4.67.1"]},
        ],
        "unknown_licences": [
            {"package": "python:mystery 1.0", "expression": None, "manual_inspections": None},
            {"package": "python:traitlets 5.14.3",
             "expression": "BSD-3-Clause AND LicenseRef-scancode-unknown", "manual_inspections": None},
        ],
    }


def test_technical_report():
    target = Path("/tmp/cool-repo")
    tech = technical_report(own_code_matches(SCAN, target), DEPS)
    assert tech["all_licences"] == ["BSD-3-Clause", "GPL-3.0-only", "GPL-3.0-or-later", "MIT", "MPL-2.0"]
    assert tech["GPL-3.0-only"] == [{
        "file": "src/vendored.py", "lines": "3-5", "expression": "GPL-3.0-only",
        "path": f"{target}/src/vendored.py:3", "rule": "gpl-3.0_1.RULE", "score": 100.0,
        "matched_text": "This program is free software:\nGNU General Public License"}]
    assert tech["GPL-3.0-or-later"] == [{
        "package": "python:aiostream 0.7.1", "project": ".", "direct": True, "expression": "GPL-3.0-or-later",
        "source": "License-Expression", "paths": ["/env/aiostream-0.7.1.dist-info/METADATA"]}]
    assert tech["unknown_licences"][1] == {
        "package": "python:traitlets 5.14.3", "project": ".", "direct": False,
        "expression": "BSD-3-Clause AND LicenseRef-scancode-unknown", "source": "License/classifiers",
        "paths": ["/env/traitlets-5.14.3.dist-info/METADATA"], "manual_inspections": None}


def test_console_report_is_plain_text():
    verdict = Verdict("GPL-3.0-only", False, ("GPL-3.0-or-later",), ())
    report = console_report([], DEPS, [".venv (python)"], verdict, Path("/out"))
    assert "Commercial release possible: no" in report
    assert "Blockers: GPL-3.0-or-later" in report
    assert "    - [direct    ] [GPL-3.0-or-later] package=python:aiostream 0.7.1 [from License-Expression]" in report
    assert "Environments checked: .venv (python)" in report
    assert report.isascii()


def test_bundled_component_entries():
    component = Dependency("cargo", "serde", "1.0.0", "MIT OR Apache-2.0", "SBOM",
                           evidence=("/env/x.dist-info/sboms/x.cdx.json",), bundled_in="python:x 1.0")
    assert license_report([], [component])["licenses"][1] == {
        "licence": "MIT", "packages": ["cargo:serde 1.0.0 (bundled in python:x 1.0)"]}
    assert technical_report([], [component])["MIT"][0]["bundled_in"] == "python:x 1.0"


def test_write_yaml_uses_block_style_for_multiline_text(tmp_path):
    path = tmp_path / "report.yaml"
    write_yaml(path, {"a": [{"matched_text": "line one\nline two"}]})
    assert path.read_text() == "a:\n- matched_text: |-\n    line one\n    line two\n"


def test_dependencies_from_subprojects():
    dep = Dependency("python", "requests", "2.0", "Apache-2.0", "License-Expression", project="service-b/api")
    assert dependency_line(dep).endswith("[from License-Expression] [project=service-b/api]")
    same_package_elsewhere = Dependency("python", "requests", "2.0", "Apache-2.0", "License-Expression")
    assert license_report([], [dep, same_package_elsewhere])["licenses"] == [
        {"licence": "Apache-2.0", "packages": ["python:requests 2.0"]}]
    assert [e["project"] for e in technical_report([], [dep, same_package_elsewhere])["Apache-2.0"]] == [
        "service-b/api", "."]
