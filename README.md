# Org Compliance Toolkit

License compliance and open source readiness checks for a repository, built on
[ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit) and run with
[uv](https://github.com/astral-sh/uv).

The tool:

1. Scans the project's own files for license notices.
2. Reads the licenses of the installed dependencies from their package metadata, including
   third-party components bundled inside packages (CycloneDX SBOMs).
3. Classifies every license and flags those that block a permissive or commercial release.
4. Recommends a license for the project and can generate the `LICENSE` file from the official
   SPDX template.
5. Writes a license report and a technical report for verification.

## Requirements

- [uv](https://docs.astral.sh/uv/getting-started/installation/):

  ```bash
  curl -LsSf https://astral.sh/uv/install.sh | sh
  ```

- The target project's dependencies must be installed (for example `uv sync` or `npm ci`), so
  that a virtualenv and/or `node_modules` exist. Without them, dependency licenses are not checked
  and the tool prints a warning.

## Dependency environments

The tool searches the whole target directory for installed dependencies, at any depth:

- Python virtualenvs: directories named `.venv` or `venv`, and any directory containing a
  `pyvenv.cfg` file.
- npm: every `node_modules` directory.

It does not descend into environments themselves, version control directories or tool caches
(`.git`, `.tox`, `.nox`, `__pycache__`, ...). Each environment belongs to the nearest directory
above it with a `pyproject.toml` or `package.json`; that manifest decides which packages are
direct dependencies. Packages that are themselves projects in the target directory (for example
a shared library installed into a service's virtualenv) are treated as own code and not reported.

Environments are excluded from the ScanCode file scan; their licenses are read from package
metadata instead. The console lists every environment that was checked.

## Running the tool

From the root of this repository:

```bash
uv run python3 compliance_tool.py path/to/project
```

The script declares its own dependencies, so it can also be run from any directory, for example
from inside the target project:

```bash
uv run /path/to/compliance-toolkit/compliance_tool.py .
```

### Options

| Option | Description |
| --- | --- |
| `target` | Project directory to scan (default: current directory). |
| `--deps-env PATH` | Check only this Python environment instead of every environment under the target. |
| `--include-deps` | Also file-scan the dependency environments. Slow; normally not needed. |
| `--apply` | Write `TARGET/LICENSE` from the SPDX template of the recommended license. |
| `--setup` | Write `TARGET/.github/workflows/compliance.yml` to run the check in GitHub Actions. |

The organization name used in generated `LICENSE` files is set by `ORG_NAME` in
`compliance_tool.py`.

## Output

Each run writes to `analyses/<project>-<YYYY-MM-DD>/` in this repository. A second run on the
same day overwrites the files in that folder.

| File | Content |
| --- | --- |
| `results.json` | Raw ScanCode output for the project's own files. |
| `license_report.yaml` | Every license found and the packages that use it. |
| `technical_report.yaml` | The same licenses with full detail for verification. |

The console shows a summary per license type, every dependency, the recommended license and
whether a commercial release is possible. When run in a terminal, progress bars are shown for
the file scan and for reading the dependencies; they are hidden when the output is redirected
or runs in CI.

### license_report.yaml

```yaml
all_licenses:
- Apache-2.0
- MIT
licenses:
- licence: Apache-2.0
  packages:
  - python:asttokens 3.0.0
- licence: MIT
  packages:
  - python:jedi 0.19.2
  - file:src/vendored.py
unknown_licences:
- package: python:traitlets 5.14.3
  expression: BSD-3-Clause AND LicenseRef-scancode-unknown
  manual_inspections: null
```

- Packages are written as `<ecosystem>:<name> <version>`. Components bundled inside another
  package are written as `cargo:serde 1.0.0 (bundled in python:tokenizers 0.23.1)`.
- License notices in the project's own files are listed as `file:<path>`.
- A package whose license expression contains several licenses is listed under each of them.
- A package used by several projects in the target is listed once; the technical report shows
  each project.
- `unknown_licences` collects every package or file with a license that could not be identified
  (unknown, vague, unparseable or missing). Record the result of the manual check in
  `manual_inspections`.

### technical_report.yaml

Grouped by license like the license report, with the details needed to verify each finding:

```yaml
all_licences:
- GPL-3.0-or-later
GPL-3.0-or-later:
- file: src/vendored.py
  lines: 2-5
  expression: GPL-3.0-or-later
  path: /home/user/project/src/vendored.py:2
  rule: gpl-3.0-plus_7.RULE
  score: 100.0
  matched_text: |-
    # This program is free software: you can redistribute it and/or modify
    # it under the terms of the GNU General Public License ...
- package: python:aiostream 0.7.1
  project: services/api
  direct: true
  expression: GPL-3.0-or-later
  source: License-Expression
  paths:
  - /home/user/project/services/api/.venv/lib/python3.12/site-packages/aiostream-0.7.1.dist-info/METADATA
unknown_licences: []
```

| Field | Meaning |
| --- | --- |
| `path` / `paths` | File the license was found in or read from. |
| `matched_text` | The text ScanCode matched in the project's own file. |
| `rule`, `score` | ScanCode rule that matched and its match score. |
| `project` | Directory of the project whose environment contains the package, relative to the target (`.` for the target itself). |
| `direct` | `true` if that project declares the package itself, `false` if it is pulled in by another package. |
| `source` | Where the dependency license was read: `License-Expression`, `License/classifiers`, `bundled license file`, `package.json`, `SBOM` or `none found`. |
| `bundled_in` | For bundled components: the package that contains them. |

## License classification

Licenses are classified with ScanCode's license database. In an expression, `A OR B` takes the
less restrictive license (the licensee can choose) and `A AND B` the more restrictive one.

| Type | Examples | Effect on the result |
| --- | --- | --- |
| Permissive | MIT, Apache-2.0, BSD, ISC, public domain | None. |
| Weak copyleft | LGPL, MPL, GPL with a linking exception (GCC runtime, Classpath) | None. |
| Needs review | Unknown, vague (`LicenseRef-scancode-other-*`), unparseable or missing | Listed under `unknown_licences`. |
| Strong copyleft | GPL | Blocker; recommends `GPL-3.0-only`. |
| Network copyleft | AGPL | Blocker; recommends `AGPL-3.0-only`. |
| Proprietary/commercial | `LicenseRef-scancode-commercial-license` | Listed under its license; not a blocker. Check it before release. |

Without blockers, the recommended license is `Apache-2.0`.

## GitHub Actions

Add a workflow to the target repository, or generate it with `--setup`:

```yaml
name: License Compliance
on: [pull_request, workflow_dispatch]

jobs:
  license-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Org Compliance Check
        uses: your-org/compliance-toolkit/.github/actions/license-check@main
        with:
          apply_fix: 'false' # 'true' generates and commits a LICENSE file
```

Replace `your-org` with the organization that hosts this repository. The action scans a fresh
checkout, so dependency licenses are only checked if the workflow installs the dependencies
(for example `uv sync`) before the check.

## Project structure

```
compliance_tool.py        command line arguments and the pipeline
src/
  classification.py       license ranks, expression parsing, compliance verdict
  scan.py                 running ScanCode and reading its matches
  dependencies.py         licenses of installed Python and npm packages and SBOM components
  reports.py              console summary, license and technical reports
  actions.py              LICENSE template and GitHub workflow
tests/                    one test module per module in src/
```

## Development

```bash
uv run ruff check .
uv run pytest
```
