"""Changes the tool can make to the scanned project: a LICENSE file and a CI workflow."""

from pathlib import Path

import requests

WORKFLOW = """name: License Compliance
on: [pull_request, workflow_dispatch]

jobs:
  license-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Org Compliance Check
        uses: your-org/compliance-toolkit/.github/actions/license-check@main
"""


def fetch_license_text(spdx_id: str) -> str:
    response = requests.get(f"https://spdx.org/licenses/{spdx_id}.json", timeout=10)
    response.raise_for_status()
    return response.json()["licenseText"]


def fill_license_template(text: str, org_name: str, year: int) -> str:
    replacements = {"<year>": str(year), "[year]": str(year),
                    "<copyright holders>": org_name, "[name of copyright owner]": org_name}
    for placeholder, value in replacements.items():
        text = text.replace(placeholder, value)
    return text


def write_workflow(project_dir: Path) -> Path:
    path = project_dir / ".github" / "workflows" / "compliance.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(WORKFLOW)
    return path
