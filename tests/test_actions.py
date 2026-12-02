from src.actions import fill_license_template, write_workflow


def test_fill_license_template():
    text = "Copyright [yyyy] <year> <copyright holders>\n[year] [name of copyright owner]"
    assert fill_license_template(text, "Org", 2026) == "Copyright [yyyy] 2026 Org\n2026 Org"


def test_write_workflow(tmp_path):
    path = write_workflow(tmp_path)
    assert path == tmp_path / ".github" / "workflows" / "compliance.yml"
    assert "license-check" in path.read_text()
