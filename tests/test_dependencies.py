import json

from src.classification import Rank
from src.dependencies import collect_dependencies, read_manifest


def write_dist(site_packages, name, version, *headers):
    dist = site_packages / f"{name}-{version}.dist-info"
    dist.mkdir(parents=True)
    lines = ["Metadata-Version: 2.4", f"Name: {name}", f"Version: {version}", *headers]
    (dist / "METADATA").write_text("\n".join(lines) + "\n\n")


def write_package(directory, name, version, license_):
    directory.mkdir(parents=True)
    (directory / "package.json").write_text(json.dumps({"name": name, "version": version, "license": license_}))


def test_read_manifest(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "My_Project"\ndependencies = ["Direct_Pkg>=1", "other[extra]"]\n'
        '[project.optional-dependencies]\ndev = ["pytest"]\n')
    (tmp_path / "package.json").write_text('{"name": "web", "dependencies": {"left-pad": "1"}}')

    manifest = read_manifest(tmp_path)

    assert manifest.names == {"my-project", "web"}
    assert manifest.direct_dependencies == {"direct-pkg", "other", "pytest", "left-pad"}


def test_collect_dependencies(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = ["Direct_Pkg>=1"]\n')
    site = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    write_dist(site, "direct_pkg", "1.0", "License-Expression: GPL-3.0-or-later")
    write_dist(site, "classic", "2.0", "Classifier: License :: OSI Approved :: MIT License")
    write_dist(site, "mystery", "3.0")
    write_dist(site, "x", "0.1")
    node = tmp_path / "node_modules"
    write_package(node / "@scope" / "lib", "@scope/lib", "1.2.0", "ISC")
    write_package(node / "outer", "outer", "1.0.0", "MIT")
    write_package(node / "outer" / "node_modules" / "inner", "inner", "2.0.0", "Apache-2.0")
    write_package(node / "outer" / "node_modules" / "inner" / "test" / "fixture", "fixture", "0", "GPL-3.0")

    deps = {d.name: d for d in collect_dependencies(tmp_path)}

    assert deps["direct_pkg"].expression == "GPL-3.0-or-later"
    assert deps["direct_pkg"].direct and deps["direct_pkg"].rank == Rank.STRONG_COPYLEFT
    assert deps["direct_pkg"].source == "License-Expression"
    assert deps["classic"].expression == "MIT" and not deps["classic"].direct
    assert "x" not in deps
    assert deps["mystery"].expression is None and deps["mystery"].rank == Rank.REVIEW
    assert deps["@scope/lib"].expression == "ISC" and deps["@scope/lib"].rank == Rank.PERMISSIVE
    assert deps["inner"].expression == "Apache-2.0"
    assert deps["inner"].evidence == (str(node / "outer" / "node_modules" / "inner" / "package.json"),)
    assert "fixture" not in deps


def test_bundled_components_from_sbom(tmp_path):
    site = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    write_dist(site, "wheel_pkg", "1.0", "License-Expression: Apache-2.0")
    sboms = site / "wheel_pkg-1.0.dist-info" / "sboms"
    sboms.mkdir()
    (sboms / "wheel_pkg.cdx.json").write_text(json.dumps({"components": [
        {"name": "serde", "version": "1.0.0", "purl": "pkg:cargo/serde@1.0.0",
         "licenses": [{"expression": "MIT OR Apache-2.0"}],
         "components": [{"name": "libjpeg", "licenses": [{"license": {"id": "IJG"}}]}]},
        {"name": "mystery"},
        {"name": "wheel-pkg", "version": "1.0", "purl": "pkg:pypi/wheel-pkg@1.0"},
    ]}))

    deps = {d.name: d for d in collect_dependencies(tmp_path)}

    assert deps["serde"].id == "cargo:serde 1.0.0 (bundled in python:wheel_pkg 1.0)"
    assert deps["serde"].expression == "MIT OR Apache-2.0" and deps["serde"].source == "SBOM"
    assert deps["libjpeg"].expression == "IJG" and deps["libjpeg"].ecosystem == "bundled"
    assert deps["mystery"].expression is None and deps["mystery"].rank == Rank.REVIEW
    assert deps["serde"].evidence == (str(sboms / "wheel_pkg.cdx.json"),)
    assert [d.id for d in deps.values() if d.name.replace("_", "-") == "wheel-pkg"] == ["python:wheel_pkg 1.0"]


def test_collect_dependencies_passes_package_lists_to_track(tmp_path):
    site = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    write_dist(site, "a", "1.0", "License-Expression: MIT")
    write_dist(site, "b", "1.0", "License-Expression: MIT")
    write_package(tmp_path / "node_modules" / "c", "c", "1.0.0", "ISC")
    calls = []

    def track(items, label):
        calls.append((label, len(items)))
        return items

    deps = collect_dependencies(tmp_path, track=track)

    assert calls == [("Python packages", 2), ("npm packages", 1)]
    assert sorted(d.name for d in deps) == ["a", "b", "c"]
