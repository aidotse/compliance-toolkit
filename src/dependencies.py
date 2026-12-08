"""Read the licenses of installed dependencies from their package metadata."""

import email
import json
import os
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path

from src.classification import Rank, expression_rank


Track = Callable[[list, str], Iterable]

PYTHON_ENV_NAMES = {".venv", "venv"}
MANIFESTS = ("pyproject.toml", "package.json")
SKIP_DIRS = {".git", ".hg", ".svn", ".tox", ".nox", "__pycache__", ".mypy_cache",
             ".pytest_cache", ".ruff_cache"}


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    expression: str | None
    source: str
    direct: bool = False
    evidence: tuple[str, ...] = ()
    bundled_in: str | None = None
    project: str = "."

    @property
    def id(self) -> str:
        own = f"{self.ecosystem}:{self.name} {self.version}"
        return f"{own} (bundled in {self.bundled_in})" if self.bundled_in else own

    @property
    def rank(self) -> Rank:
        return expression_rank(self.expression)


@dataclass(frozen=True)
class ProjectManifest:
    names: frozenset[str]
    direct_dependencies: frozenset[str]


def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement_name(requirement: str) -> str | None:
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
    return match.group(1) if match else None


def read_manifest(project_dir: Path) -> ProjectManifest:
    """The project's own package names and its declared dependencies."""
    names, direct = set(), set()
    pyproject = project_dir / "pyproject.toml"
    if pyproject.is_file():
        project = tomllib.loads(pyproject.read_text()).get("project", {})
        names.add(project.get("name", ""))
        requirements = [*project.get("dependencies", []),
                        *(r for group in project.get("optional-dependencies", {}).values() for r in group)]
        direct.update(filter(None, map(_requirement_name, requirements)))
    package_json = project_dir / "package.json"
    if package_json.is_file():
        package = json.loads(package_json.read_text())
        names.add(package.get("name", ""))
        for section in ("dependencies", "peerDependencies", "optionalDependencies"):
            direct.update(package.get(section, {}))
    return ProjectManifest(frozenset(normalize_name(n) for n in names if n),
                           frozenset(normalize_name(n) for n in direct))


def _scancode_declared_license(metadata_path: Path) -> str | None:
    """The free-text "License:" field and trove classifiers, interpreted by ScanCode."""
    from packagedcode.pypi import PythonInstalledWheelMetadataFile

    try:
        for package_data in PythonInstalledWheelMetadataFile.parse(str(metadata_path)):
            if package_data.declared_license_expression_spdx:
                return package_data.declared_license_expression_spdx
    except (AttributeError, TypeError, ValueError):  # ScanCode's parser fails on some metadata layouts.
        return None
    return None


def _bundled_license(dist_info: Path) -> tuple[str | None, tuple[str, ...]]:
    """License detection on the license files shipped in dist-info."""
    from scancode.api import get_licenses

    candidates = [p for p in sorted(dist_info.rglob("*")) if p.is_file()
                  and (p.parent.name == "licenses" or p.name.upper().startswith(("LICENSE", "COPYING")))]
    found = {p: get_licenses(str(p)).get("detected_license_expression_spdx") for p in candidates}
    found = {p: expression for p, expression in found.items() if expression}
    return " AND ".join(sorted(set(found.values()))) or None, tuple(map(str, found))


def read_python_dependency(dist_info: Path) -> Dependency:
    """Try the PEP 639 License-Expression first (ScanCode 32 ignores it), then the older
    metadata fields, then the bundled license files."""
    metadata_path = dist_info / "METADATA"
    metadata = email.message_from_string(metadata_path.read_text(errors="replace"))
    name, version = metadata.get("Name", dist_info.name), metadata.get("Version", "?")
    evidence = (str(metadata_path),)

    if expression := metadata.get("License-Expression"):
        return Dependency("python", name, version, expression, "License-Expression", evidence=evidence)
    if expression := _scancode_declared_license(metadata_path):
        return Dependency("python", name, version, expression, "License/classifiers", evidence=evidence)
    expression, files = _bundled_license(dist_info)
    if expression:
        return Dependency("python", name, version, expression, "bundled license file", evidence=files)
    return Dependency("python", name, version, None, "none found", evidence=evidence)


def _sbom_components(items: list | None) -> Iterator[dict]:
    for component in items or []:
        yield component
        yield from _sbom_components(component.get("components"))


def _sbom_license(component: dict) -> str | None:
    declared = []
    for entry in component.get("licenses") or []:
        if entry.get("expression"):
            declared.append(entry["expression"])
        elif isinstance(entry.get("license"), dict):
            declared.append(entry["license"].get("id") or entry["license"].get("name"))
    unique = [d for d in dict.fromkeys(declared) if d]
    if len(unique) <= 1:
        return unique[0] if unique else None
    return " AND ".join(f"({d})" if " " in d else d for d in unique)


def _purl_type(component: dict) -> str:
    purl = component.get("purl") or ""
    return purl.removeprefix("pkg:").split("/", 1)[0] if purl.startswith("pkg:") else "bundled"


def bundled_dependencies(dist_info: Path, parent: Dependency) -> Iterator[Dependency]:
    """Third-party code compiled into a wheel, from the CycloneDX SBOMs in dist-info/sboms/."""
    for sbom in sorted(dist_info.glob("sboms/*.json")):
        try:
            data = json.loads(sbom.read_text())
        except (OSError, ValueError):
            continue
        for component in _sbom_components(data.get("components") if isinstance(data, dict) else None):
            if normalize_name(component.get("name") or "") == normalize_name(parent.name):
                continue
            expression = _sbom_license(component)
            yield Dependency(_purl_type(component), component.get("name") or "?",
                             component.get("version") or "?", expression,
                             "SBOM" if expression else "none found",
                             evidence=(str(sbom),), bundled_in=parent.id)


def python_dist_infos(env_dir: Path) -> list[Path]:
    site_packages = [*env_dir.glob("lib/python*/site-packages"), *env_dir.glob("Lib/site-packages")]
    return [metadata.parent for directory in sorted(site_packages)
            for metadata in sorted(directory.glob("*.dist-info/METADATA"))]


def python_package_dependencies(dist_info: Path) -> list[Dependency]:
    """An installed package and the components bundled inside it."""
    dependency = read_python_dependency(dist_info)
    return [dependency, *bundled_dependencies(dist_info, dependency)]


def _npm_license(package: dict) -> str | None:
    declared = package.get("license") or package.get("licenses")
    if isinstance(declared, dict):
        declared = declared.get("type")
    if isinstance(declared, list):
        types = [item.get("type") if isinstance(item, dict) else item for item in declared]
        declared = " OR ".join(f"({t})" for t in types if t)
    return declared or None


def _package_dirs(node_modules: Path) -> Iterator[Path]:
    """Package directories, including scoped (@scope/name) and nested node_modules."""
    for entry in sorted(node_modules.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        packages = sorted(entry.iterdir()) if entry.name.startswith("@") else [entry]
        for package in packages:
            if (package / "package.json").is_file():
                yield package
            if (package / "node_modules").is_dir():
                yield from _package_dirs(package / "node_modules")


def read_npm_dependency(package_dir: Path) -> Dependency | None:
    package_json = package_dir / "package.json"
    try:
        package = json.loads(package_json.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not package.get("name"):
        return None
    expression = _npm_license(package)
    return Dependency("npm", package["name"], package.get("version", "?"), expression,
                      "package.json" if expression else "none found",
                      evidence=(str(package_json),))


def _unique(dependencies: Iterable[Dependency]) -> Iterator[Dependency]:
    """Drop repeats of the same package in the same project, e.g. nested node_modules copies."""
    seen = set()
    for dep in dependencies:
        key = (dep.project, dep.ecosystem, dep.name, dep.version, dep.bundled_in)
        if key not in seen:
            seen.add(key)
            yield dep


@dataclass(frozen=True)
class Environment:
    """A directory with installed packages: a Python virtualenv or a node_modules tree."""

    kind: str
    path: Path
    project: Path


@dataclass(frozen=True)
class Workspace:
    """The environments and project directories (with a manifest) under a scan target."""

    root: Path
    environments: tuple[Environment, ...]
    projects: tuple[Path, ...]

    def label(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix() if path.is_relative_to(self.root) else str(path)


def _is_python_env(directory: Path) -> bool:
    return directory.name in PYTHON_ENV_NAMES or (directory / "pyvenv.cfg").is_file()


def _has_manifest(directory: Path) -> bool:
    return any((directory / name).is_file() for name in MANIFESTS)


def _owning_project(directory: Path, root: Path) -> Path:
    """The nearest directory, from `directory` up to `root`, with a project manifest."""
    for candidate in (directory, *directory.parents):
        if _has_manifest(candidate):
            return candidate
        if candidate == root:
            break
    return directory


def discover_workspace(root: Path) -> Workspace:
    """Walk `root` once, collecting environments at any depth without descending into them."""
    environments, projects = [], []
    for current, dirs, _ in os.walk(root):
        here = Path(current)
        if _has_manifest(here):
            projects.append(here)
        descend = []
        for name in sorted(dirs):
            path = here / name
            if name in SKIP_DIRS:
                continue
            if name == "node_modules":
                environments.append(Environment("npm", path, _owning_project(here, root)))
            elif _is_python_env(path):
                environments.append(Environment("python", path, _owning_project(here, root)))
            else:
                descend.append(name)
        dirs[:] = descend
    return Workspace(root, tuple(environments), tuple(projects))


def _attribute(deps: Iterable[Dependency], env: Environment, workspace: Workspace,
               manifests: dict[Path, ProjectManifest], own_names: frozenset[str]) -> Iterator[Dependency]:
    """Assign each dependency to the environment's project and drop the workspace's own packages."""
    project = workspace.label(env.project)
    direct_names = manifests[env.project].direct_dependencies
    for dep in deps:
        if dep.bundled_in:
            yield replace(dep, project=project)
        elif normalize_name(dep.name) not in own_names:
            yield replace(dep, project=project, direct=normalize_name(dep.name) in direct_names)


def _untracked(items: list, label: str) -> Iterable:
    return items


def collect_dependencies(workspace: Workspace, track: Track = _untracked) -> list[Dependency]:
    """Dependencies installed in every environment of the workspace.

    `track(items, label)` wraps each list of packages before it is read, for example to show
    a progress bar.
    """
    manifests = {path: read_manifest(path)
                 for path in {env.project for env in workspace.environments} | set(workspace.projects)}
    own_names = frozenset(name for manifest in manifests.values() for name in manifest.names)
    python_packages = [(env, dist_info) for env in workspace.environments if env.kind == "python"
                       for dist_info in python_dist_infos(env.path)]
    npm_packages = [(env, package_dir) for env in workspace.environments if env.kind == "npm"
                    for package_dir in _package_dirs(env.path)]

    def read(env: Environment, deps: Iterable[Dependency]) -> Iterator[Dependency]:
        return _attribute(deps, env, workspace, manifests, own_names)

    found = [
        *(dep for env, dist_info in track(python_packages, "Python packages")
          for dep in read(env, python_package_dependencies(dist_info))),
        *(dep for env, package_dir in track(npm_packages, "npm packages")
          for dep in read(env, filter(None, [read_npm_dependency(package_dir)]))),
    ]
    return list(_unique(found))
