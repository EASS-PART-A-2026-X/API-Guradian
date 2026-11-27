"""Read bounded dependency declarations without resolving or installing packages."""

import hashlib
import json
import re
import tomllib
from pathlib import PurePosixPath

from pydantic import BaseModel, Field

MANIFESTS = {
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
}


def is_manifest(path):
    name = PurePosixPath(path).name
    return (
        name in MANIFESTS
        or bool(re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)", name))
        or name in {"yarn.lock", "pnpm-lock.yaml", "Pipfile"}
    )


class DependencyLocation(BaseModel):
    file: str
    line: int


class Dependency(BaseModel):
    id: str
    name: str
    ecosystem: str
    version: str | None
    declaration: str
    locations: list[DependencyLocation]


class DependencyInventory(BaseModel):
    packages: list[Dependency] = Field(default_factory=list)
    manifests: list[str] = Field(default_factory=list)
    notices: list[str] = Field(default_factory=list)


class Advisory(BaseModel):
    id: str
    package_id: str
    aliases: list[str] = Field(default_factory=list)
    summary: str
    severity: str = "unknown"
    fixed_versions: list[str] = Field(default_factory=list)
    modified: str | None = None
    details_available: bool = False


class DependencyScan(BaseModel):
    source_sha256: str
    checked_at: str
    status: str
    queried_packages: int
    unresolved_packages: int
    advisories: list[Advisory] = Field(default_factory=list)
    notices: list[str] = Field(default_factory=list)


def normalize(name, ecosystem):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()


def inventory(files):
    result = DependencyInventory(manifests=sorted(files))
    packages = {}

    def add(name, version, declaration, file, needle, start=0):
        ecosystem = (
            "npm"
            if PurePosixPath(file).name.endswith(".json")
            and PurePosixPath(file).name != "Pipfile.lock"
            else "PyPI"
        )
        valid = (
            r"(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]*"
            if ecosystem == "npm"
            else r"[a-zA-Z0-9][a-zA-Z0-9._-]*"
        )
        if (
            not isinstance(name, str)
            or len(name) > 214
            or not re.fullmatch(valid, name, re.IGNORECASE)
        ):
            result.notices.append(
                f"Unsupported package name in {file}; it will not be sent to OSV."
            )
            return
        name = normalize(name, ecosystem)
        # Send only bounded exact versions; URLs, credentials and ranges never go out.
        version = (
            version
            if isinstance(version, str)
            and re.fullmatch(r"[0-9][a-zA-Z0-9.!+_-]*(?:\.[a-zA-Z0-9!+_-]+)*", version)
            and len(version) <= 100
            else None
        )
        if (
            ecosystem == "npm"
            and version
            and not re.fullmatch(
                r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?",
                version,
            )
        ):
            version = None
        declaration = (
            declaration[:180]
            if version
            else "Unresolved version or unsupported source; supply an exact lockfile version."
        )
        key = (ecosystem, name, version)
        if key not in packages:
            if len(packages) >= 500:
                if (
                    "Inventory limited to 500 package declarations."
                    not in result.notices
                ):
                    result.notices.append(
                        "Inventory limited to 500 package declarations."
                    )
                return
            packages[key] = Dependency(
                id=hashlib.sha256(repr(key).encode()).hexdigest()[:20],
                name=name,
                ecosystem=ecosystem,
                version=version,
                declaration=declaration,
                locations=[],
            )
        # Never invent a location: callers provide a literal needle from this manifest.
        offset = files[file].find(needle, start) if needle else -1
        if offset < 0:
            result.notices.append(
                f"Declaration location could not be resolved for {name} in {file}; no line is claimed."
            )
            return
        line = files[file][:offset].count("\n") + 1
        location = DependencyLocation(file=file, line=line)
        if location not in packages[key].locations:
            packages[key].locations.append(location)

    for file, content in sorted(files.items()):
        name = PurePosixPath(file).name
        try:
            if name.startswith("requirements"):
                offset = 0
                for line_number, raw_line in enumerate(
                    content.splitlines(keepends=True)
                ):
                    line = raw_line.rstrip("\r\n")
                    line_offset = offset
                    offset += len(raw_line)
                    text = line.strip()
                    if not text or text.startswith("#"):
                        continue
                    # Included files are read only if independently present in this ZIP.
                    if text.startswith(("-", "http:", "https:", "git+")):
                        result.notices.append(
                            f"Include, option or remote dependency not followed at {file}:{line_number + 1}."
                        )
                        continue
                    match = re.match(r"([A-Za-z0-9][\w.-]*)(?:\[[^]]+\])?\s*(.*)", text)
                    if match:
                        spec = (
                            match[2]
                            .split(";", 1)[0]
                            .split(" #", 1)[0]
                            .split(" --hash", 1)[0]
                            .strip()
                        )
                        exact = re.fullmatch(r"==\s*([^\s,*]+)", spec)
                        add(
                            match[1],
                            exact[1] if exact else None,
                            spec,
                            file,
                            line,
                            line_offset,
                        )
                    else:
                        result.notices.append(
                            f"Unsupported dependency declaration at {file}:{line_number + 1}."
                        )
            elif name in {"uv.lock", "poetry.lock", "pyproject.toml"}:
                parsed = tomllib.loads(content)
                if name.endswith(".lock"):
                    cursor = 0
                    for item in parsed.get("package", []):
                        package_name = item.get("name", "")
                        needle_match = re.search(
                            r"(?m)^name\s*=\s*['\"]"
                            + re.escape(package_name)
                            + r"['\"]",
                            content[cursor:],
                        )
                        start = cursor + needle_match.start() if needle_match else 0
                        source = item.get("source", {})
                        registry = (
                            source.get("registry", "")
                            if isinstance(source, dict)
                            else ""
                        )
                        registry_ok = not source or registry in {
                            "https://pypi.org/simple",
                            "https://pypi.org/simple/",
                        }
                        if (
                            name == "poetry.lock"
                            and isinstance(source, dict)
                            and source
                        ):
                            registry_ok = (
                                source.get("url", "").rstrip("/")
                                == "https://pypi.org/simple"
                            )
                        add(
                            package_name,
                            item.get("version") if registry_ok else None,
                            str(item.get("version", "")),
                            file,
                            (content[start : content.find("\n", start)] or package_name)
                            if needle_match
                            else None,
                            start,
                        )
                        cursor = start + 1
                else:
                    declarations = list(
                        parsed.get("project", {}).get("dependencies", [])
                    )
                    for group in (
                        parsed.get("project", {})
                        .get("optional-dependencies", {})
                        .values()
                    ):
                        declarations.extend(group)
                    for group in parsed.get("dependency-groups", {}).values():
                        declarations.extend(v for v in group if isinstance(v, str))
                    for declaration in declarations:
                        match = re.match(
                            r"([A-Za-z0-9][\w.-]*)(?:\[[^]]+\])?\s*(.*)", declaration
                        )
                        if match:
                            exact = re.fullmatch(
                                r"==\s*([^\s,*;]+)(?:\s*;.*)?", match[2]
                            )
                            add(
                                match[1],
                                exact[1] if exact else None,
                                match[2],
                                file,
                                declaration,
                            )
                    if parsed.get("tool", {}).get("poetry", {}).get("dependencies"):
                        result.notices.append(
                            f"Poetry pyproject declarations need a poetry.lock file for exact versions: {file}."
                        )
            elif name in {
                "package-lock.json",
                "npm-shrinkwrap.json",
                "package.json",
                "Pipfile.lock",
            }:
                parsed = json.loads(content)
                if name == "Pipfile.lock":
                    for group in ("default", "develop"):
                        for package_name, item in parsed.get(group, {}).items():
                            version = item.get("version", "")
                            add(
                                package_name,
                                version[2:]
                                if version.startswith("==")
                                and not any(
                                    k in item for k in ("git", "path", "file", "index")
                                )
                                else None,
                                version,
                                file,
                                json.dumps(package_name),
                            )
                elif name == "package.json":
                    for group in (
                        "dependencies",
                        "devDependencies",
                        "optionalDependencies",
                    ):
                        for package_name, spec in parsed.get(group, {}).items():
                            add(
                                package_name,
                                spec,
                                str(spec),
                                file,
                                json.dumps(package_name),
                            )
                elif isinstance(parsed.get("packages"), dict):
                    for path, item in parsed["packages"].items():
                        if not path or "node_modules/" not in path:
                            continue
                        package_name = path.rsplit("node_modules/", 1)[1]
                        resolved = item.get("resolved", "")
                        registry_ok = not item.get("link") and (
                            not resolved
                            or resolved.startswith("https://registry.npmjs.org/")
                        )
                        add(
                            package_name,
                            item.get("version") if registry_ok else None,
                            str(item.get("version", "")),
                            file,
                            json.dumps(path),
                        )
                else:
                    result.notices.append(
                        f"Unsupported npm lockfile format in {file}; use lockfileVersion 2 or 3."
                    )
            else:
                result.notices.append(
                    f"Manifest retained but format not yet parsed: {file}."
                )
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            result.notices.append(
                f"Manifest could not be fully parsed: {file}. Review it manually."
            )
    result.packages = sorted(
        packages.values(), key=lambda p: (p.ecosystem, p.name, p.version or "")
    )
    result.notices = list(dict.fromkeys(result.notices))[:100]
    result.notices.append(
        "Declared versions only; environment markers and platform/dev groups are not resolved. Registry origins are not independently verified; dependency reachability is not assessed."
    )
    return result
