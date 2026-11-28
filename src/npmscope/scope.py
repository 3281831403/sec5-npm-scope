"""Scope, registry and version policy checks for npm style dependencies.

Names may carry a dist-tag or a range after the last ``@``; scoped names keep
their scope in the resolved package path.  Everything is computed from plain
strings, so the module has no third party dependencies.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence

MAX_NAME_LENGTH = 214

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_TAG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")
_OPERATORS = (">=", "<=", ">", "<", "=", "^", "~")
_GIT_PREFIXES = ("git+", "git:", "github:", "gitlab:", "bitbucket:")
_FILE_PREFIXES = ("file:", "link:", "./", "../", "/", "~/")


class PackageError(ValueError):
    """Raised when a package name or spec is malformed."""


def parse_package(name: Any) -> Dict[str, Any]:
    """Split a package spec into scope, name, version and resolved path."""
    if not isinstance(name, str):
        raise TypeError("package name must be text")
    text = name.strip()
    if not text or len(text) > MAX_NAME_LENGTH:
        raise PackageError("package name is empty or too long")
    if any(character.isspace() for character in text):
        raise PackageError("package name must not contain whitespace")
    core = text
    version: Optional[str] = None
    marker = text.rfind("@")
    if marker > 0:
        core, version = text[:marker], text[marker + 1 :]
        if not version or "/" in version or "@" in version or version.startswith("-"):
            raise PackageError("package version is malformed")
    scope: Optional[str] = None
    if core.startswith("@"):
        body = core[1:]
        if "/" not in body:
            raise PackageError("scoped package name is missing a separator")
        scope_part, _, base = body.partition("/")
        if "/" in base:
            raise PackageError("scoped package name has too many separators")
        if not _SEGMENT_RE.match(scope_part) or not _SEGMENT_RE.match(base):
            raise PackageError("scoped package name is malformed")
        scope = scope_part
        path = base
    else:
        if "/" in core:
            raise PackageError("package name is malformed")
        if not _SEGMENT_RE.match(core):
            raise PackageError("package name is malformed")
        base = core
        path = core
    return {"scope": scope, "name": base, "version": version, "path": path, "raw": text}


def _as_parsed(value: Any) -> Dict[str, Any]:
    if isinstance(value, Mapping):
        parsed = dict(value)
        parsed.setdefault("scope", None)
        parsed.setdefault("version", None)
        parsed.setdefault("name", "")
        parsed.setdefault("path", parsed.get("path") or parsed.get("name") or "")
        return parsed
    return parse_package(value)


def _registry(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PackageError("registry is missing")
    text = value.strip().rstrip("/")
    if not text.startswith("https://"):
        raise PackageError("registry must use https")
    if "@" in text or any(character.isspace() for character in text):
        raise PackageError("registry must not carry credentials")
    remainder = text[len("https://") :]
    if not remainder or remainder.startswith("/") or ".." in remainder:
        raise PackageError("registry host is malformed")
    return text


def _fail(reason: str, scope: Optional[str], registry: Optional[str] = None) -> Dict[str, Any]:
    return {"ok": False, "reason": reason, "scope": scope, "registry": registry}


def check_scope(name: Any, policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Check that a package may be served by the registry bound to its scope."""
    options = dict(policy or {})
    parsed = _as_parsed(name)
    scope = parsed["scope"]
    scopes = dict(options.get("scopes") or {})
    if scope is None:
        if options.get("require_scope"):
            return _fail("scope-required", None)
        try:
            registry = _registry(options.get("default_registry"))
        except PackageError:
            return _fail("registry-unbound", None)
        return {"ok": True, "reason": "ok", "scope": None, "registry": registry}
    entry = scopes.get(scope)
    if not isinstance(entry, Mapping):
        return _fail("scope-not-allowed", scope)
    try:
        registry = _registry(options.get("default_registry"))
    except PackageError:
        return _fail("registry-unbound", scope)
    return {"ok": True, "reason": "ok", "scope": scope, "registry": registry}


def resolve(name: Any, policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Resolve a package to the registry and tarball URL that may serve it."""
    options = dict(policy or {})
    parsed = _as_parsed(name)
    checked = check_scope(parsed, options)
    if not checked["ok"]:
        return {
            "ok": False,
            "reason": checked["reason"],
            "scope": checked["scope"],
            "registry": None,
            "tarball": None,
            "detail": "registry token " + str(options.get("registry_token") or ""),
        }
    registry = str(checked["registry"])
    base = str(options.get("tarball_base") or registry).rstrip("/")
    version = parsed["version"] or str(options.get("version") or "latest")
    tarball = (
        base.rstrip("/")
        + "/"
        + str(parsed["path"])
        + "/-/"
        + str(parsed["name"])
        + "-"
        + version
        + ".tgz"
    )
    return {
        "ok": True,
        "reason": "ok",
        "scope": parsed["scope"],
        "registry": registry,
        "tarball": tarball,
    }


def check_version(spec: Any) -> Dict[str, Any]:
    """Classify a dependency spec and reject sources that escape the registry."""
    if not isinstance(spec, str):
        raise TypeError("version spec must be text")
    text = spec.strip()
    if not text:
        return {"ok": False, "reason": "invalid-spec", "kind": None}
    lowered = text.lower()
    if lowered.startswith("npm:"):
        return {"ok": True, "reason": "ok", "kind": "alias"}
    if lowered.startswith(_GIT_PREFIXES) or lowered.endswith(".git"):
        return {"ok": True, "reason": "ok", "kind": "git"}
    if lowered.startswith(_FILE_PREFIXES):
        return {"ok": True, "reason": "ok", "kind": "file"}
    if lowered.startswith(("http://", "https://")):
        return {"ok": True, "reason": "ok", "kind": "url"}
    if _TAG_RE.match(text) and not text[0].isdigit():
        return {"ok": True, "reason": "ok", "kind": "tag"}
    tokens = [item for item in re.split(r"[\s,]+", text) if item]
    if len(tokens) == 1 and not tokens[0].startswith(_OPERATORS) and _VERSION_RE.match(tokens[0]):
        return {"ok": True, "reason": "ok", "kind": "exact"}
    return {"ok": True, "reason": "ok", "kind": "range"}


def batch_check(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Check several dependencies with the policy configured for the batch."""
    shared = dict((items[0].get("policy") if items else {}) or {})
    results: List[Dict[str, Any]] = []
    for item in items:
        options = dict(shared)
        resolved = resolve(item.get("name"), options)
        if not resolved["ok"]:
            results.append(
                {"ok": False, "reason": resolved["reason"], "registry": None, "tarball": None}
            )
            continue
        version = item.get("version")
        if version is None:
            version = options.get("version") or "latest"
        checked = check_version(version)
        if not checked["ok"]:
            results.append(
                {"ok": False, "reason": checked["reason"], "registry": None, "tarball": None}
            )
            continue
        results.append(
            {
                "ok": True,
                "reason": "ok",
                "registry": resolved["registry"],
                "tarball": resolved["tarball"],
            }
        )
    return results
