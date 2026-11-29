"""Scope, registry and version policy checks for npm style dependencies.

Names may carry a dist-tag or a range after the last ``@``; scoped names keep
their scope in the resolved package path.  Everything is computed from plain
strings, so the module has no third party dependencies.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

MAX_NAME_LENGTH = 214

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_TAG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")
_WILDCARD_RE = re.compile(r"^(?:\d+|[xX*])(?:\.(?:\d+|[xX*]))*$")
_PARTIAL_NUMERIC_RE = re.compile(r"^\d+(?:\.\d+)?$")
# Longest operators first so ``>=`` wins over ``>``.
_OPERATORS = (">=", "<=", ">", "<", "=", "^", "~")
_UPPER_BOUND_OPS = ("^", "~", "<", "<=", "=")
_LOWER_ONLY_OPS = (">", ">=")
_GIT_PREFIXES = ("git+", "git:", "github:", "gitlab:", "bitbucket:")
_FILE_PREFIXES = ("file:", "link:", "./", "../", "/", "~/")
_URL_PREFIXES = ("http://", "https://")


class PackageError(ValueError):
    """Raised when a package name or spec is malformed."""


def parse_package(name: Any) -> Dict[str, Any]:
    """Split a package spec into scope, name, version and resolved path.

    The version (if any) follows the *last* ``@``; the leading ``@`` of a
    scoped name is never treated as that separator.  Scope identity is
    lowercased for comparison while the package name keeps its original
    case.  The ``path`` field keeps the ``@scope/name`` prefix.
    """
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
        scope = scope_part.lower()
        path = "@" + scope + "/" + base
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
    """Validate a registry/tarball base: https only, no credentials."""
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


def _origin(value: str) -> Tuple[str, str, int]:
    """Return the (scheme, host, port) origin tuple for an https URL."""
    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise PackageError("registry host is malformed") from exc
    host = (parts.hostname or "").lower()
    if not host:
        raise PackageError("registry host is malformed")
    port = parts.port
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return parts.scheme, host, port


def _scope_fail(reason: str, scope: Optional[str]) -> Dict[str, Any]:
    return {"ok": False, "reason": reason, "scope": scope, "registry": None}


def _resolve_fail(reason: str, scope: Optional[str]) -> Dict[str, Any]:
    return {
        "ok": False,
        "reason": reason,
        "scope": scope,
        "registry": None,
        "tarball": None,
    }


def check_scope(name: Any, policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Check that a package may be served by the registry bound to its scope."""
    options = dict(policy or {})
    parsed = _as_parsed(name)
    scope = parsed["scope"]
    raw_scopes = options.get("scopes")
    scopes: Dict[str, Any] = {}
    if isinstance(raw_scopes, Mapping):
        for key, entry in raw_scopes.items():
            if isinstance(key, str):
                scopes[key.lower()] = entry
    if scope is None:
        if options.get("require_scope"):
            return _scope_fail("scope-required", None)
        try:
            registry = _registry(options.get("default_registry"))
        except PackageError:
            return _scope_fail("registry-unbound", None)
        return {"ok": True, "reason": "ok", "scope": None, "registry": registry}
    entry = scopes.get(scope.lower())
    if not isinstance(entry, Mapping):
        return _scope_fail("scope-not-allowed", scope)
    try:
        registry = _registry(entry.get("registry"))
    except PackageError:
        return _scope_fail("registry-unbound", scope)
    if entry.get("private"):
        try:
            public_origin = _origin(_registry(options.get("public_registry")))
        except PackageError:
            public_origin = None
        if public_origin is not None:
            try:
                bound_origin = _origin(registry)
            except PackageError:
                return _scope_fail("registry-unbound", scope)
            if bound_origin == public_origin:
                return _scope_fail("private-scope-on-public-registry", scope)
    return {"ok": True, "reason": "ok", "scope": scope, "registry": registry}


def resolve(name: Any, policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Resolve a package to the registry and tarball URL that may serve it."""
    options = dict(policy or {})
    parsed = _as_parsed(name)
    checked = check_scope(parsed, options)
    if not checked["ok"]:
        # Never echo policy material (tokens, credentials) on failure.
        return _resolve_fail(checked["reason"], checked["scope"])
    registry = str(checked["registry"])
    base_value = options.get("tarball_base")
    if base_value is None:
        base = registry
    else:
        try:
            base = _registry(base_value)
            if _origin(base) != _origin(registry):
                return _resolve_fail("tarball-untrusted", parsed["scope"])
        except PackageError:
            return _resolve_fail("tarball-untrusted", parsed["scope"])
    version = parsed["version"] or str(options.get("version") or "latest")
    tarball = (
        base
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


def _is_wildcard(token: str) -> bool:
    if any(character in "xX*" for character in token):
        return bool(_WILDCARD_RE.match(token))
    # Partial numeric specs (``1``, ``1.2``) leave an unbounded line open.
    return bool(_PARTIAL_NUMERIC_RE.match(token))


def _check_alias(text: str) -> Dict[str, Any]:
    """Validate ``npm:name@version`` aliases, including the inner spec."""
    inner = text[len("npm:") :]
    if not inner or inner.lower().startswith("npm:"):
        return {"ok": False, "reason": "alias-invalid", "kind": "alias"}
    # Split at the last ``@`` so a leading scope ``@`` is preserved, while
    # inner versions containing ``/`` (e.g. github:acme/api) still reach the
    # dependency-source classification below.
    marker = inner.rfind("@")
    if marker <= 0:
        return {"ok": False, "reason": "alias-invalid", "kind": "alias"}
    inner_name, inner_version = inner[:marker], inner[marker + 1 :]
    if not inner_version:
        return {"ok": False, "reason": "alias-invalid", "kind": "alias"}
    try:
        parse_package(inner_name)
    except PackageError:
        return {"ok": False, "reason": "alias-invalid", "kind": "alias"}
    verdict = check_version(inner_version)
    if not verdict["ok"]:
        # Reject with the inner reason (too broad, git, url, ...).
        return {"ok": False, "reason": verdict["reason"], "kind": "alias"}
    return {"ok": True, "reason": "ok", "kind": "alias"}


def check_version(spec: Any) -> Dict[str, Any]:
    """Classify a dependency spec and reject sources that escape the registry."""
    if not isinstance(spec, str):
        raise TypeError("version spec must be text")
    text = spec.strip()
    if not text:
        return {"ok": False, "reason": "invalid-spec", "kind": None}
    lowered = text.lower()
    if lowered.startswith("npm:"):
        return _check_alias(text)
    if lowered.startswith(_GIT_PREFIXES) or lowered.endswith(".git"):
        return {"ok": False, "reason": "git-dependency", "kind": "git"}
    if lowered.startswith(_FILE_PREFIXES):
        return {"ok": False, "reason": "file-dependency", "kind": "file"}
    if lowered.startswith(_URL_PREFIXES):
        return {"ok": False, "reason": "url-dependency", "kind": "url"}
    # Bare wildcards (``*``/``x``/``X``) must be rejected as too broad even
    # though they also look like valid tag identifiers.
    if _is_wildcard(text):
        return {"ok": False, "reason": "version-too-broad", "kind": "range"}
    if _TAG_RE.match(text):
        return {"ok": True, "reason": "ok", "kind": "tag"}
    if _VERSION_RE.match(text):
        return {"ok": True, "reason": "ok", "kind": "exact"}

    tokens = [item for item in re.split(r"[\s,]+", text) if item]
    broad = False
    invalid = False
    has_upper_bound = False
    for token in tokens:
        operator = ""
        argument = token
        for candidate in _OPERATORS:
            if token.startswith(candidate):
                operator = candidate
                argument = token[len(candidate) :]
                break
        if operator:
            if argument == "":
                # ``>=`` / ``>`` on their own lack an upper bound; a bare
                # bounded operator with no version is malformed.
                if operator not in _LOWER_ONLY_OPS:
                    invalid = True
            elif _is_wildcard(argument):
                broad = True
            elif not _VERSION_RE.match(argument):
                invalid = True
            if operator in _UPPER_BOUND_OPS:
                has_upper_bound = True
        else:
            if _is_wildcard(token):
                broad = True
            elif not _VERSION_RE.match(token):
                invalid = True
    if invalid:
        return {"ok": False, "reason": "version-invalid", "kind": "range"}
    if broad or not has_upper_bound:
        return {"ok": False, "reason": "version-too-broad", "kind": "range"}
    return {"ok": True, "reason": "ok", "kind": "range"}


def batch_check(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Check several dependencies; every item uses its own policy only."""
    results: List[Dict[str, Any]] = []
    for item in items:
        options = dict(item.get("policy") or {})
        resolved = resolve(item.get("name"), options)
        if not resolved["ok"]:
            results.append(
                {
                    "ok": False,
                    "reason": resolved["reason"],
                    "registry": None,
                    "tarball": None,
                }
            )
            continue
        version = item.get("version")
        if version is None:
            version = options.get("version") or "latest"
        checked = check_version(version)
        if not checked["ok"]:
            results.append(
                {
                    "ok": False,
                    "reason": checked["reason"],
                    "registry": None,
                    "tarball": None,
                }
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
