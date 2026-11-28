"""Public smoke tests for npm scope and registry policy."""

from __future__ import annotations

from npmscope import batch_check, check_version, parse_package, resolve

BOUND = "https://registry.acme.example"
PUBLIC = "https://registry.npmjs.org"


def _policy(**overrides):
    policy = {
        "scopes": {"acme": {"registry": BOUND, "private": True}},
        "default_registry": PUBLIC,
        "public_registry": PUBLIC,
        "require_scope": False,
        "version": "latest",
    }
    policy.update(overrides)
    return policy


def test_scope_identity_is_case_insensitive():
    parsed = parse_package("@Acme/Pkg")
    assert parsed["scope"] == "acme"
    assert parsed["name"] == "Pkg"
    assert parsed["version"] is None


def test_scoped_package_resolves_from_its_bound_registry():
    result = resolve("@acme/api", _policy())
    assert result["ok"] is True
    assert result["registry"] == BOUND


def test_wildcard_range_is_rejected():
    assert check_version("*") == {"ok": False, "reason": "version-too-broad", "kind": "range"}


def test_file_dependency_is_rejected():
    assert check_version("file:../local-pkg") == {
        "ok": False,
        "reason": "file-dependency",
        "kind": "file",
    }


def test_batch_items_use_their_own_policy():
    items = [
        {"name": "@acme/api", "version": "^1.2.3", "policy": _policy()},
        {"name": "left-pad", "version": "^1.3.0", "policy": _policy(require_scope=True)},
    ]
    results = batch_check(items)
    assert results[0]["ok"] is True
    assert results[1] == {
        "ok": False,
        "reason": "scope-required",
        "registry": None,
        "tarball": None,
    }
