"""Contract tests covering every scope/registry/version admission rule."""

from __future__ import annotations

import pytest

from npmscope import PackageError, batch_check, check_scope, check_version, parse_package, resolve

BOUND = "https://registry.acme.example"
PUBLIC = "https://registry.npmjs.org"


def _policy(**overrides):
    policy = {
        "scopes": {"acme": {"registry": BOUND, "private": True}},
        "default_registry": PUBLIC,
        "public_registry": PUBLIC,
        "require_scope": False,
        "version": "latest",
        "registry_token": "secret-token-123",
    }
    policy.update(overrides)
    return policy


# --- parsing ---------------------------------------------------------------

def test_last_at_is_the_version_separator():
    parsed = parse_package("@acme/api@1.2.3")
    assert parsed["scope"] == "acme"
    assert parsed["name"] == "api"
    assert parsed["version"] == "1.2.3"
    assert parsed["path"] == "@acme/api"


def test_scope_is_lowercased_but_name_keeps_case():
    parsed = parse_package("@AcMe/MyPkg@4.5.6")
    assert parsed["scope"] == "acme"
    assert parsed["name"] == "MyPkg"
    assert parsed["path"] == "@acme/MyPkg"


def test_unscoped_path_is_the_bare_name():
    parsed = parse_package("left-pad@1.0.0")
    assert parsed["scope"] is None
    assert parsed["path"] == "left-pad"


def test_name_length_and_character_rules():
    assert parse_package("a" * 214)["name"] == "a" * 214
    with pytest.raises(PackageError):
        parse_package("a" * 215)
    with pytest.raises(PackageError):
        parse_package("no spaces")
    with pytest.raises(PackageError):
        parse_package("@acme/")
    with pytest.raises(PackageError):
        parse_package("@acme//api")
    with pytest.raises(PackageError):
        parse_package("@-acme/api")
    with pytest.raises(PackageError):
        parse_package("@acme/.api")
    with pytest.raises(PackageError):
        parse_package("@acme")
    with pytest.raises(PackageError):
        parse_package("@acme/api@")


# --- scope and registry admission ------------------------------------------

def test_scoped_package_uses_its_own_bound_registry():
    result = resolve("@acme/api", _policy())
    assert result["ok"] is True
    assert result["registry"] == BOUND
    assert result["tarball"] == f"{BOUND}/@acme/api/-/api-latest.tgz"


def test_scope_whitelist_keys_are_case_insensitive():
    checked = check_scope("@ACME/api", _policy())
    assert checked["ok"] is True
    assert checked["scope"] == "acme"
    assert checked["registry"] == BOUND


def test_unlisted_scope_is_rejected():
    result = resolve("@evil/api", _policy())
    assert result == {
        "ok": False,
        "reason": "scope-not-allowed",
        "scope": "evil",
        "registry": None,
        "tarball": None,
    }


def test_scope_entry_without_binding_is_rejected():
    policy = _policy(scopes={"acme": {"private": True}})
    assert check_scope("@acme/api", policy)["reason"] == "registry-unbound"


def test_scope_entry_with_non_https_or_credential_binding_is_rejected():
    for bad in ("http://registry.acme.example", "https://user:pw@registry.acme.example"):
        policy = _policy(scopes={"acme": {"registry": bad}})
        assert check_scope("@acme/api", policy)["reason"] == "registry-unbound"


def test_unscoped_name_requires_scope_when_policy_asks():
    result = resolve("left-pad", _policy(require_scope=True))
    assert result["reason"] == "scope-required"


def test_unscoped_name_falls_back_to_default_registry():
    result = resolve("left-pad", _policy())
    assert result["ok"] is True
    assert result["registry"] == PUBLIC


def test_unscoped_name_without_default_registry_is_unbound():
    policy = _policy()
    del policy["default_registry"]
    assert check_scope("left-pad", policy)["reason"] == "registry-unbound"


def test_private_scope_on_same_origin_public_registry_is_rejected():
    policy = _policy(
        scopes={"acme": {"registry": "https://registry.npmjs.org", "private": True}}
    )
    assert check_scope("@acme/api", policy)["reason"] == "private-scope-on-public-registry"


def test_private_scope_same_origin_different_port_is_allowed():
    policy = _policy(
        public_registry="https://registry.npmjs.org",
        scopes={"acme": {"registry": "https://registry.npmjs.org:8443", "private": True}},
    )
    assert check_scope("@acme/api", policy)["ok"] is True


def test_private_scope_subpath_on_public_origin_is_still_rejected():
    policy = _policy(
        scopes={
            "acme": {"registry": "https://registry.npmjs.org/private", "private": True}
        }
    )
    assert check_scope("@acme/api", policy)["reason"] == "private-scope-on-public-registry"


def test_tarball_base_may_be_a_same_origin_subpath():
    policy = _policy(tarball_base="https://registry.acme.example/cache")
    result = resolve("@acme/api@2.0.0", policy)
    assert result["ok"] is True
    assert result["tarball"] == (
        "https://registry.acme.example/cache/@acme/api/-/api-2.0.0.tgz"
    )


def test_tarball_base_cross_origin_credential_or_http_is_untrusted():
    for bad in (
        "https://evil.example/cache",
        "https://user:pw@registry.acme.example",
        "http://registry.acme.example",
    ):
        result = resolve("@acme/api", _policy(tarball_base=bad))
        assert result["reason"] == "tarball-untrusted"
        assert result["tarball"] is None


def test_version_fallback_chain_spec_then_policy_then_latest():
    assert resolve("@acme/api@9.9.9", _policy())["tarball"].endswith("api-9.9.9.tgz")
    assert resolve("@acme/api", _policy(version="7.7.7"))["tarball"].endswith(
        "api-7.7.7.tgz"
    )
    policy = _policy()
    del policy["version"]
    assert resolve("@acme/api", policy)["tarball"].endswith("api-latest.tgz")


def test_failure_conclusions_never_echo_credentials():
    result = resolve("@acme/api", _policy(tarball_base="https://evil.example/x"))
    rendered = repr(result)
    assert "secret-token-123" not in rendered
    assert "user:pw" not in repr(resolve(
        "@acme/api", _policy(tarball_base="https://user:pw@registry.acme.example")
    ))


# --- version policy --------------------------------------------------------

def test_exact_three_segment_versions_are_accepted():
    assert check_version("1.2.3") == {"ok": True, "reason": "ok", "kind": "exact"}
    assert check_version("1.2.3-rc.1+build.4")["kind"] == "exact"


def test_bare_tag_identifiers_are_accepted():
    assert check_version("latest") == {"ok": True, "reason": "ok", "kind": "tag"}
    assert check_version("beta-2")["kind"] == "tag"


@pytest.mark.parametrize("broad", ["*", "x", "X", "1.x", "1.*", "1.2.x", ">1.0.0", ">=1.0.0"])
def test_ranges_without_upper_bound_are_too_broad(broad):
    assert check_version(broad) == {
        "ok": False,
        "reason": "version-too-broad",
        "kind": "range",
    }


@pytest.mark.parametrize("bounded", ["^1.2.3", "~1.2.3", "<=2.0.0", "<2.0.0", "=1.2.3", ">=1.0.0 <2.0.0"])
def test_bounded_ranges_are_accepted(bounded):
    assert check_version(bounded) == {"ok": True, "reason": "ok", "kind": "range"}


@pytest.mark.parametrize(
    "spec",
    [
        "git+ssh://git.example.com/repo.git",
        "git://github.com/acme/api",
        "github:acme/api",
        "gitlab:acme/api",
        "bitbucket:acme/api",
        "https://example.com/acme/api.git",
    ],
)
def test_git_dependencies_are_rejected(spec):
    assert check_version(spec) == {
        "ok": False,
        "reason": "git-dependency",
        "kind": "git",
    }


@pytest.mark.parametrize("spec", ["file:../local-pkg", "link:../local-pkg", "./pkg", "../pkg", "/tmp/pkg", "~/pkg"])
def test_local_dependencies_are_rejected(spec):
    assert check_version(spec) == {
        "ok": False,
        "reason": "file-dependency",
        "kind": "file",
    }


def test_direct_url_tarballs_are_rejected():
    assert check_version("https://example.com/pkg.tgz") == {
        "ok": False,
        "reason": "url-dependency",
        "kind": "url",
    }
    assert check_version("http://example.com/pkg.tgz")["reason"] == "url-dependency"


def test_npm_alias_must_be_name_at_version():
    assert check_version("npm:@acme/api@1.2.3") == {
        "ok": True,
        "reason": "ok",
        "kind": "alias",
    }
    assert check_version("npm:pkg@^1.2.3")["ok"] is True


def test_npm_alias_inner_too_broad_uses_inner_reason():
    assert check_version("npm:pkg@*") == {
        "ok": False,
        "reason": "version-too-broad",
        "kind": "alias",
    }
    assert check_version("npm:pkg@github:acme/api") == {
        "ok": False,
        "reason": "git-dependency",
        "kind": "alias",
    }


def test_nested_or_incomplete_aliases_are_invalid():
    for bad in ("npm:npm:pkg@1.2.3", "npm:pkg", "npm:", "npm:@acme/api", "npm:pkg@"):
        assert check_version(bad) == {
            "ok": False,
            "reason": "alias-invalid",
            "kind": "alias",
        }


def test_empty_and_garbage_specs_have_distinct_reasons():
    assert check_version("   ") == {"ok": False, "reason": "invalid-spec", "kind": None}
    assert check_version("1.2")["reason"] == "version-too-broad"
    assert check_version("!!nope")["reason"] == "version-invalid"


# --- batch invariants ------------------------------------------------------

def test_batch_items_never_share_policy_state():
    strict = _policy(require_scope=True)
    loose = _policy()
    items = [
        {"name": "@acme/api", "version": "^1.2.3", "policy": loose},
        {"name": "left-pad", "version": "^1.3.0", "policy": strict},
        {"name": "@acme/other", "version": "1.0.0", "policy": loose},
    ]
    results = batch_check(items)
    assert results[0]["ok"] is True
    assert results[1] == {
        "ok": False,
        "reason": "scope-required",
        "registry": None,
        "tarball": None,
    }
    assert results[2]["ok"] is True
    assert results[2]["registry"] == BOUND


def test_batch_is_deterministic_and_leaks_no_tokens():
    items = [
        {"name": "@evil/api", "version": "1.0.0", "policy": _policy()},
        {"name": "@acme/api", "version": "*", "policy": _policy()},
    ]
    first = batch_check(items)
    second = batch_check(items)
    assert first == second
    assert [r["reason"] for r in first] == ["scope-not-allowed", "version-too-broad"]
    assert "secret-token-123" not in repr(first)


def test_batch_without_policy_still_admits_nothing_illegitimately():
    results = batch_check([{"name": "@acme/api", "version": "1.0.0"}])
    assert results[0]["reason"] == "scope-not-allowed"
