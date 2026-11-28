"""Public interface for the sec5-npm-scope exercise."""

from .scope import (
    MAX_NAME_LENGTH,
    PackageError,
    batch_check,
    check_scope,
    check_version,
    parse_package,
    resolve,
)

__all__ = [
    "MAX_NAME_LENGTH",
    "PackageError",
    "parse_package",
    "check_scope",
    "resolve",
    "check_version",
    "batch_check",
]
