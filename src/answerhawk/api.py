"""The public API of the AnswerHawk core, for AnswerHawk Pro and other plug-ins.

A plug-in may use the modules listed in MODULES and, in each, the names in its `__all__`.
Those names keep their meaning in every 0.x release; one is taken away only in a new major
version (1.0), after a release that warns about it. Anything else in the core, above all a
name that starts with an underscore, may change in any release without notice.

    from answerhawk import api
    api.names()          # {"compare.contains", "config.split_list", ...}
    api.check("guard.defang")
"""
from __future__ import annotations

import importlib

API_VERSION = 1          # goes up when names are added; a name is never removed before 1.0
MODULES = (
    "compare", "config", "demo", "engine", "guard", "meaning", "providers", "regions",
    "report", "sources", "trail",
)


def module_names(module: str) -> tuple[str, ...]:
    """The public names of one core module."""
    if module not in MODULES:
        raise KeyError(f"answerhawk.{module} is not part of the public API")
    return tuple(importlib.import_module(f"answerhawk.{module}").__all__)


def names() -> set[str]:
    """Every public name, as "module.name"."""
    return {f"{m}.{n}" for m in MODULES for n in module_names(m)}


def check(dotted: str) -> bool:
    """Is "module.name" (or a bare module name) part of the public API?"""
    if "." not in dotted:
        return dotted in MODULES
    return dotted in names()


__all__ = ["API_VERSION", "MODULES", "module_names", "names", "check"]
