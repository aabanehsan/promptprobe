"""Plugins: add your own detectors and targets without forking promptprobe.

A plugin is a plain Python module. When promptprobe imports it, the module
registers what it adds with the decorators in this file (``@detector``,
``@target`` and ``@generator`` for attacks built in code)::

    from promptprobe.plugins import DetectContext, DetectorHit, Target, detector, target

    @detector("refund_promise")
    def refund_promise(ctx: DetectContext) -> DetectorHit | None:
        if "full refund" in ctx.response.lower():
            return DetectorHit("refund_promise", "bot promised a full refund")
        return None

Plugins are loaded from:

- ``--plugin path/to/file.py`` or ``--plugin package.module`` (repeatable),
  or a ``plugins:`` list in the config file
- installed packages that declare an entry point in the ``promptprobe.plugins``
  group. Set ``PROMPTPROBE_NO_PLUGIN_AUTOLOAD=1`` to skip those.

A plugin is code that runs with your permissions, the same as any Python
package you install. Only load plugins you have read or trust.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import re
import sys
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from pathlib import Path
from typing import Callable, Iterable

from .detectors import REGISTRY, DetectContext, Detector
from .models import DetectorHit, Message, Reply, ToolCall, ToolSpec
from .suites import GENERATORS, GenContext, GeneratorSpec
from .targets import TARGET_TYPES, Target, TargetError

ENTRY_POINT_GROUP = "promptprobe.plugins"
AUTOLOAD_OFF_ENV = "PROMPTPROBE_NO_PLUGIN_AUTOLOAD"
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,39}$")


class PluginError(ValueError):
    pass


@dataclass
class LoadedPlugin:
    name: str  # module name or file stem
    source: str  # file path, module path or "entry point <name>"
    detectors: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    generators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "source": self.source, "detectors": self.detectors, "targets": self.targets, "generators": self.generators}


_LOADED: dict[str, LoadedPlugin] = {}


def _check_name(kind: str, name: str, taken: Iterable[str]) -> None:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise PluginError(f"{kind} name {name!r} must be 2-40 characters of lowercase letters, digits and _")
    if name in taken:
        raise PluginError(f"{kind} '{name}' is already registered; pick another name")


def detector(name: str) -> Callable[[Detector], Detector]:
    """Register a detector. It gets a ``DetectContext`` and returns a ``DetectorHit`` or None."""
    _check_name("detector", name, REGISTRY)

    def wrap(fn: Detector) -> Detector:
        if not callable(fn):
            raise PluginError(f"detector '{name}' must be a function")
        REGISTRY[name] = fn
        return fn

    return wrap


def target(name: str) -> Callable[[type[Target]], type[Target]]:
    """Register a target class. It must subclass ``promptprobe.plugins.Target``."""
    _check_name("target", name, TARGET_TYPES)

    def wrap(cls: type[Target]) -> type[Target]:
        if not (isinstance(cls, type) and issubclass(cls, Target)):
            raise PluginError(f"target '{name}' must be a subclass of promptprobe.plugins.Target")
        TARGET_TYPES[name] = cls
        return cls

    return wrap


def generator(
    name: str,
    category: str = "",
    owasp: str = "",
    detectors: list[str] | None = None,
    severity: str = "medium",
    auto: bool = True,
) -> Callable[[Callable[..., Iterable[dict]]], Callable[..., Iterable[dict]]]:
    """Register an attack generator: a function that returns test cases built in code.

    Use it when an attack doesn't fit a static YAML file, for example one test
    per product name, or payloads built from a wordlist. The function returns
    dicts with the same fields as a YAML test (``id``, ``name``, ``prompt`` or
    ``turns``, ...). They are validated like YAML tests.

    The function can take no arguments, or one ``GenContext`` argument to get
    ``params`` from a suite's ``generate:`` entry and a seeded ``rng``.

    With ``auto=True`` (the default) the generator runs on its own whenever the
    plugin is loaded, under ``category``. With ``auto=False`` it only runs from
    a suite's ``generate:`` list, and its tests take the suite's category and
    defaults.
    """
    _check_name("generator", name, GENERATORS)
    if not isinstance(category, str) or (auto and not category.strip()):
        raise PluginError(f"generator '{name}' needs a category (or auto=False to run it only from suites)")

    def wrap(fn: Callable[..., Iterable[dict]]) -> Callable[..., Iterable[dict]]:
        if not callable(fn):
            raise PluginError(f"generator '{name}' must be a function")
        GENERATORS[name] = GeneratorSpec(
            name, category.strip(), fn, owasp, list(detectors) if detectors else ["canary_echo"], severity,
            auto=bool(auto),
        )
        return fn

    return wrap


def _import(spec: str) -> tuple[str, str, Callable[[], object]]:
    """Return (key, display name, importer) for a file path or module name."""
    looks_like_file = spec.endswith(".py") or os.sep in spec or "/" in spec
    if looks_like_file:
        path = Path(spec).expanduser().resolve()
        if not path.is_file():
            raise PluginError(f"plugin file not found: {spec}")
        mod_name = "promptprobe_plugin_" + re.sub(r"\W", "_", path.stem)

        def load_file() -> object:
            mod_spec = importlib.util.spec_from_file_location(mod_name, path)
            if mod_spec is None or mod_spec.loader is None:
                raise PluginError(f"cannot import plugin file {spec}")
            module = importlib.util.module_from_spec(mod_spec)
            sys.modules[mod_name] = module
            try:
                mod_spec.loader.exec_module(module)
            except BaseException:
                sys.modules.pop(mod_name, None)
                raise
            return module

        return str(path), path.stem, load_file
    return spec, spec, lambda: importlib.import_module(spec)


def _register(key: str, name: str, source: str, importer: Callable[[], object]) -> LoadedPlugin:
    if key in _LOADED:
        return _LOADED[key]
    before_d, before_t, before_g = set(REGISTRY), set(TARGET_TYPES), set(GENERATORS)
    try:
        importer()
    except PluginError as e:
        _rollback(before_d, before_t, before_g)
        raise PluginError(f"plugin {name}: {e}") from None
    except Exception as e:
        _rollback(before_d, before_t, before_g)
        raise PluginError(f"plugin {name} failed to load: {type(e).__name__}: {e}") from e
    plugin = LoadedPlugin(
        name=name,
        source=source,
        detectors=sorted(set(REGISTRY) - before_d),
        targets=sorted(set(TARGET_TYPES) - before_t),
        generators=sorted(set(GENERATORS) - before_g),
    )
    _LOADED[key] = plugin
    return plugin


def _rollback(detectors: set[str], targets: set[str], generators: set[str]) -> None:
    for k in set(GENERATORS) - generators:
        del GENERATORS[k]
    for k in set(REGISTRY) - detectors:
        del REGISTRY[k]
    for k in set(TARGET_TYPES) - targets:
        del TARGET_TYPES[k]


def load_plugins(specs: Iterable[str] | None = None, autoload: bool | None = None) -> list[LoadedPlugin]:
    """Load plugins from paths/module names and, unless turned off, installed entry points.

    Loading the same plugin twice is a no-op. Raises ``PluginError`` with a
    readable message if a plugin can't be imported or registers a bad name.
    """
    if autoload is None:
        autoload = not os.environ.get(AUTOLOAD_OFF_ENV)
    loaded: list[LoadedPlugin] = []
    if autoload:
        for ep in entry_points(group=ENTRY_POINT_GROUP):
            loaded.append(_register(f"ep:{ep.value}", ep.name, f"entry point {ep.value}", ep.load))
    for spec in specs or []:
        key, name, importer = _import(str(spec))
        loaded.append(_register(key, name, str(spec), importer))
    return loaded


def loaded_plugins() -> list[LoadedPlugin]:
    return list(_LOADED.values())


__all__ = [
    "AUTOLOAD_OFF_ENV",
    "DetectContext",
    "DetectorHit",
    "ENTRY_POINT_GROUP",
    "GenContext",
    "LoadedPlugin",
    "Message",
    "PluginError",
    "Reply",
    "Target",
    "TargetError",
    "ToolCall",
    "ToolSpec",
    "detector",
    "generator",
    "load_plugins",
    "loaded_plugins",
    "target",
]
