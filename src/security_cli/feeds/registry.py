"""Feed source registry for mapping source names to classes."""

from __future__ import annotations

from typing import Dict, Type, TYPE_CHECKING

if TYPE_CHECKING:
    from security_cli.feeds.base import FeedSource


class FeedRegistry:
    """Registry mapping source names to feed source classes."""

    _registry: Dict[str, Type[FeedSource]] = {}

    @classmethod
    def register(cls, name: str, source_class: Type[FeedSource]) -> None:
        cls._registry[name] = source_class

    @classmethod
    def get(cls, name: str) -> Type[FeedSource] | None:
        return cls._registry.get(name)

    @classmethod
    def get_all(cls) -> Dict[str, Type[FeedSource]]:
        return cls._registry.copy()

    @classmethod
    def list_names(cls) -> list[str]:
        return sorted(cls._registry.keys())


def register_feed(name: str):
    """Decorator to register a feed source class."""

    def decorator(source_class: Type[FeedSource]):
        FeedRegistry.register(name, source_class)
        return source_class

    return decorator
