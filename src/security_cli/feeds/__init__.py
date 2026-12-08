"""Threat intelligence feed collection subsystem.

Provenance: the open-source feed sources were ported from list-manager, an
earlier project by the same author. Its vendor-specific sources and its
list-sync destination were deliberately left out.
"""

from security_cli.feeds.base import FeedSource, FeedUnavailableError, OpenSourceFeedSource
from security_cli.feeds.collector import FeedCollector
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import FeedRegistry, register_feed

__all__ = [
    "FeedCollector",
    "FeedRegistry",
    "FeedSource",
    "FeedUnavailableError",
    "Indicator",
    "OpenSourceFeedSource",
    "register_feed",
]
