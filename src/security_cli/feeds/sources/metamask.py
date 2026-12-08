import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("metamask")
class Metamask(OpenSourceFeedSource):
    """MetaMask eth-phishing-detect — known crypto phishing domains."""

    def __init__(self) -> None:
        super().__init__(
            name="metamask",
            description="MetaMask eth-phishing-detect",
            supported_types=[ObservableType.DOMAIN],
            repo_name="MetaMask/eth-phishing-detect",
            path="src/config.json",
            branch="main",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        content = response.json()
        for item in content.get("blacklist", []):
            try:
                indicators.append(
                    Indicator(value=item, type=ObservableType.DOMAIN, source_name=self.name, score=100)
                )
            except Exception:
                continue
        return indicators
