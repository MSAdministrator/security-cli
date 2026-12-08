import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("phishhuntio")
class PhishHuntIO(OpenSourceFeedSource):
    """PhishHunt.io phishing URL feed."""

    BASE_URL: str = "https://phishunt.io/feed.txt"

    def __init__(self) -> None:
        super().__init__(
            name="phishhuntio",
            description="PhishHunt.io",
            supported_types=[ObservableType.URL],
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("http"):
                try:
                    indicators.append(
                        Indicator(value=line, type=ObservableType.URL, source_name=self.name, score=100)
                    )
                except Exception:
                    continue
        return indicators
