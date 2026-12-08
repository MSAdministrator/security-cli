import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("greensnow")
class GreenSnow(OpenSourceFeedSource):
    """GreenSnow blocklist of attacking IPs."""

    BASE_URL: str = "https://blocklist.greensnow.co/greensnow.txt"

    def __init__(self) -> None:
        super().__init__(
            name="greensnow",
            description="GreenSnow",
            supported_types=[ObservableType.IPV4],
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if not line.strip():
                continue
            try:
                indicators.append(
                    Indicator(value=line, type=ObservableType.IPV4, source_name=self.name, score=100)
                )
            except Exception:
                continue
        return indicators
