import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("binarydefense")
class BinaryDefense(OpenSourceFeedSource):
    """Binary Defense Systems Artillery Threat Intelligence Feed."""

    BASE_URL: str = "https://www.binarydefense.com/banlist.txt"
    CUSTOM_USER_AGENT: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"

    def __init__(self) -> None:
        super().__init__(
            name="binarydefense",
            description="BinaryDefense",
            supported_types=[ObservableType.IPV4],
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            try:
                indicators.append(
                    Indicator(value=line, type=ObservableType.IPV4, source_name=self.name, score=100)
                )
            except Exception:
                continue
        return indicators
