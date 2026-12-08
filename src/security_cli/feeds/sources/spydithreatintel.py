import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("spydithreatintel")
class SpyDIT(OpenSourceFeedSource):
    """SpyDI Threat Intel — malicious domains.

    The project's GitHub lists were retired; it publishes this list from
    spydisec.com while it winds its public feeds down.
    """

    BASE_URL: str = "https://spydisec.com/maliciousblocklist.txt"

    def __init__(self) -> None:
        super().__init__(
            name="spydithreatintel",
            description="SpyDI Threat Intel",
            supported_types=[ObservableType.DOMAIN],
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            try:
                indicators.append(
                    Indicator(value=line.strip(), type=ObservableType.DOMAIN, source_name=self.name, score=100)
                )
            except Exception:
                continue
        return indicators
