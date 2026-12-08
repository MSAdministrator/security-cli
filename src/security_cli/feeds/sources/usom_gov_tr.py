import requests

from security_cli.feeds.base import FeedUnavailableError, OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("usomgovtr")
class UsomGovTr(OpenSourceFeedSource):
    """USOM (Turkish National CERT) — malicious URL list."""

    BASE_URL: str = "https://www.usom.gov.tr/url-list.txt"

    def __init__(self) -> None:
        super().__init__(
            name="usomgovtr",
            description="USOM Gov TR",
            supported_types=[ObservableType.URL],
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        # The list is served behind a bot challenge that returns an HTML page with
        # status 200. Parsing that page line by line would yield junk indicators.
        content_type = response.headers.get("Content-Type", "")
        if "html" in content_type.lower() or response.text.lstrip().startswith("<"):
            raise FeedUnavailableError(f"{self.name} returned an HTML page instead of its list (likely a bot challenge)")
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if not line.strip():
                continue
            try:
                observable_type = ObservableType.from_observable_value(line)
                indicators.append(
                    Indicator(value=line, type=observable_type, source_name=self.name)
                )
            except ValueError:
                continue
        return indicators
