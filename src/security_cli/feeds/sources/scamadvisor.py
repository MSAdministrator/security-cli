import requests
from bs4 import BeautifulSoup

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("scamadvisor")
class ScamAdvisor(OpenSourceFeedSource):
    """ScamAdvisor — weekly top scam domains scraped from sitemap."""

    BASE_URL: str = "https://www.scamadviser.com/sitemap/weekly/top/"
    CUSTOM_USER_AGENT: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"

    def __init__(self) -> None:
        super().__init__(
            name="scamadvisor",
            description="ScamAdvisor",
            supported_types=[ObservableType.DOMAIN],
        )
        self._max_page_count: int = 39

    def get_feed(self) -> list[Indicator]:
        indicators: list[Indicator] = []
        for i in range(self._max_page_count):
            response = self._request(url=f"{self.BASE_URL}{i}")
            indicators.extend(self.parse_response(response))
        return indicators

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        soup = BeautifulSoup(response.text, "html.parser")
        sitemap_div = soup.find("div", class_="sitemap")
        if sitemap_div:
            for link in sitemap_div.find_all("a", class_="sitemap__font"):
                try:
                    indicators.append(
                        Indicator(value=link.text.strip(), type=ObservableType.DOMAIN, source_name=self.name)
                    )
                except Exception:
                    continue
        return indicators
