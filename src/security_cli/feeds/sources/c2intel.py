import csv

import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("c2intel")
class C2Intel(OpenSourceFeedSource):
    """C2IntelFeeds — command-and-control infrastructure indicators."""

    BASE_URL: str = "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/refs/heads/master/feeds"

    TAG_MAP: dict[str, str] = {
        "Cobalt Strike": "cobaltstrike",
        "Cobaltstrike": "cobaltstrike",
        "Metasploit": "metasploit",
    }

    def __init__(self) -> None:
        super().__init__(
            name="c2intel",
            description="C2Intel",
            supported_types=[ObservableType.IPV4, ObservableType.DOMAIN, ObservableType.URL],
            repo_name="drb-ra/C2IntelFeeds",
            path="feeds",
            branch="master",
        )
        self._seen_ips: set[str] = set()
        self._seen_domains: set[str] = set()

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        return []

    def get_feed(self) -> list[Indicator]:
        indicators: list[Indicator] = []
        indicators.extend(self._get_dns_c2_domains())
        indicators.extend(self._get_ip_c2s())
        indicators.extend(self._get_domain_c2s_with_url())
        indicators.extend(self._get_domain_c2s_with_url_with_ip())
        return indicators

    def _check_for_tag(self, value: str) -> list[str]:
        tags = []
        for pattern, tag in self.TAG_MAP.items():
            if pattern in value:
                tags.append(tag)
        return tags

    def _get_dns_c2_domains(self) -> list[Indicator]:
        """Domains and their resolved IPs from DNSC2Domains.csv.

        Columns: domain, description, IP, nameservers. The nameserver column is a
        space-separated list of hostnames, not a URL, so it is not emitted.
        """
        indicators: list[Indicator] = []
        response = self._request(url=f"{self.BASE_URL}/DNSC2Domains.csv")
        reader = csv.reader(response.text.splitlines())
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            tags = self._check_for_tag(row[1]) if len(row) > 1 else []
            if row[0] not in self._seen_domains:
                self._seen_domains.add(row[0])
                try:
                    indicators.append(Indicator(value=row[0], type=ObservableType.DOMAIN, source_name=self.name, tags=tags))
                except Exception:
                    pass
            if len(row) > 2 and row[2] not in self._seen_ips:
                self._seen_ips.add(row[2])
                try:
                    indicators.append(Indicator(value=row[2], type=ObservableType.IPV4, source_name=self.name, tags=tags))
                except Exception:
                    pass
        return indicators

    def _get_ip_c2s(self) -> list[Indicator]:
        indicators: list[Indicator] = []
        response = self._request(url=f"{self.BASE_URL}/IPC2s.csv")
        reader = csv.reader(response.text.splitlines())
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            tags = self._check_for_tag(row[1]) if len(row) > 1 else []
            if row[0] not in self._seen_ips:
                self._seen_ips.add(row[0])
                try:
                    indicators.append(Indicator(value=row[0], type=ObservableType.IPV4, source_name=self.name, tags=tags))
                except Exception:
                    continue
        return indicators

    def _get_domain_c2s_with_url(self) -> list[Indicator]:
        indicators: list[Indicator] = []
        response = self._request(url=f"{self.BASE_URL}/domainC2swithURL.csv")
        reader = csv.reader(response.text.splitlines())
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            tags = self._check_for_tag(row[1]) if len(row) > 1 else []
            if row[0] not in self._seen_domains:
                self._seen_domains.add(row[0])
                try:
                    indicators.append(Indicator(value=row[0], type=ObservableType.DOMAIN, source_name=self.name, tags=tags))
                except Exception:
                    continue
        return indicators

    def _get_domain_c2s_with_url_with_ip(self) -> list[Indicator]:
        indicators: list[Indicator] = []
        response = self._request(url=f"{self.BASE_URL}/domainC2swithURLwithIP.csv")
        reader = csv.reader(response.text.splitlines())
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            tags = self._check_for_tag(row[1]) if len(row) > 1 else []
            if row[0] not in self._seen_domains:
                self._seen_domains.add(row[0])
                try:
                    indicators.append(Indicator(value=row[0], type=ObservableType.DOMAIN, source_name=self.name, tags=tags))
                except Exception:
                    pass
            if len(row) > 3 and row[3] not in self._seen_ips:
                self._seen_ips.add(row[3])
                try:
                    indicators.append(Indicator(value=row[3], type=ObservableType.IPV4, source_name=self.name, tags=tags))
                except Exception:
                    pass
        return indicators
