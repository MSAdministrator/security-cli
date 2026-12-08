"""Offline tests for the threat-intelligence feed sources and collector.

Every parser is fed a synthetic fixture from ``tests/data/feeds/`` whose
structure matches the live feed (see that directory's README). Nothing here
touches the network: single-request sources go through ``parse_response``, and
multi-request sources have ``_request`` replaced by a fixture lookup.

Several tests pin parser bugs found against the live feeds on 2026-12-08;
their docstrings say what used to go wrong.
"""

from __future__ import annotations

import json
from pathlib import Path

import pendulum
import pytest
import requests

from security_cli.feeds import FeedCollector, FeedRegistry, FeedUnavailableError, Indicator
from security_cli.feeds.base import FeedSource, OpenSourceFeedSource
from security_cli.feeds.sources import (
    AbuseIPDB,
    AlienVault,
    BinaryDefense,
    BotScout,
    C2Intel,
    CinsScore,
    GreenSnow,
    Metamask,
    NoMorePhish,
    OpenPhish,
    PhishHuntIO,
    PhishingDatabaseDomains,
    PhishingDatabaseIPs,
    PhishingDatabaseLinks,
    Phishtank,
    ScamAdvisor,
    TweetFeed,
    SpyDIT,
    UsomGovTr,
)
from security_cli.observable import ObservableType

FIXTURES = Path(__file__).parent / "data" / "feeds"

EXPECTED_SOURCES = [
    "abuseipdb",
    "alienvault",
    "binarydefense",
    "botscout",
    "c2intel",
    "cinsscore",
    "greensnow",
    "metamask",
    "nomorephish",
    "openphish",
    "phishhuntio",
    "phishingdatabasedomains",
    "phishingdatabaseips",
    "phishingdatabaselinks",
    "phishtank",
    "scamadvisor",
    "spydithreatintel",
    "tweetfeed",
    "usomgovtr",
]


def _response(body: str | bytes, url: str = "https://feed.example.com/") -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response.url = url
    response.encoding = "utf-8"
    response._content = body.encode("utf-8") if isinstance(body, str) else body
    return response


def _fixture(name: str) -> requests.Response:
    return _response((FIXTURES / name).read_bytes())


def _values(indicators: list[Indicator], observable_type: ObservableType | None = None) -> list[str]:
    return [i.value for i in indicators if observable_type is None or i.type == observable_type]


# ---------------------------------------------------------------------------
# Registry and URL construction
# ---------------------------------------------------------------------------


def test_every_source_is_registered() -> None:
    assert FeedRegistry.list_names() == sorted(EXPECTED_SOURCES)


@pytest.mark.parametrize("name", EXPECTED_SOURCES)
def test_every_source_constructs_with_a_url_and_types(name: str) -> None:
    source = FeedRegistry.get(name)()

    assert source.name == name
    assert source.supported_types
    assert source._get_url().startswith(("http://", "https://"))


def test_repository_sources_build_a_raw_github_url() -> None:
    assert AbuseIPDB()._get_url() == (
        "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/refs/heads/main/abuseipdb-s100-365d.ipv4"
    )


def test_base_url_sources_append_their_path() -> None:
    assert AlienVault()._get_url() == "https://reputation.alienvault.com/reputation.generic"
    assert CinsScore()._get_url() == "http://cinsscore.com/list/ci-badguys.txt"


def test_custom_user_agent_is_sent_only_when_set() -> None:
    assert "Mozilla" in BinaryDefense()._get_headers()["User-Agent"]
    assert AbuseIPDB()._get_headers() == {}


def test_request_raises_for_an_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    source = OpenPhish()
    failed = _response("gone")
    failed.status_code = 410
    monkeypatch.setattr(source._session, "request", lambda **kwargs: failed)

    with pytest.raises(requests.HTTPError):
        source.get_feed()


# ---------------------------------------------------------------------------
# Line-oriented IP feeds
# ---------------------------------------------------------------------------


def test_abuseipdb_takes_the_address_before_the_comment() -> None:
    indicators = AbuseIPDB().parse_response(_fixture("abuseipdb.ipv4"))

    assert _values(indicators) == ["192.0.2.10", "198.51.100.20", "203.0.113.30"]
    assert {i.type for i in indicators} == {ObservableType.IPV4}
    assert {i.score for i in indicators} == {100}


def test_alienvault_skips_scanning_hosts() -> None:
    indicators = AlienVault().parse_response(_fixture("alienvault.generic"))

    assert _values(indicators) == ["192.0.2.11", "203.0.113.31"]


def test_binarydefense_skips_comments_and_blank_lines() -> None:
    indicators = BinaryDefense().parse_response(_fixture("binarydefense.txt"))

    assert _values(indicators) == ["192.0.2.12", "198.51.100.22", "203.0.113.32"]


def test_botscout_expands_cidr_ranges() -> None:
    indicators = BotScout().parse_response(_fixture("botscout.ipset"))

    assert _values(indicators) == [
        "192.0.2.13",
        "198.51.100.23",
        "203.0.113.0",
        "203.0.113.1",
        "203.0.113.2",
        "203.0.113.3",
    ]


def test_a_malformed_cidr_line_is_skipped_not_fatal() -> None:
    """One bad CIDR line used to raise out of the parser and discard the whole feed."""
    indicators = BotScout().parse_response(_response("192.0.2.13\n192.0.2.0/33\n198.51.100.23\n"))

    assert _values(indicators) == ["192.0.2.13", "198.51.100.23"]


def test_a_cidr_with_host_bits_set_is_expanded_as_its_network() -> None:
    indicators = BotScout().parse_response(_response("192.0.2.1/31\n"))

    assert _values(indicators) == ["192.0.2.0", "192.0.2.1"]


@pytest.mark.parametrize(
    ("source", "fixture", "expected"),
    [
        (CinsScore, "cinsscore.txt", ["192.0.2.16", "198.51.100.26", "203.0.113.36"]),
        (GreenSnow, "greensnow.txt", ["192.0.2.17", "198.51.100.27", "203.0.113.37"]),
        (PhishingDatabaseIPs, "phishingdatabase-ips.txt", ["192.0.2.18", "198.51.100.28", "203.0.113.38"]),
    ],
)
def test_plain_ip_lists(source: type[FeedSource], fixture: str, expected: list[str]) -> None:
    indicators = source().parse_response(_fixture(fixture))

    assert _values(indicators) == expected
    assert {i.type for i in indicators} == {ObservableType.IPV4}


# ---------------------------------------------------------------------------
# Line-oriented domain and URL feeds
# ---------------------------------------------------------------------------


def test_nomorephish_tags_every_domain_tycoon2fa() -> None:
    indicators = NoMorePhish().parse_response(_fixture("nomorephish.txt"))

    assert _values(indicators) == ["OzY.lure.example.com", "TrMaylrKDK.relay.example.net", "ws00ck35.mfa.example.org"]
    assert {tuple(i.tags) for i in indicators} == {("tycoon2fa",)}
    assert {i.type for i in indicators} == {ObservableType.DOMAIN}


def test_phishingdatabase_domains() -> None:
    indicators = PhishingDatabaseDomains().parse_response(_fixture("phishingdatabase-domains.txt"))

    assert _values(indicators) == ["login-verify.example.com", "webhost.example.net", "0000.example.org"]
    assert {i.type for i in indicators} == {ObservableType.DOMAIN}


def test_openphish_urls() -> None:
    indicators = OpenPhish().parse_response(_fixture("openphish.txt"))

    assert _values(indicators) == [
        "https://login.example.com/img/p/1/linkedinEN.html",
        "http://www.sync.example.net/",
        "http://id1063.agency.example.org/",
    ]
    assert {i.type for i in indicators} == {ObservableType.URL}


def test_phishhuntio_keeps_only_url_lines() -> None:
    indicators = PhishHuntIO().parse_response(_fixture("phishhuntio.txt"))

    assert _values(indicators) == ["http://allegro.example.com", "http://olx.example.net", "https://shop.example.org/login"]


def test_phishingdatabase_links_keep_every_scheme() -> None:
    indicators = PhishingDatabaseLinks().parse_response(_fixture("phishingdatabase-links.txt"))

    assert _values(indicators)[0] == "ftp://192.0.2.19/iptv/view.html"
    assert len(indicators) == 3


def test_spydisec_reads_domains_from_its_hosted_list() -> None:
    """The retired GitHub list held domains but labelled them URLs."""
    source = SpyDIT()
    indicators = source.parse_response(_fixture("spydisec-maliciousblocklist.txt"))

    assert source._get_url() == "https://spydisec.com/maliciousblocklist.txt"
    assert _values(indicators) == ["lure.example.site", "billing-update.example.com", "padded.example.ru"]
    assert {i.type for i in indicators} == {ObservableType.DOMAIN}


# ---------------------------------------------------------------------------
# JSON and HTML feeds
# ---------------------------------------------------------------------------


def test_metamask_emits_only_the_blacklist() -> None:
    """The config also lists allowed and fuzzy-matched domains, which must not become indicators."""
    indicators = Metamask().parse_response(_fixture("metamask-config.json"))

    assert _values(indicators) == [
        "metamask-login.example.com",
        "wallet-drain.example.net",
        "airdrop-claim.example.org",
    ]
    assert {i.type for i in indicators} == {ObservableType.DOMAIN}


def test_phishtank_emits_urls_and_hosting_ips_tagged_by_target() -> None:
    indicators = Phishtank().parse_response(_fixture("phishtank-online-valid.json"))

    assert _values(indicators, ObservableType.IPV4) == ["192.0.2.20"]
    assert _values(indicators, ObservableType.URL) == [
        "https://prime-billing.example.com/",
        "https://prime-billing.example.com/index.php",
    ]
    assert indicators[0].tags == ["example bank"]


def test_phishtank_truncates_overlong_urls() -> None:
    body = json.dumps([{"url": "https://long.example.com/" + "a" * 3000, "details": []}])

    [indicator] = Phishtank().parse_response(_response(body))

    assert len(indicator.value) == 2000


def test_scamadvisor_reads_only_sitemap_links() -> None:
    indicators = ScamAdvisor().parse_response(_fixture("scamadvisor-page.html"))

    assert _values(indicators) == ["shop-deals.example.com", "diagnosis.example.net"]


def test_scamadvisor_fetches_every_sitemap_page(monkeypatch: pytest.MonkeyPatch) -> None:
    source = ScamAdvisor()
    requested: list[str] = []

    def fake_request(url: str | None = None, **kwargs: object) -> requests.Response:
        requested.append(url or "")
        return _fixture("scamadvisor-page.html")

    monkeypatch.setattr(source, "_request", fake_request)

    indicators = source.get_feed()

    assert requested == [f"https://www.scamadviser.com/sitemap/weekly/top/{i}" for i in range(39)]
    assert len(indicators) == 2 * 39


# ---------------------------------------------------------------------------
# C2Intel: four CSV files, de-duplicated across them
# ---------------------------------------------------------------------------


@pytest.fixture
def c2intel(monkeypatch: pytest.MonkeyPatch) -> list[Indicator]:
    source = C2Intel()

    def fake_request(url: str | None = None, **kwargs: object) -> requests.Response:
        assert url is not None
        return _fixture(f"c2intel-{url.rsplit('/', 1)[1]}")

    monkeypatch.setattr(source, "_request", fake_request)
    return source.get_feed()


def test_c2intel_collects_domains_and_ips_once_each(c2intel: list[Indicator]) -> None:
    assert sorted(_values(c2intel, ObservableType.DOMAIN)) == [
        "beacon.example.net",
        "c2-dns.example.com",
        "fronted.example.com",
        "telemetry.example.org",
    ]
    assert sorted(_values(c2intel, ObservableType.IPV4)) == [
        "192.0.2.14",
        "192.0.2.15",
        "198.51.100.24",
        "198.51.100.25",
        "203.0.113.35",
    ]


def test_c2intel_tags_ip_c2s_from_their_description(c2intel: list[Indicator]) -> None:
    by_value = {i.value: i.tags for i in c2intel if i.type == ObservableType.IPV4}

    assert by_value["192.0.2.15"] == ["cobaltstrike"]
    assert by_value["198.51.100.25"] == ["metasploit"]


def test_c2intel_tags_domains_from_their_description(c2intel: list[Indicator]) -> None:
    """Tags used to come from row[2], which is an IP or a URI path, so they were always empty."""
    for indicator in c2intel:
        if indicator.type == ObservableType.DOMAIN:
            assert indicator.tags == ["cobaltstrike"], indicator.value


def test_c2intel_does_not_emit_nameserver_lists_as_urls(c2intel: list[Indicator]) -> None:
    """DNSC2Domains' fourth column is a space-separated nameserver list, and used to be emitted as a URL."""
    assert _values(c2intel, ObservableType.URL) == []


# ---------------------------------------------------------------------------
# TweetFeed
# ---------------------------------------------------------------------------


def test_tweetfeed_reads_the_indicator_column() -> None:
    """Rows are date, user, type, value, tags, tweet; the date used to be emitted as the indicator."""
    indicators = TweetFeed().parse_response(_fixture("tweetfeed.csv"))

    assert _values(indicators, ObservableType.DOMAIN) == ["haritrade.example.com"]
    assert _values(indicators, ObservableType.URL) == ["https://haritrade.example.com"]
    assert _values(indicators, ObservableType.IPV4) == ["192.0.2.21"]


def test_tweetfeed_splits_hashtags_and_skips_unsupported_types() -> None:
    indicators = TweetFeed().parse_response(_fixture("tweetfeed.csv"))

    assert len(indicators) == 3
    assert indicators[2].tags == ["phishing", "scam"]


def test_tweetfeed_requests_todays_file_under_its_year() -> None:
    """TweetFeed nests daily files under a year directory; the old path 404s."""
    now = pendulum.now()

    assert TweetFeed()._get_url().endswith(f"/{now.format('YYYY')}/{now.format('YYYYMM')}/{now.format('YYYYMMDD')}.csv")


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------


class _WorkingSource(FeedSource):
    name = "working"
    description = "always returns two indicators"
    supported_types = [ObservableType.IPV4]

    def _get_url(self) -> str:
        return "https://feed.example.com/working"

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        return []

    def get_feed(self) -> list[Indicator]:
        return [
            Indicator(value="192.0.2.1", type=ObservableType.IPV4, source_name=self.name),
            Indicator(value="192.0.2.2", type=ObservableType.IPV4, source_name=self.name),
        ]


class _BrokenSource(_WorkingSource):
    name = "broken"

    def get_feed(self) -> list[Indicator]:
        raise requests.HTTPError("410 Gone")


@pytest.fixture
def fake_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(FeedRegistry, "_registry", {"working": _WorkingSource, "broken": _BrokenSource})


@pytest.mark.usefixtures("fake_registry")
def test_collector_isolates_a_failing_source(tmp_path: Path) -> None:
    out = tmp_path / "nested" / "indicators.json"

    summary = FeedCollector().run(output=str(out))

    assert summary["working"] == 2
    assert summary["broken"].startswith("error: 410 Gone")
    written = json.loads(out.read_text())
    assert list(written) == ["working"]
    assert written["working"][0] == {
        "value": "192.0.2.1",
        "type": ObservableType.IPV4.value,
        "source": "working",
        "score": 0,
        "tags": [],
    }


@pytest.mark.usefixtures("fake_registry")
def test_collector_runs_one_named_source() -> None:
    assert FeedCollector().run(source="working") == {"working": 2}


@pytest.mark.usefixtures("fake_registry")
def test_collector_rejects_an_unknown_source() -> None:
    with pytest.raises(ValueError, match="Unknown source 'nope'. Available: broken, working"):
        FeedCollector().run(source="nope")


@pytest.mark.usefixtures("fake_registry")
def test_collector_writes_nothing_when_every_source_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(FeedRegistry, "_registry", {"broken": _BrokenSource})
    out = tmp_path / "indicators.json"

    FeedCollector().run(output=str(out))

    assert not out.exists()


@pytest.mark.usefixtures("fake_registry")
def test_collector_lists_registered_sources() -> None:
    assert FeedCollector().list() == ["broken", "working"]


# ---------------------------------------------------------------------------
# Feeds that answer with something other than their data
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ("<!DOCTYPE html><html><head><title>Checking your browser</title><script></script></head></html>", "text/html"),
        ("  <html><body>challenge</body></html>", "text/plain"),
    ],
)
def test_usom_reports_a_challenge_page_instead_of_parsing_it(body: str, content_type: str) -> None:
    """A bot-challenge page arrives with status 200; its lines are not indicators."""
    response = _response(body)
    response.headers["Content-Type"] = content_type

    with pytest.raises(FeedUnavailableError, match="usomgovtr returned an HTML page"):
        UsomGovTr().parse_response(response)


def test_collector_reports_a_challenge_page_as_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    source = UsomGovTr()
    page = _response("<html><body>challenge</body></html>")
    page.headers["Content-Type"] = "text/html; charset=utf-8"
    monkeypatch.setattr(source._session, "request", lambda **kwargs: page)
    monkeypatch.setattr(FeedRegistry, "_registry", {"usomgovtr": lambda: source})

    summary = FeedCollector().run()

    assert summary["usomgovtr"].startswith("error: usomgovtr returned an HTML page")
