"""Open source threat intelligence feed sources."""

from security_cli.feeds.sources.abuseipdb import AbuseIPDB
from security_cli.feeds.sources.alienvault import AlienVault
from security_cli.feeds.sources.binarydefense import BinaryDefense
from security_cli.feeds.sources.botscout import BotScout
from security_cli.feeds.sources.c2intel import C2Intel
from security_cli.feeds.sources.cinsscore import CinsScore
from security_cli.feeds.sources.greensnow import GreenSnow
from security_cli.feeds.sources.metamask import Metamask
from security_cli.feeds.sources.nomorephish import NoMorePhish
from security_cli.feeds.sources.openphish import OpenPhish
from security_cli.feeds.sources.phishhuntio import PhishHuntIO
from security_cli.feeds.sources.phishingdatabasedomains import PhishingDatabaseDomains
from security_cli.feeds.sources.phishingdatabaseips import PhishingDatabaseIPs
from security_cli.feeds.sources.phishingdatabaselinks import PhishingDatabaseLinks
from security_cli.feeds.sources.phishtank import Phishtank
from security_cli.feeds.sources.scamadvisor import ScamAdvisor
from security_cli.feeds.sources.spydithreatintel import SpyDIT
from security_cli.feeds.sources.tweetfeed import TweetFeed
from security_cli.feeds.sources.usom_gov_tr import UsomGovTr

__all__ = [
    "AbuseIPDB",
    "AlienVault",
    "BinaryDefense",
    "BotScout",
    "C2Intel",
    "CinsScore",
    "GreenSnow",
    "Metamask",
    "NoMorePhish",
    "OpenPhish",
    "PhishHuntIO",
    "PhishingDatabaseDomains",
    "PhishingDatabaseIPs",
    "PhishingDatabaseLinks",
    "Phishtank",
    "ScamAdvisor",
    "SpyDIT",
    "TweetFeed",
    "UsomGovTr",
]
