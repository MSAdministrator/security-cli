# Feed fixtures

Synthetic samples of each feed source's response, used by `tests/test_feeds.py`.

Each file mirrors the structure of the real feed (column order, comment style,
JSON keys, HTML markup), checked against the live feed on 2026-12-08. The
values are not real indicators: IPv4 addresses come from the RFC 5737
documentation ranges and hostnames use reserved `example.*` domains, so nothing
here is a live malicious URL.
