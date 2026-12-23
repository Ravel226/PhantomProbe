"""
Tests for deciding whether a CVE covers the version a scan saw.

On 2026-12-23 NVD's virtualMatchString was found to ignore the version: IIS 7.5
and a made-up IIS 99.99 returned the same 103 CVEs, and nginx 1.24.0 lost the
28 that give only a range. A lookup now asks for the exact CPE name, and every
record is checked here as well, so a change on NVD's side cannot fill a report
with CVEs for other versions again.

The records below are shaped like NVD's own. No test touches the network.
"""
import json
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from phantomprobe.cpe_match import affects, compare_versions, covers_version
from phantomprobe.cve import CVEMatcher

NGINX = "cpe:2.3:a:f5:nginx"
REST = ":*:*:*:*:*:*:*"


def _match(version="*", vulnerable=True, identifier=NGINX, **bounds):
    """One cpeMatch entry the way NVD writes it."""
    return {"vulnerable": vulnerable, "criteria": f"{identifier}:{version}{REST}", **bounds}


def _record(cve_id, *matches):
    return {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": "Test issue"}],
        "metrics": {"cvssMetricV31": [
            {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}],
        "references": [],
    }


class TestCompareVersions:
    @pytest.mark.parametrize("older,newer", [
        ("1.9.5", "1.24.0"),            # numbers, not text
        ("1.24.0", "1.24.1"),
        ("1.1.1", "1.1.1d"),            # OpenSSL letters come after the plain release
        ("1.1.1d", "1.1.1w"),
        ("1.1.1w", "1.1.2"),
        ("0.9.8y", "0.9.8za"),
        ("8.9", "8.9p1"),
        ("9.0.0-M1", "9.0.0"),          # pre-releases come before it
        ("3.0.0-beta1", "3.0.0-rc1"),
        ("3.0.0-rc1", "3.0.0"),
        ("2.0a1", "2.0"),
        ("2.9.9", "3.0.0-alpha"),
        ("9.4.44", "9.4.44.v20210927"),
    ])
    def test_order(self, older, newer):
        assert compare_versions(older, newer) < 0
        assert compare_versions(newer, older) > 0

    @pytest.mark.parametrize("one,other", [
        ("1.24", "1.24.0"),
        ("1.1.1W", "1.1.1w"),
        ("3.0.0\\-rc1", "3.0.0-rc1"),   # NVD escapes punctuation in criteria
    ])
    def test_same_release_written_differently(self, one, other):
        assert compare_versions(one, other) == 0


class TestCoversVersion:
    def test_an_exact_version_covers_only_itself(self):
        assert covers_version(_match("1.24.0"), "1.24.0")
        assert not covers_version(_match("1.24.0"), "1.24.1")

    def test_an_exact_version_is_not_a_prefix(self):
        assert not covers_version(_match("1.2"), "1.24.0")

    def test_no_version_and_no_bounds_means_every_version(self):
        assert covers_version(_match("*"), "1.24.0")
        assert covers_version(_match("*"), "99.99")

    def test_a_criterion_for_no_version_covers_none(self):
        """A "-" says the version does not apply, not that all of them do."""
        assert not covers_version(_match("-"), "1.24.0")

    @pytest.mark.parametrize("bounds,version,expected", [
        ({"versionStartIncluding": "1.9.5"}, "1.9.5", True),
        ({"versionStartIncluding": "1.9.5"}, "1.9.4", False),
        ({"versionStartExcluding": "1.9.5"}, "1.9.5", False),
        ({"versionStartExcluding": "1.9.5"}, "1.9.6", True),
        ({"versionEndIncluding": "1.25.2"}, "1.25.2", True),
        ({"versionEndIncluding": "1.25.2"}, "1.25.3", False),
        ({"versionEndExcluding": "1.25.3"}, "1.25.3", False),
        ({"versionEndExcluding": "1.25.3"}, "1.25.2", True),
        ({"versionStartIncluding": "1.27.0", "versionEndExcluding": "1.27.4"},
         "1.24.0", False),
        ({"versionStartIncluding": "1.27.0", "versionEndExcluding": "1.27.4"},
         "1.27.1", True),
    ])
    def test_bounds(self, bounds, version, expected):
        assert covers_version(_match("*", **bounds), version) is expected

    def test_an_update_the_banner_cannot_name_does_not_rule_a_criterion_out(self):
        """
        "OpenSSH_8.9p1" is looked up as 8.9 and Java banners carry no update
        level, so a criterion for one update of the release still counts.
        """
        entry = {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"}
        assert covers_version(entry, "8.9")


class TestAffects:
    def test_a_platform_criterion_does_not_count(self):
        """vulnerable: false marks what the flawed product runs on or beside."""
        assert not affects(_record("CVE-1", _match("*", vulnerable=False)), f"{NGINX}:1.24.0")

    def test_another_product_in_the_record_does_not_count(self):
        other = _match("1.24.0", identifier="cpe:2.3:a:f5:nginx_open_source")
        assert not affects(_record("CVE-1", other), f"{NGINX}:1.24.0")

    def test_one_covering_criterion_among_several_is_enough(self):
        record = _record("CVE-1", _match("0.8.1"), _match("*", vulnerable=False),
                         _match("*", versionEndExcluding="1.26.3"))
        assert affects(record, f"{NGINX}:1.24.0")

    def test_without_a_version_any_vulnerable_criterion_counts(self):
        assert affects(_record("CVE-1", _match("0.8.1")), NGINX)
        assert not affects(_record("CVE-1", _match("0.8.1", vulnerable=False)), NGINX)

    def test_a_record_with_no_configurations_affects_nothing(self):
        assert not affects({"id": "CVE-1"}, f"{NGINX}:1.24.0")

    def test_an_escaped_product_name_is_compared_whole(self):
        joomla = "cpe:2.3:a:joomla:joomla\\!"
        record = _record("CVE-1", _match("3.9.0", identifier=joomla))
        assert affects(record, f"{joomla}:3.9.0")
        assert not affects(record, "cpe:2.3:a:joomla:joomla:3.9.0")


class _Response:
    def __init__(self, records):
        self._body = json.dumps({
            "totalResults": len(records),
            "vulnerabilities": [{"cve": record} for record in records],
        }).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def ask(monkeypatch):
    """Query a stubbed NVD that answers every request with the same records."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    matcher = CVEMatcher()
    monkeypatch.setattr(matcher, "_throttle", lambda: None)

    def run(cpe, records=(), version=None):
        urls = []

        def answer(request, timeout=None):
            urls.append(request.full_url)
            return _Response(records)

        monkeypatch.setattr("phantomprobe.nvd.safe_urlopen", answer)
        return [c.cve_id for c in matcher.query_nvd(cpe, "nginx", version)], urls

    return run


class TestRequest:
    def test_a_version_is_asked_for_by_exact_name(self, ask):
        """virtualMatchString no longer applies the version; cpeName does."""
        _, urls = ask(f"{NGINX}:1.24.0", version="1.24.0")
        query = parse_qs(urlparse(urls[0]).query, keep_blank_values=True)

        assert query["cpeName"] == [f"{NGINX}:1.24.0{REST}"]
        assert "isVulnerable" in query
        assert "virtualMatchString" not in query

    def test_a_product_alone_is_asked_for_by_match_string(self, ask):
        """
        NVD answers 404 to a cpeName without a version, and to isVulnerable
        without a cpeName.
        """
        _, urls = ask(NGINX)
        query = parse_qs(urlparse(urls[0]).query, keep_blank_values=True)

        assert query["virtualMatchString"] == [NGINX]
        assert "cpeName" not in query and "isVulnerable" not in query

    def test_a_name_already_written_in_full_is_not_padded_again(self, ask):
        _, urls = ask(f"{NGINX}:1.24.0{REST}", version="1.24.0")
        assert unquote(urls[0]).count(":*") == 7


class TestQueryKeepsOnlyWhatCoversTheVersion:
    """What NVD returned on 2026-12-23, with its version filter not applied."""

    RECORDS = (
        _record("CVE-OLD", _match("0.8.1")),
        _record("CVE-PLATFORM", _match("*", vulnerable=False)),
        _record("CVE-RANGE", _match("*", versionStartIncluding="1.9.5",
                                    versionEndIncluding="1.25.2")),
        _record("CVE-ALL", _match("*")),
    )

    def test_a_real_version(self, ask):
        found, _ = ask(f"{NGINX}:1.24.0", self.RECORDS, "1.24.0")
        assert found == ["CVE-RANGE", "CVE-ALL"]

    def test_a_made_up_version_no_longer_gets_the_same_list(self, ask):
        found, _ = ask(f"{NGINX}:99.99", self.RECORDS, "99.99")
        assert found == ["CVE-ALL"]

    def test_without_a_version_only_platform_records_are_left_out(self, ask):
        found, _ = ask(NGINX, self.RECORDS)
        assert found == ["CVE-OLD", "CVE-RANGE", "CVE-ALL"]

    def test_what_is_left_out_is_announced(self, ask, capsys):
        ask(f"{NGINX}:1.24.0", self.RECORDS, "1.24.0")
        assert "left out 2" in capsys.readouterr().out

    def test_nothing_is_announced_when_nvd_filtered_correctly(self, ask, capsys):
        ask(f"{NGINX}:1.24.0", self.RECORDS[2:], "1.24.0")
        assert "left out" not in capsys.readouterr().out
