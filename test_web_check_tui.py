"""Minimal self-check for live-fetch wiring. Run: python test_web_check_tui.py"""
from textual.content import Content  # the parser Static.update actually uses
import web_check_tui as w
from web_check_tui import _build_api_url, _safe_filename, LIVE_ENDPOINTS


def _parse(markup: str) -> None:
    # Validate with Textual's markup parser (stricter than rich's), since that's
    # what renders the tabs. rich.text.Text.from_markup is too lenient and misses
    # unclosed-bracket failures like '[expires=...'.
    Content.from_markup(markup)


def test_markup_safe_against_hostile_data():
    # Scan data is untrusted: any field may contain '[' that breaks Rich markup.
    # The trace-route list value is the one that actually crashed in the wild.
    # Include the real-world breakers: an UNCLOSED tag-like bracket (rich.escape
    # leaves it alone, Textual rejects it) and dict fields that arrive as strings.
    evil = "x [expires=-1782755345.804364, weight=10, ttl=3600, region=us-east-1"
    data = {
        "domain": {"domain": evil, "registrar": evil, "nameservers": [evil]},
        "redirects": {"redirects": [evil]},
        "rank": {"ranks": [{"rank": 1, "date": evil}]},
        "social-tags": {"title": evil, "ogType": evil},
        # issuer/subject as STRINGS (real APIs do this) — must not crash
        "ssl": {"isValid": True, "issuer": evil, "subject": evil,
                "valid_from": evil, "valid_to": evil, "serialNumber": evil},
        "hsts": {"hstsHeader": evil},
        "firewall": {"hasWaf": True, "waf": evil},
        # stray string elements mixed into lists-of-dicts must be skipped, not crash
        "block-lists": {"blocklists": [{"server": evil, "isBlocked": True}, evil]},
        "cookies": {"headerCookies": [{"name": evil, "sameSite": evil}, evil]},
        "dns": {"A": [evil], "MX": [{"exchange": evil}, evil], "NS": [evil], "CAA": [evil]},
        "txt-records": {evil: evil},
        "subdomains": {"subdomains": [evil], "source": evil},
        "dns-server": {evil: evil},
        "headers": {evil: evil},
        "trace-route": {"hops": [{"hop": 1, "host": evil, "rtt": [-1782754643.92]}, evil]},
        "tls-security-audit": {"endpoints": [{"ipAddress": evil, "grade": "B",
            "details": {"protocols": [{"name": evil, "version": evil}],
                        "suites": [{"list": [{"name": evil}]}],
                        "sims": {"results": [{"errorCode": 1, "client": {"name": evil, "version": evil}}]}}}]},
        "tls-connection": {evil: evil},
        "tech-stack": {"technologies": [{"name": evil, "categories": [{"name": evil}]}, evil]},
        "mail-config": {"mxRecords": [{"exchange": evil}], "mailServices": [{"provider": evil}],
                        "txtRecords": [["v=spf1 " + evil], ["v=DMARC1; p=none;"]]},
        "robots-txt": {"content": f"User-agent: {evil}"},
        "sitemap": {"urlset": {"url": [{"loc": [evil], "lastmod": [evil]}, evil]},
                    "sitemapindex": {"sitemap": [{"loc": [evil]}, evil]}},
        "archives": {"firstScan": evil, "lastScan": evil, "daysArchived": 3, "changeCount": 1,
                     "averagePageSize": 10, "scanFrequency": {"daysBetweenScans": 1.5}},
        "caa-records": {"records": [{"tag": evil, "value": evil, "critical": True}, evil]},
        "mixed-content": {"active": [evil], "passive": [evil], "forms": [evil],
                          "upgradeInsecureRequests": False, "thirdPartyScripts": 2,
                          "missingIntegrity": {"versioned": [evil], "unversioned": [evil]},
                          "missingCrossorigin": [evil]},
        "trackers": {"requests": 4, "trackers": [{"name": evil, "category": evil, "company": evil}, evil],
                     "otherTrackers": [evil], "unknown": [evil]},
        "social-presence": {"profiles": [{"network": evil, "handle": evil, "followers": 5}, evil]},
        "location": {"city": evil, "country_name": evil, "org": evil, "latitude": 1, "longitude": 2},
        "get-ip": {"ip": evil, "family": 4},
        "shodan": {"org": evil, "ip_str": evil, "ports": [evil], "hostnames": [evil],
                   "vulns": [evil], "data": [{"port": 1, "vulns": {evil: {"cvss": 9, "kev": True}}}, evil]},
        "breaches": {"breaches": [{"title": evil, "date": evil, "accounts": 9, "exposed": [evil]}, evil]},
    }
    for fn in (w.tab_advisories, w.tab_overview, w.tab_security, w.tab_dns, w.tab_network,
               w.tab_tls, w.tab_tech):
        _parse(fn(data))  # raises if a bracket leaked or a string crashed a builder


def test_advisories_severity_and_order():
    from advisories import analyze
    f = analyze({"hsts": {}, "ports": {"openPorts": [23, 25, 443]}, "firewall": {"hasWaf": True, "waf": "X"},
                 "status": {"error": "boom"}, "threats": "not a dict"})
    sev = [x[0] for x in f]
    assert sev == sorted(sev, key=["critical", "issue", "warning", "info", "pass"].index), sev
    assert ("critical", "ports") == f[0][:2] and ("pass", "firewall") == f[-1][:2], f
    assert not any(x[1] in ("status", "threats") for x in f)  # errored/garbage checks skipped


def test_safe_filename():
    assert _safe_filename("https://example.com/") == "example.com"
    assert _safe_filename("sub.example.co.uk") == "sub.example.co.uk"
    assert _safe_filename("http://a/b?c=1") == "a_b_c_1"
    assert _safe_filename("") == "scan"


def test_build_api_url():
    u = _build_api_url("http://localhost:3000/", "ssl", "https://example.com")
    assert u == "http://localhost:3000/api/ssl?url=https%3A%2F%2Fexample.com", u
    # bare domain encodes fine; trailing slash on base is trimmed
    assert "//api" not in u.replace("http://", "")


def test_endpoint_map_covers_rendered_keys():
    # keys the TUI renderers read must each have a live source
    rendered = {
        "whois", "status", "redirects", "rank", "firewall", "social-tags", "carbon",
        "ssl", "hsts", "dnssec", "http-security", "security-txt", "threats",
        "block-lists", "dns", "txt-records", "subdomains", "dns-server", "ports",
        "headers", "cookies", "trace-route", "tls-security-audit", "tls-connection",
        "tech-stack", "mail-config", "robots-txt", "sitemap", "archives",
        "linked-pages", "caa-records", "mixed-content", "trackers",
        "social-presence", "location", "get-ip", "breaches", "shodan",
    }
    missing = rendered - LIVE_ENDPOINTS.keys()
    assert not missing, f"no live endpoint for: {missing}"


def test_rows_graded_by_rules():
    # Row icons come from advisory titles, so a renamed title would silently drop them
    sec = w.tab_security({
        "hsts": {"hstsHeader": "max-age=600; includeSubDomains"},
        "http-security": {"contentSecurityPolicy": "script-src 'unsafe-inline'"},
        "security-txt": {"isPresent": True, "isPgpSigned": True, "fields": {"Expires": "2001-01-01"}},
        "mail-config": {"txtRecords": [["v=DMARC1; p=none"]]},
    })
    assert "[yellow]▲[/] [dim]max-age" in sec            # under a year
    assert "[green]✓[/] [dim]includeSubDomains" in sec
    assert "[cyan]i[/] [dim]preload" in sec
    assert "[yellow]▲[/] [dim]Content-Security-Policy" in sec
    assert "[dark_orange]![/] [dim]X-Frame-Options" in sec  # missing, critical header
    assert "no Contact field" in sec and "expired" in sec
    assert "DMARC: [yellow]▲[/] Present" in sec          # monitor-only policy
    net = w.tab_network({"ports": {"openPorts": [23, 443]}})
    assert "[red]✗[/] [white]23" in net and "[green]■[/] [white]443" in net
    _parse(sec)
    _parse(net)


def test_sitemap_archives_real_shape():
    tech = w.tab_tech({
        "sitemap": {"urlset": {"url": [{"loc": ["https://a.test/x"], "lastmod": ["2025-03-13"]}]}},
        "archives": {"firstScan": "2010-01-02T03:04:05.000Z", "lastScan": "2025-01-01T00:00:00.000Z",
                     "daysArchived": 40, "changeCount": 7, "averagePageSize": 1234,
                     "scanFrequency": {"daysBetweenScans": 2.5}},
    })
    assert "SITEMAP  (1 pages)" in tech and "https://a.test/x" in tech
    assert "Jan 02, 2010" in tech and "1,234 bytes" in tech and "2.5 days" in tech
    assert "Not found" not in w.tab_tech({"sitemap": {"sitemapindex": {"sitemap": [{"loc": ["u"]}]}}})
    _parse(tech)


def test_pending_is_polled():
    calls = []
    real = w._fetch_one
    w._fetch_one = lambda *a: calls.append(1) or ({"pending": True} if len(calls) < 3 else {"ok": 1})
    try:
        assert w._fetch_polling("b", "tls-labs", "u", 1, delay=0) == {"ok": 1} and len(calls) == 3
        calls.clear()
        w._fetch_one = lambda *a: calls.append(1) or {"pending": True}
        assert "Timed out" in w._fetch_polling("b", "tls-labs", "u", 1, attempts=2, delay=0)["error"]
    finally:
        w._fetch_one = real


def test_ip_endpoints_get_resolved_ip():
    seen = {}
    real = w._fetch_one
    w._fetch_one = lambda base, ep, url, to: seen.__setitem__(ep, url) or ({"ip": "1.2.3.4"} if ep == "get-ip" else {})
    try:
        w.fetch_live("example.com", "http://x")
    finally:
        w._fetch_one = real
    assert seen["shodan"] == seen["ports"] == seen["location"] == "1.2.3.4"
    assert seen["ssl"] == "example.com"


def test_whois_and_tls_audit_fields():
    ov = w.tab_overview({"whois": {"domain": "a.test", "registrar": "R", "registrarUrl": "https://r.test",
                                   "registrarIanaId": "146", "registryDomainId": "D1", "updated": "2025-01-02T00:00:00Z",
                                   "registrarWhoisServer": "whois.r.test", "dnssec": "unsigned"}})
    for needle in ("https://r.test", "146", "D1", "whois.r.test", "Jan 02, 2025", "unsigned"):
        assert needle in ov, needle
    ep = {"ipAddress": "1.1.1.1", "grade": "B", "gradeTrustIgnored": "A", "details": {
        "bleichenbacher": 1, "ticketbleed": 3, "heartbleed": True, "poodleTls": 0, "hstsPolicy": {"status": "absent"},
        "sims": {"results": [{"client": {"name": "Chrome", "platform": "Win", "version": "9"}, "errorCode": 0,
                              "protocolId": 772, "suiteName": "TLS_X"},
                             {"client": {"name": "IE"}, "errorCode": 1, "errorMessage": "nope"}]}}}
    tls = w.tab_tls({"tls-security-audit": {"endpoints": [ep], "certs": [{"subject": "CN=a", "notAfter": 1790450322000}]}})
    assert "ROBOT (Bleichenbacher): Not vulnerable" in tls          # 1 means safe, not vulnerable
    assert "Ticketbleed: Similar bug found" in tls and "Heartbleed: Vulnerable" in tls
    assert "POODLE (TLS): Not tested" in tls and "Not set" in tls and "Grade (trust ignored)" in tls
    assert "Chrome (Win) 9" in tls and "TLS 1.3 TLS_X" in tls and "IE  [/][dim]nope" not in tls and "nope" in tls
    assert "TLS CERTIFICATE (SSL LABS)" in tls
    _parse(ov)
    _parse(tls)


def test_mx_priority_is_escaped():
    # A priority of 0 printed as raw "[0]" looked like a markup tag to some Textual versions
    mx = {"priority": 0, "exchange": "mx.test"}
    for out in (w.tab_dns({"dns": {"MX": [mx]}}), w.tab_tech({"mail-config": {"mxRecords": [mx]}})):
        assert "\\[0]" in out and "[0] [white]" not in out.replace("\\[0]", "")
        assert "[0] mx.test" in Content.from_markup(out).plain
        _parse(out)


if __name__ == "__main__":
    test_mx_priority_is_escaped()
    test_whois_and_tls_audit_fields()
    test_ip_endpoints_get_resolved_ip()
    test_sitemap_archives_real_shape()
    test_pending_is_polled()
    test_rows_graded_by_rules()
    test_build_api_url()
    test_advisories_severity_and_order()
    test_safe_filename()
    test_endpoint_map_covers_rendered_keys()
    test_markup_safe_against_hostile_data()
    print("ok")
