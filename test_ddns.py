"""Tests against an in-memory Cloudflare. Run: python -m unittest -v"""
import io
import ipaddress
import json
import os
import struct
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import ddns

ACCOUNT = "a" * 32


class Fake:
    """Stands in for ddns.http_request: detection services, Cloudflare and webhooks."""

    def __init__(self):
        self.ip = {4: "203.0.113.7", 6: "2001:db8:1:2:aaaa:bbbb:cccc:dddd"}
        self.records, self.lists, self.items = [], [], {}
        self.writes, self.posts, self.calls, self.bad_token, self.counter = [], [], [], False, 0
        self.loose_filter = False  # return every record, as if the name filter did not work
        self.statuses = {}  # HTTP status per non-Cloudflare host, 200 if absent

    def add(self, name, content, kind="A", **extra):
        self.counter += 1
        record = {"id": f"r{self.counter}", "name": name, "type": kind, "content": content,
                  "ttl": 1, "proxied": False, "comment": None, **extra}
        self.records.append(record)
        return record

    def contents(self, name, kind="A"):
        return sorted(r["content"] for r in self.records if r["name"] == name and r["type"] == kind)

    def __call__(self, method, url, body=None, headers=None, timeout=30, family=None):
        parts = urllib.parse.urlsplit(url)
        if parts.path == "/cdn-cgi/trace":
            if not self.ip[family]:
                raise ddns.Problem("unreachable")
            return 200, f"fl=x\nip={self.ip[family]}\n".encode()
        if parts.hostname != "api.cloudflare.com":
            self.posts.append((method, url, body))
            return self.statuses.get(parts.hostname, 200), b"ok"
        self.calls.append((method, parts.path))
        if self.bad_token:
            return 403, json.dumps({"success": False, "errors": [{"message": "Authentication error"}]}).encode()
        query = dict(urllib.parse.parse_qsl(parts.query))
        data = json.loads(body) if body else None
        if method != "GET":
            self.writes.append((method, parts.path, data))
        result = self.route(method, parts.path.removeprefix("/client/v4").strip("/").split("/"), query, data)
        return 200, json.dumps({"success": True, "result": result}).encode()

    def route(self, method, path, query, data):
        if path == ["zones"]:
            return [{"id": "z1", "name": "example.org"}] if query["name"] == "example.org" else []
        if path[0] == "zones":
            if method == "GET":
                found = [r for r in self.records
                         if self.loose_filter or r["type"] == query["type"] and r["name"] == query["name"]]
                size, page = int(query.get("per_page", 100)), int(query.get("page", 1))
                return found[(page - 1) * size:page * size]
            if method == "POST":
                return self.add(data["name"], data["content"], data["type"],
                                **{k: data[k] for k in ("ttl", "proxied", "comment")})
            record = next(r for r in self.records if r["id"] == path[-1])
            if method == "PATCH":
                record.update(data)
            else:
                self.records.remove(record)
            return {"id": path[-1]}
        rest = path[4:]  # after accounts/<id>/rules/lists
        if not rest:
            if method == "GET":
                return self.lists
            self.lists.append({"id": "l1", **data})
            self.items["l1"] = []
            return self.lists[-1]
        if rest[0] == "bulk_operations":
            return {"status": "completed"}
        if len(rest) == 1:
            self.lists = [entry for entry in self.lists if entry["id"] != rest[0]]
            return {"id": rest[0]}
        items = self.items[rest[0]]
        if method == "GET":
            return items
        if method == "POST":
            for entry in data:
                self.counter += 1
                items.append({"id": f"i{self.counter}", **entry})
        else:
            gone = {entry["id"] for entry in data["items"]}
            self.items[rest[0]] = [i for i in items if i["id"] not in gone]
        return {"operation_id": "op"}


class Case(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.fake = Fake()
        for patch in (mock.patch.object(ddns, "http_request", self.fake),
                      mock.patch.object(ddns.time, "sleep"),
                      mock.patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.dir)}, clear=True)):
            patch.start()
            self.addCleanup(patch.stop)

    def run_ddns(self, *flags, **settings):
        values = {"CLOUDFLARE_API_TOKEN": "token", "DOMAINS": "home.example.org",
                  "IP6_PROVIDER": "none", "CACHE_EXPIRATION": "0", **settings}
        config = self.dir / "config.env"
        config.write_text("".join(f"{k}={v}\n" for k, v in values.items() if v is not None), encoding="utf-8")
        self.output = io.StringIO()
        with redirect_stdout(self.output):
            return ddns.main([str(config), *flags])


class Dns(Case):
    def test_creates_missing_record_with_fallbacks(self):
        self.assertEqual(self.run_ddns(PROXIED="true", TTL="300", RECORD_COMMENT="ddns"), 0)
        (record,) = self.fake.records
        self.assertEqual((record["content"], record["ttl"], record["proxied"], record["comment"]),
                         ("203.0.113.7", 300, True, "ddns"))

    def test_update_keeps_metadata_and_removes_extra_stale_records(self):
        first = self.fake.add("home.example.org", "198.51.100.1", ttl=600, proxied=True, comment="keep")
        self.fake.add("home.example.org", "198.51.100.2")
        self.assertEqual(self.run_ddns(PROXIED="false", TTL="60"), 0)
        self.assertEqual(self.fake.records, [first])
        self.assertEqual((first["content"], first["ttl"], first["proxied"], first["comment"]),
                         ("203.0.113.7", 600, True, "keep"))

    def test_other_names_and_types_are_never_touched(self):
        self.fake.add("mail.example.org", "198.51.100.5")
        self.fake.add("home.example.org", "2001:db8::5", "AAAA")
        self.fake.loose_filter = True
        self.assertEqual(self.run_ddns(), 0)
        self.assertEqual(self.fake.contents("mail.example.org"), ["198.51.100.5"])
        self.assertEqual(self.fake.contents("home.example.org", "AAAA"), ["2001:db8::5"])
        self.assertEqual(self.fake.contents("home.example.org"), ["203.0.113.7"])

    def test_up_to_date_writes_nothing(self):
        self.fake.add("home.example.org", "203.0.113.7")
        self.assertEqual(self.run_ddns(), 0)
        self.assertEqual(self.fake.writes, [])

    def test_wildcard_idn_and_zone_discovery(self):
        self.assertEqual(self.run_ddns(DOMAINS="*.example.org,münchen.example.org"), 0)
        self.assertEqual({r["name"] for r in self.fake.records},
                         {"*.example.org", "xn--mnchen-3ya.example.org"})

    def test_unknown_zone_fails_but_others_still_update(self):
        self.assertEqual(self.run_ddns(DOMAINS="a.other.net,home.example.org"), 1)
        self.assertEqual(self.fake.contents("home.example.org"), ["203.0.113.7"])

    def test_comment_regex_leaves_foreign_records_alone(self):
        self.fake.add("home.example.org", "198.51.100.9", comment="manual")
        self.assertEqual(self.run_ddns(RECORD_COMMENT="ddns", MANAGED_RECORDS_COMMENT_REGEX="^ddns$"), 0)
        self.assertEqual(self.fake.contents("home.example.org"), ["198.51.100.9", "203.0.113.7"])

    def test_stale_records_beyond_the_first_page_are_removed(self):
        for number in range(1, 102):
            self.fake.add("home.example.org", f"198.51.100.{number}")
        self.assertEqual(self.run_ddns(), 0)
        self.assertEqual(self.fake.contents("home.example.org"), ["203.0.113.7"])

    def test_proxied_expression(self):
        self.run_ddns(DOMAINS="a.example.org,b.sub.example.org,c.example.org",
                      PROXIED="is(a.example.org) || sub(sub.example.org)")
        self.assertEqual({r["name"]: r["proxied"] for r in self.fake.records},
                         {"a.example.org": True, "b.sub.example.org": True, "c.example.org": False})


class Addresses(Case):
    def test_failed_detection_keeps_that_family_and_updates_the_other(self):
        self.fake.ip[6] = None
        old = self.fake.add("home.example.org", "2001:db8::1", "AAAA")
        self.assertEqual(self.run_ddns(IP6_PROVIDER="cloudflare.trace"), 1)
        self.assertEqual(old["content"], "2001:db8::1")
        self.assertEqual(self.fake.contents("home.example.org"), ["203.0.113.7"])

    def test_hostid6_literal_and_mac(self):
        self.assertEqual(self.run_ddns(
            DOMAINS=None, IP4_PROVIDER="none", IP6_PROVIDER="cloudflare.trace",
            IP6_DOMAINS="nas.example.org{hostid6=[::1,mac(00-11-22-33-44-55)]}"), 0)
        self.assertEqual(self.fake.contents("nas.example.org", "AAAA"),
                         ["2001:db8:1:2:211:22ff:fe33:4455", "2001:db8:1:2::1"])

    def test_hostid6_that_overlaps_the_prefix_changes_nothing(self):
        self.assertEqual(self.run_ddns(DOMAINS=None, IP4_PROVIDER="none", IP6_PROVIDER="cloudflare.trace",
                                       IP6_DOMAINS="nas.example.org{hostid6=1::1}"), 1)
        self.assertEqual(self.fake.writes, [])

    def test_file_provider_multiple_addresses_then_static_empty(self):
        source = self.dir / "ips.txt"
        source.write_text("# mine\n198.51.100.1\n198.51.100.2  # second\n")
        self.assertEqual(self.run_ddns(IP4_PROVIDER=f"file:{source}"), 0)
        self.assertEqual(self.fake.contents("home.example.org"), ["198.51.100.1", "198.51.100.2"])
        self.assertEqual(self.run_ddns(IP4_PROVIDER="static.empty"), 0)
        self.assertEqual(self.fake.records, [])

    def test_detection_filter(self):
        kept = self.run_ddns(IP4_PROVIDER="static:10.0.0.5,198.51.100.1",
                             IP4_DETECTION_FILTER="!addr-in(10.0.0.0/8)")
        self.assertEqual(kept, 0)
        self.assertEqual(self.fake.contents("home.example.org"), ["198.51.100.1"])
        self.assertEqual(self.run_ddns(IP4_DETECTION_FILTER="addr-in(192.0.2.0/24)"), 1)
        self.assertEqual(self.fake.contents("home.example.org"), ["198.51.100.1"])

    def test_doh_answer_is_parsed(self):
        name = b"\x06whoami\x0acloudflare\x00"
        answer = (struct.pack(">6H", 0, 0x8180, 1, 1, 0, 0) + name + struct.pack(">2H", 16, 3)
                  + b"\xc0\x0c" + struct.pack(">HHIH", 16, 3, 0, 12) + b"\x0b203.0.113.9")
        with mock.patch.object(ddns, "http_request", return_value=(200, answer)):
            self.assertEqual(ddns.cloudflare_doh(4, 5), "203.0.113.9")


class Waf(Case):
    settings = {"DOMAINS": None, "WAF_LISTS": f"{ACCOUNT}/home", "IP6_PROVIDER": "cloudflare.trace"}

    def ips(self):
        return sorted(i["ip"] for i in self.fake.items["l1"])

    def test_creates_list_then_replaces_only_stale_items(self):
        self.assertEqual(self.run_ddns(**self.settings), 0)
        self.assertEqual(self.ips(), ["2001:db8:1:2::/64", "203.0.113.7"])
        self.fake.ip[4] = "203.0.113.8"
        self.fake.items["l1"].append({"id": "wide", "ip": "203.0.113.0/24", "comment": ""})
        self.assertEqual(self.run_ddns(**self.settings), 0)  # the /24 already covers .8
        self.assertEqual(self.ips(), ["2001:db8:1:2::/64", "203.0.113.0/24"])

    def test_delete_removes_records_and_the_whole_list(self):
        settings = {**self.settings, "DOMAINS": "home.example.org"}
        self.run_ddns(**settings)
        self.assertEqual(self.run_ddns("--delete", **settings), 0)
        self.assertEqual((self.fake.records, self.fake.lists), ([], []))

    def test_delete_with_a_selector_keeps_foreign_items(self):
        settings = {**self.settings, "WAF_LIST_ITEM_COMMENT": "me", "MANAGED_WAF_LIST_ITEMS_COMMENT_REGEX": "^me$"}
        self.run_ddns(**settings)
        self.fake.items["l1"].append({"id": "x", "ip": "192.0.2.1", "comment": "someone"})
        self.assertEqual(self.run_ddns("--delete", **settings), 0)
        self.assertEqual(self.ips(), ["192.0.2.1"])


class Runtime(Case):
    def test_rejected_token_is_an_error_notified_once_then_recovery(self):
        settings = {"SHOUTRRR": "ntfy://ntfy.example/topic"}
        self.fake.bad_token = True
        self.assertEqual(self.run_ddns(**settings), 1)
        self.assertIn("Authentication error", self.output.getvalue())
        self.assertEqual(self.run_ddns(**settings), 1)
        self.assertEqual(len(self.fake.posts), 1)
        self.fake.bad_token = False
        self.fake.add("home.example.org", "203.0.113.7")
        self.assertEqual(self.run_ddns(**settings), 0)
        self.assertEqual(self.fake.posts[-1][2], b"DDNS recovered")

    def test_cache_skips_the_api_until_the_address_changes(self):
        self.run_ddns(CACHE_EXPIRATION="1h")
        self.fake.calls.clear()
        self.run_ddns(CACHE_EXPIRATION="1h")
        self.assertEqual(self.fake.calls, [])
        self.fake.ip[4] = "203.0.113.99"
        self.run_ddns(CACHE_EXPIRATION="1h")
        self.assertEqual(self.fake.contents("home.example.org"), ["203.0.113.99"])

    def test_delete_clears_the_cache_so_the_next_run_recreates(self):
        self.run_ddns(CACHE_EXPIRATION="1h")
        self.run_ddns("--delete", CACHE_EXPIRATION="1h")
        self.run_ddns(CACHE_EXPIRATION="1h")
        self.assertEqual(self.fake.contents("home.example.org"), ["203.0.113.7"])

    def test_dry_run_writes_and_sends_nothing(self):
        self.fake.add("home.example.org", "198.51.100.1")
        self.assertEqual(self.run_ddns("--dry-run", SHOUTRRR="ntfy://ntfy.example/t",
                                       WAF_LISTS=f"{ACCOUNT}/home"), 0)
        self.assertEqual((self.fake.writes, self.fake.posts), ([], []))
        self.assertIn("[dry run] update A home.example.org", self.output.getvalue())

    def test_notification_and_heartbeat_urls(self):
        self.run_ddns(SHOUTRRR="discord://tok@123 slack://hook:T-B-X@webhook telegram://1:abc@telegram?chats=5 "
                               "generic+https://hook.example/x",
                      HEALTHCHECKS="https://hc.example/uuid", UPTIMEKUMA="https://kuma.example/api/push/id?status=up")
        urls = [url for _, url, _ in self.fake.posts]
        for expected in ("https://discord.com/api/webhooks/123/tok", "https://hooks.slack.com/services/T/B/X",
                         "https://api.telegram.org/bot1:abc/sendMessage", "https://hook.example/x",
                         "https://hc.example/uuid"):
            self.assertIn(expected, urls)
        self.assertTrue(urls[-1].startswith("https://kuma.example/api/push/id?status=up&msg=OK"))

    def test_failure_pings_the_healthchecks_fail_url(self):
        self.fake.bad_token = True
        self.run_ddns(HEALTHCHECKS="https://hc.example/uuid")
        self.assertEqual(self.fake.posts[-1][1], "https://hc.example/uuid/fail")

    def killed_at(self, host_or_method, *flags, **settings):
        """Run, and stop dead at the first request to this host or with this method, as SIGKILL would."""
        class Killed(BaseException):
            pass

        def dying(method, url, *args, **kwargs):
            if method == host_or_method or urllib.parse.urlsplit(url).hostname == host_or_method:
                raise Killed
            return self.fake(method, url, *args, **kwargs)

        with mock.patch.object(ddns, "http_request", dying), self.assertRaises(Killed):
            self.run_ddns(*flags, **settings)

    def test_delete_killed_part_way_does_not_leave_the_cache_trusted(self):
        settings = {"CACHE_EXPIRATION": "6h", "SHOUTRRR": "ntfy://ntfy.example/t"}
        self.run_ddns(**settings)
        self.killed_at("ntfy.example", "--delete", **settings)
        self.assertEqual(self.fake.records, [])
        self.run_ddns(**settings)
        self.assertEqual(self.fake.contents("home.example.org"), ["203.0.113.7"])

    def test_update_killed_part_way_does_not_leave_the_cache_trusted(self):
        settings = {"CACHE_EXPIRATION": "6h", "SHOUTRRR": "ntfy://ntfy.example/t"}
        self.run_ddns(**settings)
        self.fake.ip[4] = "203.0.113.8"
        self.killed_at("ntfy.example", **settings)
        self.fake.ip[4] = "203.0.113.7"
        self.run_ddns(**settings)
        self.assertEqual(self.fake.contents("home.example.org"), ["203.0.113.7"])

    def test_unreadable_address_file_is_reported_not_a_crash(self):
        source = self.dir / "ips.txt"
        source.write_bytes(b"198.51.100.1 # caf\xe9\n")
        self.assertEqual(self.run_ddns(IP4_PROVIDER=f"file:{source}", SHOUTRRR="ntfy://ntfy.example/t"), 1)
        self.assertEqual(len(self.fake.posts), 1)

    def test_failed_uptime_kuma_push_is_logged(self):
        self.fake.statuses["kuma.example"] = 404
        self.assertEqual(self.run_ddns(UPTIMEKUMA="https://kuma.example/api/push/wrong"), 0)
        self.assertIn("Uptime Kuma ping failed: HTTP 404", self.output.getvalue())

    def test_configuration_error_is_notified_once_then_recovery(self):
        settings = {"SHOUTRRR": "ntfy://ntfy.example/t", "HEALTHCHECKS": "https://hc.example/uuid"}
        broken = {**settings, "CLOUDFLARE_API_TOKEN": None,
                  "CLOUDFLARE_API_TOKEN_FILE": str(self.dir / "rotated-away")}
        self.assertEqual(self.run_ddns(**broken), 1)
        self.assertEqual(self.run_ddns(**broken), 1)
        sent = [(url, body) for _, url, body in self.fake.posts]
        self.assertEqual([url for url, _ in sent],
                         ["https://ntfy.example/t", "https://hc.example/uuid/fail", "https://hc.example/uuid/fail"])
        self.assertNotIn(b"rotated-away", b"".join(body for _, body in sent))  # no settings text leaves the host
        self.assertEqual(self.run_ddns(**settings), 0)
        self.assertIn(b"DDNS recovered", [body for _, _, body in self.fake.posts])


class Settings(Case):
    def test_mistakes_stop_before_any_request(self):
        for bad in ({"TYPO": "1"}, {"IP4_PROVIDER": "magic"}, {"TTL": "5"}, {"PROXIED": "is(x"},
                    {"SHOUTRRR": "pager://x"}, {"MANAGED_RECORDS_COMMENT_REGEX": "^a$"},
                    {"CLOUDFLARE_API_TOKEN": None}, {"DOMAINS": "localhost"}):
            with self.subTest(bad=bad):
                self.assertEqual(self.run_ddns(**bad), 1)
                self.assertIn("configuration error", self.output.getvalue())
        self.assertEqual(self.fake.calls, [])

    def test_secrets_never_reach_the_output(self):
        token_file = self.dir / "token"
        token_file.write_text("Tk_SECRET\n# my ddns token\n", encoding="utf-8")
        for bad in ({"CLOUDFLARE_API_TOKEN": None, "CLOUDFLARE_API_TOKEN_FILE": str(token_file)},
                    {"CLOUDFLARE_API_TOKEN": "Tk_SECRET extra"},
                    {"SHOUTRRR": "discord.com/api/webhooks/1/Tk_SECRET"}):
            with self.subTest(bad=bad):
                self.assertEqual(self.run_ddns(**bad), 1)
                self.assertNotIn("SECRET", self.output.getvalue())
        config = self.dir / "typo.env"
        for line in ("CLOUDFLARE_API_TOKEN: Tk_SECRET", "Tk_SECRET"):
            with self.subTest(line=line):
                config.write_text(line + "\n", encoding="utf-8")
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(ddns.main([str(config)]), 1)
                self.assertNotIn("SECRET", output.getvalue())
                self.assertIn("typo.env:1:", output.getvalue())

    def test_go_duration_units(self):
        for text, value in (("1ns", 1e-9), ("100us", 1e-4), ("100µs", 1e-4), (".5h", 1800), ("1h30m", 5400)):
            self.assertAlmostEqual(ddns.seconds(text), value, msg=text)

    def test_env_file_quotes_and_comments(self):
        path = self.dir / "x.env"
        path.write_text('export SITE_NAME="My # home"\nTTL=60   # seconds\nEMAIL_TO=\n', encoding="utf-8")
        self.assertEqual(ddns.read_env_file(path), {"SITE_NAME": "My # home", "TTL": "60", "EMAIL_TO": ""})

    def test_expressions(self):
        atom = lambda name, args: args == ["yes"]
        for text, value in (("true && !false", True), ("x(yes) || x(no) && x(no)", True),
                            ("(x(yes) || x(no)) && x(no)", False), ("!(x(no))", True)):
            self.assertIs(ddns.evaluate(text, atom), value, text)
        for text in ("", "true true", "(true", "true;false"):
            self.assertRaises(ddns.Problem, ddns.evaluate, text, atom)


class Http(unittest.TestCase):
    """http_request itself, with only the socket replaced."""

    def test_ipv6_literal_hosts_without_a_port(self):
        for url, expected in (("http://[2001:db8::a]/ip", ("2001:db8::a", 80)),
                              ("https://[2001:db8::1]/ip", ("2001:db8::1", 443))):
            with self.subTest(url=url), mock.patch("socket.create_connection", side_effect=OSError("stop")) as connect:
                self.assertRaises(ddns.Problem, ddns.http_request, "GET", url, timeout=1)
                self.assertEqual(connect.call_args.args[0], expected)

    def test_malformed_urls_are_problems_that_hide_the_path(self):
        for url in ("http://127.0.0.1:not-a-port/SECRET", "http://[::1/SECRET", "http://127.0.0.1:9/SECRET x"):
            with self.subTest(url=url):
                with self.assertRaises(ddns.Problem) as raised:
                    ddns.http_request("GET", url, timeout=1)
                self.assertNotIn("SECRET", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
