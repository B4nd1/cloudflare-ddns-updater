#!/usr/bin/env python3
"""Keep Cloudflare DNS records and WAF lists pointed at this host's public IP.

Made for a systemd timer or cron. Standard library only.
"""
import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace

API = "https://api.cloudflare.com/client/v4"
DEFAULT_CONFIG = "~/.config/cloudflare-ddns.env"
TRACE_URLS = tuple(f"https://{host}/cdn-cgi/trace" for host in
                   ("api.cloudflare.com", "www.cloudflare.com", "connectivity.cloudflareclient.com"))
DOH_URL = "https://cloudflare-dns.com/dns-query"
RECORD_TYPE = {4: "A", 6: "AAAA"}
PREFIX_RANGE = {4: (8, 32), 6: (12, 128)}
DEFAULTS = {
    "CLOUDFLARE_API_TOKEN": "", "CLOUDFLARE_API_TOKEN_FILE": "",
    "DOMAINS": "", "IP4_DOMAINS": "", "IP6_DOMAINS": "",
    "IP4_PROVIDER": "cloudflare.trace", "IP6_PROVIDER": "cloudflare.trace",
    "IP4_DEFAULT_PREFIX_LEN": "32", "IP6_DEFAULT_PREFIX_LEN": "64",
    "IP4_DETECTION_FILTER": "keep-all", "IP6_DETECTION_FILTER": "keep-all",
    "PROXIED": "false", "TTL": "1", "RECORD_COMMENT": "", "MANAGED_RECORDS_COMMENT_REGEX": "",
    "WAF_LISTS": "", "WAF_LIST_DESCRIPTION": "", "WAF_LIST_ITEM_COMMENT": "",
    "MANAGED_WAF_LIST_ITEMS_COMMENT_REGEX": "",
    "CACHE_EXPIRATION": "6h", "DETECTION_TIMEOUT": "5s", "UPDATE_TIMEOUT": "30s",
    "HEALTHCHECKS": "", "UPTIMEKUMA": "", "SHOUTRRR": "", "SHOUTRRR_FILE": "",
    "EMAIL_TO": "", "SITE_NAME": "", "QUIET": "false",
}


class Problem(Exception):
    """An error whose message is meant for the user."""


def log(message):
    print(message, flush=True)


# --- settings ---------------------------------------------------------------

def evaluate(expression, atom=None):
    """Evaluate true/false, name(args), !, &&, || and parentheses. Never uses eval()."""
    compact = re.sub(r"\s", "", expression)
    tokens = re.findall(r"&&|\|\||!|[\w.-]+\([^()]*\)|[\w.-]+|\(|\)", compact)
    invalid = Problem(f"invalid expression: {expression!r}")
    if not tokens or "".join(tokens) != compact:
        raise invalid
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def advance():
        nonlocal position
        if position >= len(tokens):
            raise invalid
        position += 1
        return tokens[position - 1]

    def either():
        value = both()
        while peek() == "||":
            advance()
            value = both() or value
        return value

    def both():
        value = single()
        while peek() == "&&":
            advance()
            value = single() and value
        return value

    def single():
        token = advance()
        if token == "!":
            return not single()
        if token == "(":
            value = either()
            if advance() != ")":
                raise invalid
            return value
        if token in ("1", "t", "T", "true", "TRUE", "True"):
            return True
        if token in ("0", "f", "F", "false", "FALSE", "False"):
            return False
        name, paren, arguments = token.partition("(")
        if paren and atom:
            return atom(name, [a for a in arguments[:-1].split(",") if a])
        raise invalid

    result = either()
    if position != len(tokens):
        raise invalid
    return result


def normalize_name(name):
    name = name.strip().rstrip(".").lower()
    try:
        name = ".".join(p if p == "*" else p.encode("idna").decode() for p in name.split("."))
    except UnicodeError as error:
        raise Problem(f"invalid domain name {name!r}: {error}") from error
    if not re.fullmatch(r"(\*\.)?([a-z0-9_-]+\.)+[a-z0-9-]+", name):
        raise Problem(f"not a fully qualified domain name: {name!r}")
    return name


def split_list(text):
    """Split on commas that are not inside {}, [] or ()."""
    parts, depth, current = [], 0, ""
    for char in text:
        depth += (char in "{[(") - (char in "}])")
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += char
    return [p.strip() for p in [*parts, current] if p.strip()]


def parse_domain(entry):
    """'name' or 'name{hostid6=[::1,mac(00-11-22-33-44-55)]}' -> (name, host IDs)."""
    match = re.fullmatch(r"([^{}]+?)\s*(?:\{\s*hostid6\s*=\s*(.+?)\s*\})?", entry)
    if not match:
        raise Problem(f"cannot parse domain entry {entry!r}")
    name, hosts = match.groups()
    if hosts is None:
        return normalize_name(name), None
    if hosts.startswith("[") and hosts.endswith("]"):
        hosts = hosts[1:-1]
    ids = split_list(hosts)
    for host in ids:
        if host != "preserve" and not re.fullmatch(r"mac\(([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}\)", host):
            try:
                ipaddress.IPv6Address(host)
            except ValueError as error:
                raise Problem(f"invalid hostid6 {host!r}") from error
    if not ids:
        raise Problem(f"empty hostid6 in {entry!r}")
    return normalize_name(name), ids


def seconds(text):
    """Parse a Go-style duration such as 1h30m"""
    if text == "0":
        return 0.0
    units = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "μs": 1e-6, "ms": 0.001, "s": 1, "m": 60, "h": 3600}
    parts = re.findall(r"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)", text)
    if not parts or "".join(n + u for n, u in parts) != text:
        raise Problem(f"invalid duration {text!r} (examples: 30s, 10m, 6h)")
    return sum(float(n) * units[u] for n, u in parts)


def read_env_file(path):
    values = {}
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = line.strip().removeprefix("export ")
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not separator or key not in DEFAULTS:
            # Never quote the line: a mistyped one can hold the token.
            named = f" {key!r}" if re.fullmatch(r"[A-Z0-9_]+", key) else ""
            raise Problem(f"{path}:{number}: " + (f"unknown setting{named}" if separator else "expected KEY=value"))
        if value[:1] in ('"', "'"):
            end = value.find(value[0], 1)
            if end < 0:
                raise Problem(f"{path}:{number}: unterminated quote")
            value = value[1:end]
        else:
            value = re.split(r"(?:^|\s)#", value)[0].strip()
        values[key] = value
    return values


def read_settings(path, environ):
    values = dict(DEFAULTS)
    if path:
        values.update(read_env_file(path))
    values.update({key: environ[key] for key in DEFAULTS if key in environ})
    return values


def service_name(url):
    """The scheme of a notification URL. Any other part of the URL can be a secret."""
    match = re.match(r"([a-z][a-z0-9+.-]*)://", url)
    return match[1] if match else "(no scheme)"


def notification_urls(values):
    urls = values["SHOUTRRR"].split()
    if values["SHOUTRRR_FILE"]:
        lines = Path(values["SHOUTRRR_FILE"]).read_text(encoding="utf-8").splitlines()
        urls += [s.strip() for s in lines if s.strip() and not s.strip().startswith("#")]
    return urls


def load_config(values):
    token = values["CLOUDFLARE_API_TOKEN"]
    if values["CLOUDFLARE_API_TOKEN_FILE"]:
        token = Path(values["CLOUDFLARE_API_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
    if not token:
        raise Problem("CLOUDFLARE_API_TOKEN is not set")
    if not re.fullmatch(r"[!-~]+", token):
        raise Problem("the API token contains spaces, line breaks or non-ASCII characters")

    domains = {4: {}, 6: {}}
    for key, families in (("DOMAINS", (4, 6)), ("IP4_DOMAINS", (4,)), ("IP6_DOMAINS", (6,))):
        for entry in split_list(values[key]):
            name, hosts = parse_domain(entry)
            if hosts and key == "IP4_DOMAINS":
                raise Problem("hostid6 is not valid in IP4_DOMAINS")
            for family in families:
                merged = domains[family].setdefault(name, [])
                for host in (hosts if hosts and family == 6 else ["preserve"]):
                    if host not in merged:
                        merged.append(host)

    waf_lists = []
    for entry in split_list(values["WAF_LISTS"]):
        match = re.fullmatch(r"([0-9a-f]{32})/([a-z0-9_]{1,50})", entry)
        if not match:
            raise Problem(f"WAF_LISTS entry {entry!r} must be <account-id>/<list_name>")
        waf_lists.append(match.groups())
    if not (domains[4] or domains[6] or waf_lists):
        raise Problem("set DOMAINS, IP4_DOMAINS, IP6_DOMAINS or WAF_LISTS")

    providers, prefixes, filters = {}, {}, {}
    for family in (4, 6):
        spec = values[f"IP{family}_PROVIDER"]
        kind, _, argument = spec.partition(":")
        if not (spec in ("cloudflare.trace", "cloudflare.doh", "local", "static.empty", "none")
                or kind in ("local.iface", "url", "url.via4", "url.via6", "file", "static") and argument):
            raise Problem(f"unknown IP{family}_PROVIDER {spec!r}")
        providers[family] = spec
        low, high = PREFIX_RANGE[family]
        prefixes[family] = int(values[f"IP{family}_DEFAULT_PREFIX_LEN"])
        if not low <= prefixes[family] <= high:
            raise Problem(f"IP{family}_DEFAULT_PREFIX_LEN must be {low}-{high}")
        filters[family] = values[f"IP{family}_DETECTION_FILTER"]
        passes(filters[family], ipaddress.ip_address("192.0.2.1" if family == 4 else "2001:db8::1"))

    ttl = int(values["TTL"])
    if ttl != 1 and not 30 <= ttl <= 86400:
        raise Problem("TTL must be 1 (automatic) or 30-86400")

    patterns = {}
    for pattern_key, comment_key in (("MANAGED_RECORDS_COMMENT_REGEX", "RECORD_COMMENT"),
                                     ("MANAGED_WAF_LIST_ITEMS_COMMENT_REGEX", "WAF_LIST_ITEM_COMMENT")):
        patterns[pattern_key] = re.compile(values[pattern_key])
        if not patterns[pattern_key].search(values[comment_key]):
            raise Problem(f"{comment_key} must match {pattern_key}, or new entries would be orphaned")

    def proxied(domain):
        def atom(name, arguments):
            targets = [normalize_name(a) for a in arguments]
            if name == "is":
                return domain in targets
            if name == "sub":
                return any(domain.endswith("." + t) for t in targets)
            raise Problem(f"PROXIED supports is() and sub(), not {name}()")
        return evaluate(values["PROXIED"], atom)

    shoutrrr = notification_urls(values)
    for url in shoutrrr:
        scheme = service_name(url)
        if scheme not in ("discord", "slack", "telegram", "ntfy", "smtp") and not scheme.startswith("generic+"):
            raise Problem(f"unsupported notification service {scheme!r}")

    return SimpleNamespace(
        token=token, domains=domains, waf_lists=waf_lists, provider=providers, prefix=prefixes,
        filter=filters, ttl=ttl, proxied={n: proxied(n) for f in domains.values() for n in f},
        record_comment=values["RECORD_COMMENT"], record_regex=patterns["MANAGED_RECORDS_COMMENT_REGEX"],
        waf_description=values["WAF_LIST_DESCRIPTION"], waf_item_comment=values["WAF_LIST_ITEM_COMMENT"],
        waf_item_regex=patterns["MANAGED_WAF_LIST_ITEMS_COMMENT_REGEX"],
        cache_expiration=seconds(values["CACHE_EXPIRATION"]),
        detection_timeout=seconds(values["DETECTION_TIMEOUT"]),
        update_timeout=seconds(values["UPDATE_TIMEOUT"]),
        healthchecks=values["HEALTHCHECKS"], uptimekuma=values["UPTIMEKUMA"], shoutrrr=shoutrrr,
        email_to=values["EMAIL_TO"], site_name=values["SITE_NAME"], quiet=evaluate(values["QUIET"]),
        fingerprint=repr((sorted(values.items()), token, shoutrrr)),
    )


# --- HTTP and address detection ---------------------------------------------

def http_request(method, url, body=None, headers=None, timeout=30, family=None):
    """Return (status, body). family=4 or 6 forces that IP version."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise Problem("malformed URL") from error
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Problem("only http(s) URLs are supported")
    connection_class = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    # Binding to the wildcard of one family makes connections over the other fail.
    source = {4: ("0.0.0.0", 0), 6: ("::", 0)}.get(family)
    # InvalidURL and ValueError quote the URL or a header, either of which can hold a secret.
    invalid = f"{parts.hostname}: malformed URL or header"
    connection = None
    try:
        # Always pass a port: without one, http.client takes an IPv6 literal's last group as the port.
        connection = connection_class(parts.hostname, port or connection_class.default_port,
                                      timeout=timeout, source_address=source)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        connection.request(method, path, body=body, headers={"User-Agent": "cloudflare-ddns", **(headers or {})})
        response = connection.getresponse()
        return response.status, response.read()
    except http.client.InvalidURL as error:
        raise Problem(invalid) from error
    except (OSError, http.client.HTTPException) as error:  # before ValueError: certificate errors are both
        raise Problem(f"{parts.hostname}: {error}") from error
    except ValueError as error:
        raise Problem(invalid) from error
    finally:
        if connection:
            connection.close()


def to_interface(text, family, default_prefix):
    text = text.strip()
    try:
        interface = ipaddress.ip_interface(text if "/" in text else f"{text}/{default_prefix}")
    except ValueError as error:
        raise Problem(f"not an IP address: {text[:60]!r}") from error
    ip = interface.ip
    if (interface.version != family or ip.is_unspecified or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or getattr(ip, "ipv4_mapped", None)
            or interface.network.prefixlen < PREFIX_RANGE[family][0]):
        raise Problem(f"not a usable IPv{family} address: {text}")
    return interface


def cloudflare_trace(family, timeout):
    failures = []
    for url in TRACE_URLS:
        try:
            status, body = http_request("GET", url, timeout=timeout, family=family)
            match = re.search(rb"^ip=(\S+)$", body, re.MULTILINE)
            if status != 200 or not match:
                raise Problem(f"HTTP {status} without an ip= line")
            address = match[1].decode()
            to_interface(address, family, PREFIX_RANGE[family][1])
            return address
        except Problem as error:
            failures.append(str(error))
    raise Problem("; ".join(failures))


def cloudflare_doh(family, timeout):
    """Ask for 'whoami.cloudflare. CH TXT' over DNS-over-HTTPS."""
    name = b"".join(bytes([len(p)]) + p.encode() for p in ("whoami", "cloudflare")) + b"\0"
    query = struct.pack(">6H", 0, 0x0100, 1, 0, 0, 0) + name + struct.pack(">2H", 16, 3)
    headers = {"Content-Type": "application/dns-message", "Accept": "application/dns-message"}
    status, body = http_request("POST", DOH_URL, query, headers, timeout, family)

    def skip_name(offset):
        while True:
            length = body[offset]
            if length & 0xC0 == 0xC0:
                return offset + 2
            offset += 1 + length
            if length == 0:
                return offset

    try:
        questions, answers = struct.unpack_from(">2H", body, 4)
        offset = 12
        for _ in range(questions):
            offset = skip_name(offset) + 4
        for _ in range(answers):
            offset = skip_name(offset)
            record_type, _, _, length = struct.unpack_from(">HHIH", body, offset)
            offset += 10
            if status == 200 and record_type == 16:
                return body[offset + 1:offset + 1 + body[offset]].decode()
            offset += length
    except (IndexError, struct.error, UnicodeDecodeError) as error:
        raise Problem("unreadable DNS-over-HTTPS answer") from error
    raise Problem(f"DNS-over-HTTPS gave no address (HTTP {status})")


def local_address(family):
    """The source address used to reach Cloudflare. UDP connect sends no packets."""
    kind, remote = (socket.AF_INET, "1.1.1.1") if family == 4 else (socket.AF_INET6, "2606:4700:4700::1111")
    with socket.socket(kind, socket.SOCK_DGRAM) as sock:
        sock.connect((remote, 443))
        return sock.getsockname()[0]


def interface_addresses(name, family, timeout):
    try:
        output = subprocess.run(["ip", "-j", "address", "show", "dev", name], capture_output=True,
                                text=True, check=True, timeout=timeout).stdout
        entries = [a for link in json.loads(output) for a in link.get("addr_info", [])]
    except (subprocess.SubprocessError, ValueError) as error:
        raise Problem(f"cannot read interface {name}: {error}") from error
    wanted = "inet" if family == 4 else "inet6"
    return [a["local"] for a in entries if a.get("family") == wanted and a.get("scope") == "global"
            and not any(a.get(flag) for flag in ("temporary", "deprecated", "tentative"))]


def address_lines(text):
    return [s for s in (line.split("#")[0].strip() for line in text.splitlines()) if s]


def passes(expression, ip):
    if expression.strip() == "keep-all":
        return True

    def atom(name, arguments):
        if name != "addr-in" or len(arguments) != 1:
            raise Problem("detection filters support addr-in(prefix) only")
        try:
            network = ipaddress.ip_network(arguments[0], strict=False)
        except ValueError as error:
            raise Problem(f"invalid prefix {arguments[0]!r}") from error
        if network.version != ip.version:
            raise Problem(f"{arguments[0]} is the wrong IP family for this filter")
        return ip in network
    return evaluate(expression, atom)


def detect(config, family):
    """Return the addresses of one family, each with a prefix length."""
    spec, timeout = config.provider[family], config.detection_timeout
    kind, _, argument = spec.partition(":")
    if kind == "static.empty":
        return []
    if kind == "static":
        texts = argument.split(",")
    elif kind == "file":
        texts = address_lines(Path(argument).read_text(encoding="utf-8"))
    elif kind in ("url", "url.via4", "url.via6"):
        via = {"url.via4": 4, "url.via6": 6}.get(kind, family)
        status, body = http_request("GET", argument, timeout=timeout, family=via)
        if status != 200:
            raise Problem(f"the detection URL answered HTTP {status}")
        texts = address_lines(body.decode(errors="replace"))
    elif kind == "local":
        texts = [local_address(family)]
    elif kind == "local.iface":
        texts = interface_addresses(argument, family, timeout)
    elif kind == "cloudflare.doh":
        texts = [cloudflare_doh(family, timeout)]
    else:
        texts = [cloudflare_trace(family, timeout)]
    found = {to_interface(t, family, config.prefix[family]) for t in texts}
    if not found:
        raise Problem("no address found")
    kept = sorted(i for i in found if passes(config.filter[family], i.ip))
    if not kept:
        raise Problem(f"no detected address passes IP{family}_DETECTION_FILTER")
    return kept


def with_host_id(interface, host):
    """Combine the detected IPv6 prefix with a configured host ID."""
    if host == "preserve":
        return interface.ip
    length = interface.network.prefixlen
    if host.startswith("mac("):
        if length != 64:
            raise Problem(f"hostid6 {host} needs a /64 prefix, got /{length}")
        mac = bytes.fromhex(re.sub(r"[-:]", "", host[4:-1]))
        number = int.from_bytes(bytes([mac[0] ^ 2]) + mac[1:3] + b"\xff\xfe" + mac[3:], "big")
    else:
        number = int(ipaddress.IPv6Address(host))
        if number >> (128 - length):
            raise Problem(f"hostid6 {host} overlaps the /{length} prefix")
    return ipaddress.IPv6Address(int(interface.network.network_address) | number)


# --- Cloudflare -------------------------------------------------------------

def common(items, key, fallback):
    """Metadata for a new entry: inherit what the replaced entries agree on."""
    values = {item.get(key) for item in items}
    if len(values) == 1:
        value = values.pop()
        return fallback if value is None else value
    if values:
        log(f"warning: replaced entries disagree on {key}; using {fallback!r}")
    return fallback


class Updater:
    def __init__(self, config, dry_run=False, before_write=lambda: None):
        self.config, self.dry_run, self.before_write = config, dry_run, before_write
        self.changes, self.errors, self.zones = [], [], {}

    def call(self, method, path, params=None, data=None):
        url = API + path + (f"?{urllib.parse.urlencode(params)}" if params else "")
        body = None if data is None else json.dumps(data).encode()
        headers = {"Authorization": f"Bearer {self.config.token}", "Content-Type": "application/json"}
        attempts = 1 if method == "POST" else 3
        for attempt in range(1, attempts + 1):
            try:
                status, raw = http_request(method, url, body, headers, self.config.update_timeout)
                if status == 429 or status >= 500:
                    raise Problem(f"Cloudflare answered HTTP {status}")
                break
            except Problem:
                if attempt == attempts:
                    raise
                time.sleep(attempt)
        try:
            payload = json.loads(raw)
            succeeded = payload.get("success")
        except (ValueError, AttributeError) as error:
            raise Problem(f"unreadable answer from Cloudflare (HTTP {status})") from error
        if not succeeded:
            messages = "; ".join(" - ".join(str(part.get("message")) for part in [e, *(e.get("error_chain") or [])])
                                 for e in payload.get("errors") or [])
            raise Problem(messages or f"Cloudflare answered HTTP {status}")
        return payload

    def apply(self, description, method, path, data=None):
        """The only place that writes to Cloudflare."""
        if self.dry_run:
            log(f"[dry run] {description}")
            return None
        self.before_write()
        result = self.call(method, path, data=data).get("result")
        if isinstance(result, dict) and "operation_id" in result:
            self.wait_for(path.split("/rules/lists")[0], result["operation_id"])
        log(description)
        self.changes.append(description)
        return result

    def wait_for(self, account_path, operation):
        deadline = time.monotonic() + self.config.update_timeout
        while True:
            result = self.call("GET", f"{account_path}/rules/lists/bulk_operations/{operation}")["result"]
            if result["status"] == "completed":
                return
            if result["status"] == "failed":
                raise Problem(f"list operation failed: {result.get('error')}")
            if time.monotonic() > deadline:
                raise Problem("list operation did not finish in time")
            time.sleep(1)

    def zone_id(self, name):
        labels = name.removeprefix("*.").split(".")
        for start in range(len(labels) - 1):
            candidate = ".".join(labels[start:])
            if candidate not in self.zones:
                found = self.call("GET", "/zones", {"name": candidate})["result"]
                self.zones[candidate] = next((z["id"] for z in found if z["name"] == candidate), None)
            if self.zones[candidate]:
                return self.zones[candidate]
        raise Problem("no zone found; does the token cover this domain?")

    def sync_domain(self, name, family, targets):
        """Make the managed records of one name and type match the target addresses."""
        record_type = RECORD_TYPE[family]
        path = f"/zones/{self.zone_id(name)}/dns_records"
        found, page = [], 1
        while True:
            query = {"type": record_type, "name": name, "per_page": 100, "page": page}
            batch = self.call("GET", path, query)["result"]
            found += batch
            if len(batch) < 100:
                break
            page += 1
        # Records can be deleted below, so check name and type here too, not only in the query.
        owned = [r for r in found if r["name"].lower() == name and r["type"] == record_type
                 and self.config.record_regex.search(r.get("comment") or "")]
        present = {ipaddress.ip_address(r["content"]) for r in owned}
        missing = [t for t in targets if t not in present]
        stale = [r for r in owned if ipaddress.ip_address(r["content"]) not in targets]
        # Reuse stale records first: PATCH keeps their TTL, proxy status, comment and tags.
        for record, target in zip(stale, missing):
            self.apply(f"update {record_type} {name}: {record['content']} -> {target}", "PATCH",
                       f"{path}/{record['id']}", {"type": record_type, "name": name, "content": str(target)})
        for target in missing[len(stale):]:
            self.apply(f"create {record_type} {name}: {target}", "POST", path, {
                "type": record_type, "name": name, "content": str(target),
                "ttl": common(stale, "ttl", self.config.ttl),
                "proxied": common(stale, "proxied", self.config.proxied[name]),
                "comment": common(stale, "comment", self.config.record_comment)})
        for record in stale[len(missing):]:
            self.apply(f"delete {record_type} {name}: {record['content']}", "DELETE", f"{path}/{record['id']}")
        if not missing and not stale and not self.config.quiet:
            log(f"{record_type} {name} is up to date")

    def find_list(self, account, name):
        found = self.call("GET", f"/accounts/{account}/rules/lists")["result"]
        match = next((entry for entry in found if entry["name"] == name), None)
        if match and match["kind"] != "ip":
            raise Problem("the list exists but is not an IP list")
        return match

    def list_items(self, path):
        items, cursor = [], None
        while True:
            params = {"per_page": 500, **({"cursor": cursor} if cursor else {})}
            payload = self.call("GET", path, params)
            items += payload["result"]
            cursor = ((payload.get("result_info") or {}).get("cursors") or {}).get("after")
            if not cursor:
                return items

    def sync_list(self, account, name, detected):
        """Make managed WAF list items cover the detected ranges. Other families are left alone."""
        desired = {family: {i.network for i in found} for family, found in detected.items()}
        base = f"/accounts/{account}/rules/lists"
        existing = self.find_list(account, name)
        if not existing:
            if not any(desired.values()):
                return
            existing = self.apply(f"create WAF list {name}", "POST", base, {
                "name": name, "kind": "ip", "description": self.config.waf_description})
        path = f"{base}/{existing['id']}/items" if existing else None
        items = self.list_items(path) if path else []
        owned = [(i, ipaddress.ip_network(i["ip"], strict=False)) for i in items
                 if self.config.waf_item_regex.search(i.get("comment") or "")]
        new, old = [], []
        for family, targets in desired.items():
            mine = [(item, net) for item, net in owned if net.version == family]
            stale = [item for item, net in mine if not any(t.subnet_of(net) for t in targets)]
            comment = common(stale, "comment", self.config.waf_item_comment)
            new += [{"ip": str(t.network_address if t.num_addresses == 1 else t), "comment": comment}
                    for t in sorted(targets) if not any(t.subnet_of(net) for _, net in mine)]
            old += stale
        # Add before deleting so the list never stops covering this host.
        if new:
            self.apply(f"add to WAF list {name}: {', '.join(i['ip'] for i in new)}", "POST", path, new)
        if old:
            self.apply(f"remove from WAF list {name}: {', '.join(i['ip'] for i in old)}", "DELETE", path,
                       {"items": [{"id": i["id"]} for i in old]})
        if not new and not old and not self.config.quiet:
            log(f"WAF list {name} is up to date")

    def attempt(self, label, action, *arguments):
        """Run one resource; a failure is recorded and the others still run."""
        try:
            action(*arguments)
        except Problem as error:
            self.errors.append(f"{label}: {error}")

    def update(self, state):
        config, detected, targets = self.config, {}, {}
        for family in (4, 6):
            if config.provider[family] == "none" or not (config.domains[family] or config.waf_lists):
                continue
            try:
                found = detect(config, family)
                targets[family] = {
                    name: [i.ip for i in found] if family == 4 else
                    sorted({with_host_id(i, h) for i in found for h in hosts})
                    for name, hosts in config.domains[family].items()}
                detected[family] = found
            except (Problem, OSError, ValueError) as error:  # ValueError: a provider file that is not UTF-8
                self.errors.append(f"IPv{family} detection (records kept): {error}")

        key = hashlib.sha256(repr((config.fingerprint, detected)).encode()).hexdigest()
        age = time.time() - state.get("time", 0)
        if not self.errors and not self.dry_run and state.get("key") == key and 0 <= age < config.cache_expiration:
            if not config.quiet:
                log("addresses unchanged since the last check with Cloudflare")
            return

        for family, names in targets.items():
            for name, addresses in names.items():
                self.attempt(f"{RECORD_TYPE[family]} {name}", self.sync_domain, name, family, addresses)
        if detected:
            for account, name in config.waf_lists:
                self.attempt(f"WAF list {name}", self.sync_list, account, name, detected)
        state["key"], state["time"] = (None, 0) if self.errors else (key, time.time())

    def delete_list(self, account, name, families):
        existing = self.find_list(account, name)
        if not existing:
            return
        # Delete the whole list only when this setup owns all of it and could recreate it.
        if len(families) == 2 and not self.config.waf_item_regex.pattern:
            try:
                self.apply(f"delete WAF list {name}", "DELETE", f"/accounts/{account}/rules/lists/{existing['id']}")
                return
            except Problem as error:
                log(f"cannot delete WAF list {name} ({error}); emptying it instead")
        self.sync_list(account, name, {family: [] for family in families})

    def delete_all(self):
        families = [f for f in (4, 6) if self.config.provider[f] != "none"]
        for family in families:
            for name in self.config.domains[family]:
                self.attempt(f"{RECORD_TYPE[family]} {name}", self.sync_domain, name, family, [])
        for account, name in self.config.waf_lists:
            self.attempt(f"WAF list {name}", self.delete_list, account, name, families)


# --- notifications ----------------------------------------------------------

def post(url, body, headers):
    status, _ = http_request("POST", url, body, headers)
    if status >= 300:
        raise Problem(f"HTTP {status}")


def post_json(url, data):
    post(url, json.dumps(data).encode(), {"Content-Type": "application/json"})


def send_mail_smtp(parts, query, text):
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = text[:150], query["from"], query["to"]
    message.set_content(text)
    port, context = parts.port or 587, ssl.create_default_context()
    smtp = (smtplib.SMTP_SSL(parts.hostname, port, timeout=30, context=context) if port == 465
            else smtplib.SMTP(parts.hostname, port, timeout=30))
    with smtp:
        encrypted = port == 465
        if not encrypted:
            smtp.ehlo()
            if smtp.has_extn("starttls"):
                smtp.starttls(context=context)
                encrypted = True
        if parts.username:
            if not encrypted and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
                raise Problem("no STARTTLS offered; not sending the password unencrypted")
            smtp.login(urllib.parse.unquote(parts.username), urllib.parse.unquote(parts.password or ""))
        smtp.send_message(message)


def send_url(url, text):
    """Deliver one message to a Shoutrrr-style URL."""
    parts = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parts.query))
    address = parts.netloc.rpartition("@")[2]
    if parts.scheme == "discord":
        post_json(f"https://discord.com/api/webhooks/{address}/{parts.username}", {"content": text[:2000]})
    elif parts.scheme == "slack":
        tokens = (parts.password.split("-") if parts.username == "hook" and parts.password
                  else [address, *parts.path.strip("/").split("/")])
        if len(tokens) != 3:
            raise Problem("expected slack://hook:A-B-C@webhook")
        post_json("https://hooks.slack.com/services/" + "/".join(tokens), {"text": text})
    elif parts.scheme == "telegram":
        token = urllib.parse.unquote(parts.netloc.rpartition("@")[0])
        for chat in query["chats"].split(","):
            post_json(f"https://api.telegram.org/bot{token}/sendMessage", {"chat_id": chat, "text": text})
    elif parts.scheme == "ntfy":
        headers = {}
        if parts.username or parts.password:
            login = f"{urllib.parse.unquote(parts.username or '')}:{urllib.parse.unquote(parts.password or '')}"
            headers["Authorization"] = "Basic " + base64.b64encode(login.encode()).decode()
        post(f"https://{address}{parts.path}", text.encode(), headers)
    elif parts.scheme == "smtp":
        send_mail_smtp(parts, query, text)
    else:
        post(url.removeprefix("generic+"), text.encode(), {"Content-Type": "text/plain; charset=utf-8"})


def notify(config, message):
    """Send to every configured channel. False if any of them failed."""
    text = (f"{config.site_name}: " if config.site_name else "") + " ".join(message.split())
    delivered = True
    for url in config.shoutrrr:
        try:
            send_url(url, text)
        except (Problem, OSError, smtplib.SMTPException, ValueError, KeyError) as error:
            # A parse error can quote part of the URL, which holds the secret.
            detail = error if isinstance(error, (Problem, OSError)) else "malformed URL"
            log(f"{service_name(url)} notification failed: {detail}")
            delivered = False
    if config.email_to:
        try:
            subprocess.run(["mail", "-s", text[:150], config.email_to], input=text + "\n",
                           text=True, check=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as error:
            log(f"mail notification failed: {error}")
            delivered = False
    return delivered


def heartbeat(config, healthy, message):
    """Ping Healthchecks and Uptime Kuma on every run."""
    if config.healthchecks:
        try:
            parts = urllib.parse.urlsplit(config.healthchecks)
            if not healthy:
                parts = parts._replace(path=parts.path.rstrip("/") + "/fail")
            post(parts.geturl(), message.encode(), {})
        except (Problem, ValueError) as error:
            log(f"Healthchecks ping failed: {error if isinstance(error, Problem) else 'malformed URL'}")
    if config.uptimekuma:
        try:
            parts = urllib.parse.urlsplit(config.uptimekuma)
            query = dict(urllib.parse.parse_qsl(parts.query))
            query.update(status="up" if healthy else "down", msg=message[:200])
            status, _ = http_request("GET", parts._replace(query=urllib.parse.urlencode(query)).geturl())
            if status >= 300:
                raise Problem(f"HTTP {status}")
        except (Problem, ValueError) as error:
            log(f"Uptime Kuma ping failed: {error if isinstance(error, Problem) else 'malformed URL'}")


def report(config, updater, state):
    """Announce changes, and each outage once: when it starts and when it ends."""
    if updater.changes:
        notify(config, "DDNS: " + "; ".join(updater.changes))
    if updater.errors:
        if not state.get("failed") and notify(config, "DDNS failed: " + "; ".join(updater.errors)):
            state["failed"] = True
    elif state.get("failed") and notify(config, "DDNS recovered"):
        state["failed"] = False


def report_config_error(values, state):
    """Say that nothing is being updated. The details stay in the journal: they quote settings."""
    try:
        urls = notification_urls(values)
    except (OSError, ValueError):
        urls = values["SHOUTRRR"].split()
    channels = SimpleNamespace(
        shoutrrr=urls, email_to=values["EMAIL_TO"], site_name=values["SITE_NAME"],
        healthchecks=values["HEALTHCHECKS"], uptimekuma=values["UPTIMEKUMA"])
    message = "configuration error, see journalctl"
    if not state.get("failed") and notify(channels, "DDNS failed: " + message):
        state["failed"] = True
    heartbeat(channels, False, message)


def save_state(path, state):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state))
    except OSError as error:
        log(f"warning: cannot save the cache: {error}")


# --- entry point ------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Cloudflare DDNS updater")
    parser.add_argument("config", nargs="?", help=f"settings file (default: {DEFAULT_CONFIG})")
    parser.add_argument("--dry-run", action="store_true", help="show what would change, write nothing")
    parser.add_argument("--delete", action="store_true", help="delete the managed records and WAF items")
    args = parser.parse_args(argv)
    path = Path(args.config or DEFAULT_CONFIG).expanduser()
    values = config = None
    try:
        if not path.exists():
            if args.config:
                raise Problem(f"cannot read {path}")
            path = None  # settings then come from the environment
        values = read_settings(path, os.environ)
        config = load_config(values)
    except (Problem, OSError, ValueError, re.error) as error:
        log(f"configuration error: {error}")

    cache = Path(os.environ.get("XDG_CACHE_HOME") or "~/.cache").expanduser()
    state_file = cache / f"cloudflare-ddns-{hashlib.sha256(str(path).encode()).hexdigest()[:8]}.json"
    try:
        state = json.loads(state_file.read_text())
    except (OSError, ValueError):
        state = {}

    if config is None:
        if values and not args.dry_run:
            report_config_error(values, state)
            save_state(state_file, state)
        return 1

    def forget():
        # Saved before every write, so a run that is killed part way is not trusted by the next one.
        state.update(key=None, time=0)
        save_state(state_file, state)

    updater = Updater(config, args.dry_run, forget)
    if args.delete:
        updater.delete_all()
        state.update(key=None, time=0, failed=False)
    else:
        updater.update(state)
    for error in updater.errors:
        log(f"ERROR {error}")
    if not args.dry_run:
        report(config, updater, state)
        if not args.delete:
            heartbeat(config, not updater.errors, "; ".join(updater.errors) or "OK")
        save_state(state_file, state)
    return 1 if updater.errors else 0


if __name__ == "__main__":
    sys.exit(main())
