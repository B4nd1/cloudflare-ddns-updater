# How it works

This page explains what one run does and why. For settings, see the [reference](reference.md).

## One run

1. The script reads the settings. A mistake stops the run before any request to Cloudflare.
2. It detects the IPv4 and IPv6 addresses.
3. It compares the settings and addresses with the cache. If nothing changed, it makes no API call.
4. Otherwise it brings each record and WAF list to the wanted state.
5. It sends notifications and heartbeats, and saves the cache.

## A failed detection keeps the records

A detection service that is down says nothing about your address. If detection of one family fails,
the script leaves the records of that family as they are, updates the other family, and reports the
failure. To remove records on purpose, use `static.empty`.

The same rule applies to single domains and lists. One failure does not stop the others.

## Which records the script owns

A record is **managed** if its name and type match a configured domain and its comment matches
`MANAGED_RECORDS_COMMENT_REGEX`. The regular expression is empty by default, so every `A` or `AAAA`
record under a configured name is managed. The script **deletes** managed records that point at a
different address. If you keep several records under one name, set `RECORD_COMMENT` and the regular
expression before the first run.

For each name, the script works in this order:

1. It keeps the records that already point at a detected address.
2. It changes outdated records to the missing addresses. The TTL, proxy status, comment, and tags
   survive the change.
3. It creates records for the addresses that are still missing.
4. It deletes the outdated records that are left.

## WAF lists

By default every item in a configured list is managed. The script **removes** items that you added
yourself if they belong to a detected IP family and do not cover your address. To keep them, set
`WAF_LIST_ITEM_COMMENT` and `MANAGED_WAF_LIST_ITEMS_COMMENT_REGEX`.

The script adds the ranges that no managed item covers, and then removes the managed items that
cover no detected range. Because it adds first, the list never stops covering your host. A wider
managed range, such as a `/24`, counts as cover, so the script does not add the single address
inside it.

`--delete` removes a whole list only if the script manages both families and no
`MANAGED_WAF_LIST_ITEMS_COMMENT_REGEX` is set. Otherwise it removes only the managed items.

## The cache

With a run every 5 minutes, the script would ask the Cloudflare API almost 288 times a day whether
anything changed. The cache stores a hash of the settings and detected addresses after a successful run. While the
hash matches and is younger than `CACHE_EXPIRATION`, the script skips the API.

The cost is that a change made in the Cloudflare dashboard can stay for up to 6 hours.

The script clears the cache before every write to Cloudflare, and after a failed run. If a run is
killed while it changes records, for example at shutdown, the next run checks Cloudflare again.

## Notifications once per outage

A broken token would otherwise send a message every 5 minutes. The script remembers that it reported
an outage and sends the next message when a run succeeds again. Healthchecks and Uptime Kuma get a
ping on every run, because they detect a host that stopped running the script at all.

## Secrets in the journal

Error messages end up in `journalctl`. When the script cannot parse a settings line, it names the
file and line number and does not quote the line. When it rejects a URL or an HTTP header, it does
not quote that either. A configuration error goes to your notification channels without details.
