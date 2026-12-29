# Reference

Facts about `cloudflare-ddns` for lookup. For installation, see [the README](../README.md). For the
reasons behind the behaviour, see [How it works](how-it-works.md).

## Command

```
./ddns.py [config] [--dry-run] [--delete]
```

Run it from the project folder. With the link for systemd, the name `cloudflare-ddns` works from
any folder.

| Argument | Effect |
| -- | -- |
| `config` | Settings file. The default is `~/.config/cloudflare-ddns.env`. |
| `--dry-run` | Reads from Cloudflare and logs what would change. Writes nothing, sends nothing, ignores the cache. |
| `--delete` | Deletes the managed records and WAF items. |

| Exit code | Meaning |
| -- | -- |
| 0 | The run had no errors. With `--dry-run`, changes can still be pending. |
| 1 | A configuration error, a failed address detection, or a failed record or list. |

A failed notification is logged and does not change the exit code.

## Files

| Path | Content |
| -- | -- |
| `~/.config/cloudflare-ddns.env` | Settings. `~` is the home folder of the user that runs the script. A `cloudflare-ddns.env` in the project folder is not read. |
| `~/.cache/cloudflare-ddns-<hash>.json` | Cache and outage state. The hash comes from the settings file path. `XDG_CACHE_HOME` replaces `~/.cache`. |
| `ddns.py` in the project folder | The script. |
| `/usr/local/bin/cloudflare-ddns` | Link to `ddns.py`. Only the systemd units need it. |

## Settings file format

- Each line is `KEY=value`. A leading `export ` is allowed.
- A line that starts with `#` is a comment. A `#` after a space also starts a comment.
- Quote a value with `"` or `'` to keep a `#` in it.
- The file is UTF-8.
- An unknown key is an error.
- Environment variables with the same names override the file.
- If the default file does not exist, the script reads all settings from the environment.

## Settings

### Token

| Key | Default | Meaning |
| -- | -- | -- |
| `CLOUDFLARE_API_TOKEN` | | API token. Printable ASCII with no spaces. |
| `CLOUDFLARE_API_TOKEN_FILE` | | File that holds only the token. If set, it replaces `CLOUDFLARE_API_TOKEN`. |

DNS records need the zone permission **DNS Edit**. WAF lists need the account permission
**Account Filter Lists Edit**. To create the token, follow
[Create an API token](../README.md#create-an-api-token).

### Domains

Set at least one of `DOMAINS`, `IP4_DOMAINS`, `IP6_DOMAINS`, or `WAF_LISTS`.

| Key | Manages |
| -- | -- |
| `DOMAINS` | `A` and `AAAA` records |
| `IP4_DOMAINS` | `A` records |
| `IP6_DOMAINS` | `AAAA` records |

Each value is a comma-separated list of full domain names. Wildcards (`*.example.hu`) and
international names work. The script finds the zone.

In `DOMAINS` and `IP6_DOMAINS`, a name can carry host IDs. A host ID replaces the host part of the
detected IPv6 address, so that a record points at another device in your prefix.

```
IP6_DOMAINS=nas.example.hu{hostid6=[::1,mac(00-11-22-33-44-55)]}
```

| Host ID | Result |
| -- | -- |
| An IPv6 address such as `::1` | Detected prefix plus this host part |
| `mac(00-11-22-33-44-55)` | Detected prefix plus the EUI-64 ID of the MAC address. Needs a /64 prefix. |
| `preserve` | The detected address |

### Address sources

`IP4_PROVIDER` and `IP6_PROVIDER` default to `cloudflare.trace`.

| Value | Source |
| -- | -- |
| `cloudflare.trace` | The `/cdn-cgi/trace` page of three Cloudflare hosts, tried in order |
| `cloudflare.doh` | A `whoami.cloudflare` query over DNS-over-HTTPS |
| `local` | The source address this host uses to reach Cloudflare. Behind NAT, that is a private address. |
| `local.iface:eth0` | Global addresses of the interface, without temporary, deprecated, or tentative ones. Linux only. |
| `url:https://...` | A web page with one address per line |
| `url.via4:https://...` | The same, fetched over IPv4 |
| `url.via6:https://...` | The same, fetched over IPv6 |
| `file:/path` | A file with one address per line |
| `static:1.2.3.4,5.6.7.8` | The listed addresses |
| `static.empty` | No address. The script **deletes** the managed records and WAF items of this family. |
| `none` | The script leaves this family alone. |

A `#` starts a comment in `url:` and `file:` sources. An address can carry a prefix length
(`2001:db8::1/56`). The script rejects unspecified, loopback, link-local, multicast, and
IPv4-mapped addresses.

| Key | Default | Meaning |
| -- | -- | -- |
| `IP4_DEFAULT_PREFIX_LEN` | `32` | Prefix length (8 to 32) of an address that has none. |
| `IP6_DEFAULT_PREFIX_LEN` | `64` | Prefix length (12 to 128) of an address that has none. Host IDs and WAF lists use it. |
| `IP4_DETECTION_FILTER` | `keep-all` | Which detected addresses to use. |
| `IP6_DETECTION_FILTER` | `keep-all` | The same for IPv6. |

A filter combines `addr-in(prefix)` with `!`, `&&`, `||`, and parentheses. For example,
`!addr-in(fc00::/7)` drops private IPv6 addresses.

### Records

`PROXIED`, `TTL`, and `RECORD_COMMENT` apply to records that the script creates. Existing records
keep their own values.

| Key | Default | Meaning |
| -- | -- | -- |
| `PROXIED` | `false` | `true`, `false`, or an expression of `is(name)` and `sub(name)`. `sub` matches subdomains, not the name itself. |
| `TTL` | `1` | Seconds (30 to 86400). `1` means automatic. |
| `RECORD_COMMENT` | | Comment on new records. |
| `MANAGED_RECORDS_COMMENT_REGEX` | | The script touches only records whose comment matches this Python regular expression. `RECORD_COMMENT` must match too. Empty matches every record. |

### WAF lists

| Key | Default | Meaning |
| -- | -- | -- |
| `WAF_LISTS` | | Comma-separated `<account-id>/<list_name>`. The script creates a missing list. |
| `WAF_LIST_DESCRIPTION` | | Description of a new list. |
| `WAF_LIST_ITEM_COMMENT` | | Comment on new list items. |
| `MANAGED_WAF_LIST_ITEMS_COMMENT_REGEX` | | The script touches only items whose comment matches. `WAF_LIST_ITEM_COMMENT` must match too. |

### Timing and output

A duration is `0` or numbers with the units `ns`, `us`, `ms`, `s`, `m`, or `h`, such as `1h30m`.

| Key | Default | Meaning |
| -- | -- | -- |
| `CACHE_EXPIRATION` | `6h` | How long unchanged addresses skip the Cloudflare API. `0` checks on every run. |
| `DETECTION_TIMEOUT` | `5s` | Timeout of each detection request. |
| `UPDATE_TIMEOUT` | `30s` | Timeout of each Cloudflare request, and of the wait for a list operation. |
| `QUIET` | `false` | Hides the "up to date" and "unchanged" lines. |

After a connection error, HTTP 429, or a server error, the script tries a Cloudflare read, update,
or delete up to three times in total. It does not repeat a create.

### Notifications

| Key | Meaning |
| -- | -- |
| `SHOUTRRR` | Space-separated service URLs. |
| `SHOUTRRR_FILE` | File with one service URL per line. Adds to `SHOUTRRR`. |
| `EMAIL_TO` | Recipient for the local `mail` command. |
| `SITE_NAME` | Prefix of every message. |
| `HEALTHCHECKS` | Healthchecks ping URL. The script adds `/fail` after a failed run. |
| `UPTIMEKUMA` | Uptime Kuma push URL. The script sets `status` and `msg`. |

| Service | URL |
| -- | -- |
| Discord | `discord://token@webhook-id` |
| Slack | `slack://hook:A-B-C@webhook` |
| Telegram | `telegram://token@telegram?chats=123,456` |
| ntfy | `ntfy://ntfy.sh/topic` or `ntfy://user:password@host/topic`. Always HTTPS. |
| Email | `smtp://user:password@host:587/?from=a@example.hu&to=b@example.hu` |
| Any webhook | `generic+https://example.hu/hook`. The message is the plain-text body. |

In `smtp://` URLs, percent-encode special characters in the user name and password, and write `+`
in an email address as `%2B`. Port 465 uses TLS. Other ports use STARTTLS if the server offers it.
The script never sends a password unencrypted to a remote host.

| Event | `SHOUTRRR` and `EMAIL_TO` | `HEALTHCHECKS` and `UPTIMEKUMA` |
| -- | -- | -- |
| A record or list changes | A message that lists the changes | Success ping |
| A run fails | One message per outage | Failure ping on every run |
| The next run succeeds | A recovery message | Success ping |
| Nothing changes | Nothing | Success ping |
| `--delete` | A message that lists the changes | Nothing |
| `--dry-run` | Nothing | Nothing |

A configuration error sends the text "configuration error, see journalctl" and no details. If the
script cannot parse the settings file, it does not know the channels and sends nothing.

## systemd units

| Unit | Behaviour |
| -- | -- |
| `cloudflare-ddns@USER.service` | One run as `USER`, with the default settings file. systemd stops a run after 10 minutes. |
| `cloudflare-ddns@USER.timer` | Starts the service 30 seconds after boot, then 5 minutes after each run ends. |
| `cloudflare-ddns-cleanup@USER.service` | Optional. Runs `--delete` when the unit stops: at shutdown, at reboot, and on `systemctl stop` or `restart`. |
