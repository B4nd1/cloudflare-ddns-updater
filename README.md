# cloudflare-ddns

Keeps Cloudflare DNS records (and optionally WAF IP lists) pointed at this host's public IP.
One Python file, standard library only (tested with Python 3.12).

It follows the behaviour and setting names of
[favonia/cloudflare-ddns](https://github.com/favonia/cloudflare-ddns), and runs from a systemd timer
or cron instead of Docker.

- Updates `A` and `AAAA` records for several names, including wildcards and international names.
- Keeps the TTL, proxy setting, and comment of existing records.
- Updates Cloudflare WAF IP lists.
- Finds your address through Cloudflare, a network interface, a URL, a file, or a fixed value.
- Notifies Discord, Slack, Telegram, ntfy, email, webhooks, Healthchecks, or Uptime Kuma.
- Shows pending changes with `--dry-run`.

## Documentation

- [Reference](docs/reference.md): command, settings, address sources, notification URLs.
- [How it works](docs/how-it-works.md): which records the script changes, the cache, outages.

The script **deletes** `A` and `AAAA` records under your domain names that point somewhere else. If
one name has several records that you want to keep, set `RECORD_COMMENT` and
`MANAGED_RECORDS_COMMENT_REGEX` first. WAF list items follow
[the same rule](docs/how-it-works.md#waf-lists).

## Install with systemd

Create an API token in the Cloudflare dashboard with the **Edit zone DNS** template. Then run these
commands on the server, in the project folder.

```bash
sudo install -m 755 ddns.py /usr/local/bin/cloudflare-ddns
sudo cp systemd/cloudflare-ddns@.service systemd/cloudflare-ddns@.timer /etc/systemd/system/
mkdir -p ~/.config
install -m 600 cloudflare-ddns.env.example ~/.config/cloudflare-ddns.env
nano ~/.config/cloudflare-ddns.env
cloudflare-ddns --dry-run
sudo systemctl daemon-reload
sudo systemctl enable --now cloudflare-ddns@$USER.timer
```

Read the `--dry-run` output before you enable the timer. The name after `@` is the user that the
script runs as.

## Cron instead

```
*/5 * * * * /usr/local/bin/cloudflare-ddns 2>&1 | logger -t cloudflare-ddns
```

## Delete records on shutdown (optional)

The cleanup unit also deletes the records on every reboot. The next run creates them again with the
`PROXIED`, `TTL`, and `RECORD_COMMENT` settings.

```bash
sudo cp systemd/cloudflare-ddns-cleanup@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cloudflare-ddns-cleanup@$USER.service
```

## Check that it runs

```bash
systemctl list-timers 'cloudflare-ddns@*'
journalctl -u cloudflare-ddns@$USER -n 50
systemctl --failed
```

To run once now, use `sudo systemctl start cloudflare-ddns@$USER.service`. To compare with
Cloudflare without the cache, use `CACHE_EXPIRATION=0 cloudflare-ddns`.

## Fix a failing run

Changes to the settings file apply on the next run. You do not need to reload systemd.

| Message | What to do |
| -- | -- |
| `Invalid access token` or `Authentication error` | Check the token and its permissions. |
| `no zone found; does the token cover this domain?` | Check the domain name and the zones of the token. |
| `IPv6 detection (records kept)` | If the host has no IPv6, set `IP6_PROVIDER=none`. |
| `unknown setting 'NAME'` | Check the spelling in the [reference](docs/reference.md). Names from the old bash script do not work. |
| `the API token contains spaces, line breaks or non-ASCII characters` | Leave only the token in the value or the token file. |

## Update

```bash
sudo install -m 755 ddns.py /usr/local/bin/cloudflare-ddns
```

If a unit file changed, copy it again and run `sudo systemctl daemon-reload`.

## Uninstall

If you enabled the cleanup unit, stop it first. **Stopping it deletes the managed records.**

```bash
sudo systemctl disable --now cloudflare-ddns-cleanup@$USER.service
```

Then remove the timer and the script.

```bash
sudo systemctl disable --now cloudflare-ddns@$USER.timer
sudo rm /usr/local/bin/cloudflare-ddns /etc/systemd/system/cloudflare-ddns*
sudo systemctl daemon-reload
```

## Differences from favonia/cloudflare-ddns

| favonia | Here |
| -- | -- |
| `UPDATE_CRON`, `UPDATE_ON_START` | the timer unit or your crontab |
| `DELETE_ON_STOP` | the cleanup unit, or `--delete` |
| `TZ`, `EMOJI` | system time zone, no emoji |
| `SHOUTRRR` (many services) | Discord, Slack webhook, Telegram, ntfy, SMTP, `generic+http(s)` |
| IDNA 2008 domain names | Python's IDNA 2003 codec |
| Go regular expressions | Python regular expressions |
| `local.iface` uses all global addresses | skips temporary and deprecated ones |
| tags on newly created records | not copied (updates keep them) |

Added here: `--dry-run`, `EMAIL_TO` (local `mail`), `SITE_NAME`, and one failure notification
per outage followed by a recovery notice.

## Test

```bash
python3 -m unittest -v
```
