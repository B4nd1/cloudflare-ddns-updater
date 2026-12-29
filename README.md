# cloudflare-ddns

Keeps Cloudflare DNS records (and optionally WAF IP lists) pointed at this host's public IP.
One Python file, standard library only (tested with Python 3.12).

It follows the behaviour and setting names of
[favonia/cloudflare-ddns](https://github.com/favonia/cloudflare-ddns), and runs from cron or a
systemd timer instead of Docker.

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

## Create an API token

The script signs in to Cloudflare with an API token. The Global API Key does not work.

1. Open [API tokens](https://dash.cloudflare.com/?to=/:account/settings/profile/api-tokens) in the
   Cloudflare dashboard. You can also select your profile icon, **Settings**, **User settings**,
   **API credentials**, and then **API tokens**.
2. Select **Create token** and enter a name, such as `cloudflare-ddns`.
3. Under **Policies**, select the **Edit zone DNS** template.
4. Limit the zone policy to the zone of your domains. For `wg.example.hu`, the zone is `example.hu`.
5. If you set `WAF_LISTS`, add an account policy with **Account Filter Lists** set to **Edit**.
6. Leave **Client IP address filtering** empty. Your public IP address changes, and a filter would
   then block the script.
7. For **Token expiration**, select **No expiration**. If you choose a date, create a new token
   before that date, or the script stops updating.
8. Select **Continue to summary**, check the permissions, and then select **Create token**.
9. Copy the token. Cloudflare shows it only once.
10. Paste the token into the [settings file](#set-up-the-script-and-the-settings-file) after
    `CLOUDFLARE_API_TOKEN=`.

Give the token these permissions and no others:

| Setting you use | Permission | Level | Limit to |
| -- | -- | -- | -- |
| `DOMAINS`, `IP4_DOMAINS`, or `IP6_DOMAINS` | Zone, **DNS** | **Edit** | The zones of your domains |
| `WAF_LISTS` | Account, **Account Filter Lists** | **Edit** | The account that owns the list |

Some Cloudflare pages call the **Edit** level **Write**.

## Set up the script and the settings file

The script runs from the project folder, so there is nothing to install, and a `git pull` updates
it. The examples use `~/cloudflare-ddns-updater` as the project folder.

The settings file is `~/.config/cloudflare-ddns.env`, in the home folder of the user that runs the
script. For the user `alice`, that is `/home/alice/.config/cloudflare-ddns.env`.

- The script does **not** read a `cloudflare-ddns.env` in the project folder.
- Cron or the systemd timer must run as the user who owns the file. If root runs the script, it
  reads `/root/.config/cloudflare-ddns.env`.
- To use a file in another place, give its path, such as `./ddns.py /etc/cloudflare-ddns.env`.
  Add the same path to the crontab line.

Run these commands on the server:

```bash
git clone https://github.com/B4nd1/cloudflare-ddns-updater.git ~/cloudflare-ddns-updater
cd ~/cloudflare-ddns-updater
mkdir -p ~/.config
# Overwrites an existing settings file.
install -m 600 cloudflare-ddns.env.example ~/.config/cloudflare-ddns.env
nano ~/.config/cloudflare-ddns.env
./ddns.py --dry-run
```

Set at least the token and `DOMAINS`. Read the `--dry-run` output before you schedule the script.

### Test the Edit permission

`--dry-run` only reads from Cloudflare, and so does a run that finds your records up to date. A
token that can only read passes both, and then fails when your address changes.

Create a test record under a name that you do not use:

```bash
DOMAINS=ddns-test.example.hu ./ddns.py
```

The output has a line such as `create A ddns-test.example.hu: 203.0.113.7`. Then delete the
`ddns-test` record in the Cloudflare dashboard. If you see an `ERROR` line instead, check the
permissions of the token.

## Run with cron

Open your crontab. Do not use `sudo`, so that the job runs as your user and reads your settings
file.

```bash
crontab -e
```

Add this line to run the script every 5 minutes:

```
*/5 * * * * $HOME/cloudflare-ddns-updater/ddns.py 2>&1 | logger -t cloudflare-ddns
```

After 5 minutes, read the log:

```bash
journalctl -t cloudflare-ddns -n 50
```

## Run with systemd instead

Use a systemd timer if you want one of these:

- The first run after boot waits for the network.
- Two runs never overlap.
- Failed runs appear in `systemctl --failed`.
- The records are deleted on shutdown.

Use cron or the timer, not both. If you switch from cron, remove the crontab line.

The units run `/usr/local/bin/cloudflare-ddns`. The first command below makes that path a link to
the script in the project folder, so that a `git pull` updates the service too. Run the commands in
the project folder:

```bash
sudo ln -sf "$PWD/ddns.py" /usr/local/bin/cloudflare-ddns
sudo cp systemd/cloudflare-ddns@.service systemd/cloudflare-ddns@.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cloudflare-ddns@$USER.timer
```

The name after `@` is the user that the script runs as. The service reads the settings file of that
user.

Check that it runs:

```bash
systemctl list-timers 'cloudflare-ddns@*'
journalctl -u cloudflare-ddns@$USER -n 50
systemctl --failed
```

To run once now, use `sudo systemctl start cloudflare-ddns@$USER.service`.

### Delete records on shutdown (optional)

The cleanup unit also deletes the records on every reboot. The next run creates them again with the
`PROXIED`, `TTL`, and `RECORD_COMMENT` settings.

```bash
sudo cp systemd/cloudflare-ddns-cleanup@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cloudflare-ddns-cleanup@$USER.service
```

## Fix a failing run

Changes to the settings file apply on the next run. To compare with Cloudflare without the cache,
use `CACHE_EXPIRATION=0 ./ddns.py`.

| Message | What to do |
| -- | -- |
| `CLOUDFLARE_API_TOKEN is not set` | Check that `~/.config/cloudflare-ddns.env` exists for the user that runs the script, and that the token follows `CLOUDFLARE_API_TOKEN=`. |
| `Invalid access token` or `Authentication error` | Check the token and its permissions. |
| `no zone found; does the token cover this domain?` | Check the domain name and the zones of the token. If both are correct, add the permission Zone, **Zone**, **Read**. |
| `IPv6 detection (records kept)` | If the host has no IPv6, set `IP6_PROVIDER=none`. |
| `unknown setting 'NAME'` | Check the spelling in the [reference](docs/reference.md). Names from the old bash script do not work. |
| `the API token contains spaces, line breaks or non-ASCII characters` | Leave only the token in the value or the token file. |

## Update

```bash
cd ~/cloudflare-ddns-updater
git pull
```

The next run uses the new code. Nothing pulls automatically. If you use systemd and a unit file
changed, copy it again and run `sudo systemctl daemon-reload`.

## Uninstall

If you use cron, remove the line with `crontab -e`. Then delete the project folder.

If you use systemd and enabled the cleanup unit, stop it first. **Stopping it deletes the managed
records.**

```bash
sudo systemctl disable --now cloudflare-ddns-cleanup@$USER.service
```

Then remove the timer, the units, and the link:

```bash
sudo systemctl disable --now cloudflare-ddns@$USER.timer
sudo rm /usr/local/bin/cloudflare-ddns /etc/systemd/system/cloudflare-ddns*
sudo systemctl daemon-reload
```

After that, delete the project folder. The settings file stays in `~/.config`. It holds your token,
so delete it if you no longer need it.

## Differences from favonia/cloudflare-ddns

| favonia | Here |
| -- | -- |
| `UPDATE_CRON`, `UPDATE_ON_START` | your crontab or the timer unit |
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
