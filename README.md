# LightDNS

A small DNS blocker, cache, and authoritative zone manager with a web dashboard.

![LightDNS dashboard](docs/dashboard.png)

## Install

Download the latest release from [GitHub Releases](https://github.com/wavedevgit/lightdns/releases):

```sh
# amd64
curl -LO https://github.com/wavedevgit/lightdns/releases/latest/download/lightdns-linux-amd64.tar.gz
curl -LO https://github.com/wavedevgit/lightdns/releases/latest/download/lightdns-linux-amd64.tar.gz.sha256
sha256sum -c lightdns-linux-amd64.tar.gz.sha256
tar -xzf lightdns-linux-amd64.tar.gz
cd lightdns-linux-amd64
sudo ./install.sh
lightdns-run

# arm64: use lightdns-linux-arm64.tar.gz
```

Dashboard: `http://127.0.0.1:8080`

<details>
<summary>Build from source</summary>

```sh
git clone https://github.com/wavedevgit/lightdns.git
cd lightdns
./build.sh
sudo ./install.sh
lightdns-run
```

</details>

## Test DNS

```sh
dig @127.0.0.1 example.com A
```

For a custom port:

```sh
dig @127.0.0.1 -p 1053 example.com A
```

## Configuration

- Base config: `/etc/lightdns/config.yaml`
- SQLite database: `/var/lib/lightdns/lightdns.db`
- Example: [`config.example.yaml`](config.example.yaml)

YAML is imported only when the database is first initialized. SQLite becomes the authoritative source for settings, users, sessions, zones, records, and audit history after that import. Existing `/var/lib/lightdns/state.yaml` files are detected during upgrades and imported before the base config.

The installer securely prompts for the first administrator username and password. Additional users and managed zones are available through the `/api/users` and `/api/zones` management APIs.

For Compose, initialize the database once, remove the password file, and then start the normal service:

```sh
printf '%s' 'replace-with-a-strong-password' > admin-password.txt
chmod 600 admin-password.txt
docker compose --profile setup run --rm lightdns-init
rm admin-password.txt
docker compose up -d lightdns
```

The setup container also imports an existing v1 Compose volume from `/var/lib/lightdns/config.yaml`. That import happens only while creating the SQLite database; subsequent starts use SQLite.

Set `upstreams: []` to answer only custom DNS records. Unknown names return `NXDOMAIN`.

Managed active zones are fully authoritative and return SOA-backed `NXDOMAIN` and `NODATA` responses. Pending, rejected, and suspended zones are not served.

### Default blocklists and categories

New configurations use these editable sources by default:

- [StevenBlack base hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts)
- [StevenBlack base + adult hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts)
- [HaGeZi Threat Intelligence Feed](https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif-onlydomains.txt)

These defaults include adult-content filtering. Replace `blocklists.urls` with your preferred sources, or set it to `[]` for a resolver without downloaded blocklists. To disable all blocking, also empty `blocking.denylist` and `blocklists.files`. Existing SQLite settings are **not** overwritten on upgrade.

`GET /api/blocklist?domain=example.com` returns the effective blocking decision, category, matched domain, explanation, and recognized source URLs. On the dashboard listener, it requires an authenticated session. On the optional public notice listeners, it is read-only and unauthenticated so the page can classify its hostname. It never returns the whole blocklist, private file paths, credentials, or settings, and never downloads a URL supplied by the caller.

Example response:

```json
{
  "domain": "ads.example",
  "blocked": true,
  "allowed": false,
  "matched_domain": "ads.example",
  "category": "mixed",
  "label": "Ads / Tracking / Threats",
  "explanation": "StevenBlack's base entries mix advertising, tracking and threats; no more specific category is provided.",
  "sources": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"]
}
```

Category IDs are `adult`, `threat`, `mixed`, `custom`, `allowed`, and `unlisted`. Categories come from membership in the **configured, successfully loaded** sources, not hostname guesses or live third-party lookups. Adult classification subtracts the base list from its adult variant; if the base list is not configured, the adult variant's mixed entries are not assumed to be adult content. HaGeZi matches take precedence when an entry occurs in several sources. Source recognition uses the exact URLs above; other URLs and local rules receive the `custom` category. Matching (including parent domains and allow rules) follows the resolver's existing precedence. Reloads replace blocking decisions and categories together; failed refreshes retain the previous snapshot.

### Optional blocked-domain notice

**Resolver-only installations do not need to enable this.** Both notice listeners are empty (disabled) by default and are separate from the dashboard, session APIs, and DoH endpoint. Configure them in **System → Blocked-domain page**, or import the following settings when initializing a new database:

```yaml
block_page:
  listen: "192.0.2.10:80"       # replace with an address assigned to this host
  https_listen: "192.0.2.10:443" # optional; leave empty for HTTP only
  self_signed: true
  cert_file: ""
  key_file: ""
blocking:
  mode: "null"
  ipv4: "192.0.2.10"           # replace with this server's reachable IPv4
  ipv6: "::"                  # use a reachable IPv6 only if serving it too
```

Listener/certificate changes require a restart. Existing databases must be updated through the authenticated dashboard/config API, not by editing the already-imported YAML. Keep management on loopback or behind authenticated HTTPS. Restrict DNS/notice listeners with a firewall; ports below 1024 require root or `CAP_NET_BIND_SERVICE`. For Compose, explicitly publish any enabled notice ports; the default Compose configuration does not expose them.

The notice uses the requested hostname, the category API, local fonts, and a clipboard control. It does not log requested domains or load external fonts, scripts, or analytics. Plain HTTP clipboard access uses a legacy fallback and reports failure rather than claiming a successful copy.

**HTTPS limitations:** the TLS handshake happens before an HTTP page or redirect can be sent. With `self_signed: true`, LightDNS generates a non-CA leaf certificate in memory on each start (valid for one year), so browsers still display trust/hostname warnings. Users may proceed where their browser allows it, but **HSTS sites cannot bypass the warning** and some apps will fail outright. Do not install the notice certificate as a trusted CA. Alternatively supply `cert_file` and `key_file`; even a publicly trusted certificate for your own hostname cannot validate arbitrary blocked domains. The notice listener never sets HSTS.

Test from a client using LightDNS:

```sh
dig @YOUR_DNS_IP blocked.example A
curl --resolve blocked.example:80:YOUR_DNS_IP http://blocked.example/
# Diagnostic only: -k explicitly bypasses certificate verification.
curl -k --resolve blocked.example:443:YOUR_DNS_IP https://blocked.example/
curl 'http://YOUR_DNS_IP/api/blocklist?domain=blocked.example'
```

Replace `blocked.example` with a domain that your configured lists actually block. Browser Secure DNS, cached DNS answers, HTTPS-only mode, and provider firewalls can affect the result.

For a native systemd installation, run the installer first to initialize the database and administrator, then optionally install the [sample unit](contrib/systemd/lightdns.service):

```sh
sudo install -m 0644 contrib/systemd/lightdns.service /etc/systemd/system/lightdns.service
sudo systemctl daemon-reload
sudo systemctl enable --now lightdns
```

Review any existing unit before replacing it. The sample runs with the existing root-owned installer paths and bounds capabilities to `CAP_NET_BIND_SERVICE`. It runs DNS and any explicitly configured notice listeners in one process; no Python server, external category index, or extra category timer is needed.

## Build

```sh
go test -race ./...
./build.sh
./package.sh
```

## Security

DNS clients are not filtered by IP inside LightDNS. Restrict public DNS ports with your host or provider firewall. Keep the dashboard on loopback or use HTTPS. Passwords use Argon2id, browser sessions are persisted as token hashes, and the legacy global admin token is not used by the v2 runtime.
