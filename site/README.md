# The project site: gram.maximgil.com

**What this is.** A static site: one HTML page, one stylesheet, no build step, no framework, no JavaScript
and no third-party requests. That is deliberate — a project about not trusting third-party infrastructure
should not load its own homepage from a CDN.

**Where it is hosted.** On the owner's own machine, not on GitHub Pages. `host-site.sh` in the repository
root installs nginx, publishes this directory to `/var/www/gram`, writes the server block, and enables the
service at boot. Re-run it to update the site.

```bash
sudo ./host-site.sh              # serve on port 80 for gram.maximgil.com
sudo ./host-site.sh --update     # after a git pull
sudo ./host-site.sh --tls you@example.com   # once DNS points here, add HTTPS
sudo ./host-site.sh --uninstall  # stop serving it
```

The script prints the three things it cannot do for you: the DNS record, the router port forward (or a
tunnel, if the machine is behind CGNAT), and the certificate.

## Why hosting is not in this directory

A site that only builds on one CI vendor, or only works when a particular branch is pushed, is a site whose
availability is somebody else's decision. The page and its server are both in the repository so the whole
path — content and delivery — can be read and reproduced.

## Editing rules

The page claims things about the project. Those claims go stale faster than anything else in this
repository, so:

* **Every number on the page must exist in the repository with the command that produced it.** If a figure
  changes, `index.html` changes in the same commit as the document it came from.
* **The limitations section is not optional.** It is the first section after the hero for a reason: a
  project page that puts "not audited" in the footer is advertising, not a publication.
* **No JavaScript unless it does something the page cannot do without it.** Today it does not, so there
  is none.

## Files

| file | what it is |
|---|---|
| `index.html` | the page |
| `style.css` | the whole design, about 5 KB |
| `README.md` | this note |

## Current deployment (2026-12-04)

Served from the owner's Ubuntu laptop (`himnij-ThinkPad-E560`), not from CI and not from a third-party static
host. Two independent public paths, both HTTPS:

* **Primary: <https://gram.maximgil.com/>** -- Cloudflare Tunnel (`cloudflared` 2026.12.0, systemd service
  `enabled` + `active`, token-managed). Cloudflare terminates TLS for the domain and forwards to nginx on
  `127.0.0.1:80`. The public hostname `gram.maximgil.com` is routed to `http://localhost:80` in the tunnel's
  dashboard ingress map; the DNS record is Cloudflare-proxied. Verified from the internet: `HTTP/2 200`,
  `server: cloudflare`, the real page (13,848 bytes, expected title, five `D15` mentions).
* **Fallback: <https://himnij-thinkpad-e560.tail21ba6.ts.net/>** -- Tailscale Funnel, installed earlier because
  the laptop's university network accepts no inbound port 80. `host-site.sh` answers for that hostname via
  `GRAM_EXTRA_SERVER_NAMES` (a Funnel request arrives with its own `Host`; without this nginx serves its default
  welcome page -- verified, then fixed).

On the laptop, `host-site.sh` published `site/` to `/var/www/gram`, wrote the nginx server block, and nginx is
**active and enabled at boot** (`systemctl is-enabled nginx` -> `enabled`), as is `cloudflared`, so both paths
survive a reboot. The nginx server block answers for `gram.maximgil.com`, `www.gram.maximgil.com`, the Tailscale
hostname, the short hostname, the Tailscale IP and `localhost`/`127.0.0.1`.

Commands used to verify (run from the internet, not the laptop):

```bash
curl -sI https://gram.maximgil.com/ | head -5                                   # HTTP/2 200, server: cloudflare
curl -s https://gram.maximgil.com/ | grep -c D15                                # 5
curl -s -o /dev/null -w '%{http_code}' https://himnij-thinkpad-e560.tail21ba6.ts.net/   # 200 fallback
curl -s -o /dev/null -w '%{http_code}' -H 'Host: gram.maximgil.com' http://127.0.0.1/   # 200 on the laptop
```

Deploying on the laptop: `sudo ./host-site.sh --update` (after copying `site/` and the script there), then update
the tunnel ingress map in the Cloudflare dashboard if the domain changes. Neither the DNS record nor the tunnel
token lives in this repository.
