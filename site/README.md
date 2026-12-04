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

Served from the owner's Ubuntu laptop (`himnij-ThinkPad-E560`), not from CI and not from a third-party host:

* `host-site.sh` published `site/` to `/var/www/gram`, wrote the nginx server block, and left nginx
  **active and enabled at boot** (`systemctl is-enabled nginx` -> `enabled`), so it survives a reboot.
* The laptop's network (a university address) **does not accept inbound port 80**, so a direct A record
  would not work even with DNS. The public entry point is **Tailscale Funnel**, which terminates TLS and
  proxies to nginx on `127.0.0.1:80`:
  <https://himnij-thinkpad-e560.tail21ba6.ts.net/>.
* Funnel forwards requests with its own `Host`, so the nginx server block must answer for that name too.
  `host-site.sh` takes `GRAM_EXTRA_SERVER_NAMES` for exactly this; on the laptop the service is deployed
  with:
  `GRAM_EXTRA_SERVER_NAMES=himnij-thinkpad-e560.tail21ba6.ts.net sudo -E ./host-site.sh --update`.
  Without it, nginx answers with its default welcome page -- verified, then fixed.
* `gram.maximgil.com` is **not** pointed at it yet. The domain's DNS is on Cloudflare; the remaining step
  is either a proxied `CNAME gram -> himnij-thinkpad-e560.tail21ba6.ts.net` (Cloudflare terminates TLS for
  the custom domain) or a Cloudflare Tunnel with the domain routed to it. Both need the owner's Cloudflare
  credentials; neither is done.

Commands used to verify the deployment:

```bash
curl -s -o /dev/null -w '%{http_code}' -H 'Host: gram.maximgil.com' http://127.0.0.1/   # 200 on the laptop
curl -s -o /dev/null -w '%{http_code}' https://himnij-thinkpad-e560.tail21ba6.ts.net/    # 200 from the internet
curl -s https://himnij-thinkpad-e560.tail21ba6.ts.net/ | grep -c D15                     # 5 (the D15 copy is live)
```
