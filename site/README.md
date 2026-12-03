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
