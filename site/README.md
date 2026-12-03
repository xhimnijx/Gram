# The project site: gram.maximgil.com

**What this is.** A static site — no build step, no framework, no external requests. `index.html` and
`style.css`, served as-is. That is deliberate: a project about not trusting third-party infrastructure
should not load its own homepage from a CDN.

## Current state (2026-12-03)

**Done in the repository and on GitHub:**

* Pages is **enabled** for `xhimnijx/Gram` with `build_type: workflow`, and the custom domain is set to
  `gram.maximgil.com`;
* `.github/workflows/pages.yml` deploys on every push to `main` that touches `site/`, and a manual
  `workflow_dispatch` works too (a green 23-second run);
* the deployed site is currently reachable only after DNS resolves, because GitHub redirects the
  `xhimnijx.github.io/Gram/` URL to the custom domain as soon as one is configured.

**Outstanding, and it is DNS — an account action, not code:** the CNAME record below. Until it exists,
`gram.maximgil.com` does not resolve and the `github.io` URL redirects to it, so the site is published but
not yet readable at either address.

**Then, after DNS resolves:** GitHub issues a certificate; tick *Enforce HTTPS* in Settings → Pages
(`https_enforced` is currently `false`).

## What an operator must do once

These are account and DNS actions, not code, so they cannot be done from this repository:

1. **Enable Pages with Actions as the source.** Repository → *Settings* → *Pages* → *Build and
   deployment* → **Source: GitHub Actions**. The workflow in `.github/workflows/pages.yml` does the rest
   and runs on every push that touches `site/`.
2. **Point the domain at GitHub Pages.** At the DNS provider for `maximgil.com`:

   | Type | Name | Value |
   |---|---|---|
   | CNAME | `gram` | `xhimnijx.github.io` |

   A `CNAME` record is correct for a subdomain. Do not use an `A` record: those are for apex domains,
   and they pin GitHub Pages to fixed addresses that can change.
3. **Wait for the certificate.** GitHub issues a Let's Encrypt certificate for
   `gram.maximgil.com` once DNS resolves. *Settings* → *Pages* → **Enforce HTTPS** can be ticked when the
   certificate appears; the custom domain should be set to `gram.maximgil.com` there too.
4. **Verify**, rather than assume: after DNS propagates,
   `curl -sI https://gram.maximgil.com | head -1` should return `HTTP/2 200`, and `curl -sI` on the
   `http://` URL should redirect to HTTPS.

## Why a separate `site/` directory

* The repository root is full of Markdown that GitHub renders fine; the site is a *publication*, not a
  second copy of the docs, and keeping it out of the root means the Markdown link checker can stay
  strict about it.
* `actions/upload-pages-artifact` publishes exactly one directory. Uploading `.` would publish the whole
  repository, including drafts and internal notes.
* The site links into the repository rather than duplicating it, so the honest documents (`STATUS.md`,
  `docs/ANONYMITY.md`, the value-binding review) have exactly one home.

## Editing rules

The page claims things about the project. Those claims go stale faster than anything else in this
repository, so:

* **Every number on the page must exist in the repository with the command that produced it.** If a
  figure changes, `index.html` changes in the same commit as the document it came from.
* **The limitations section is not optional.** It is the first section after the hero for a reason: a
  project page that puts "not audited" in the footer is advertising, not a publication.
* **No JavaScript unless it does something the page cannot do without it.** Today it does not, so there
  is none.
