#!/usr/bin/env bash
#
# Serve this project's site from this machine, permanently.
#
# One command, no build step, no Docker, no Node:
#
#     sudo ./host-site.sh
#
# What it does:
#   1. installs nginx (and certbot only if you ask for HTTPS),
#   2. copies site/ to /var/www/gram,
#   3. writes and enables an nginx site for the domain,
#   4. enables nginx at boot and starts it now,
#   5. prints the exact next steps for DNS and TLS.
#
# Re-running it is the update path: it re-copies the files and reloads nginx. Nothing is deleted that it did
# not create; an existing nginx default site is left alone (our server block matches by server_name).
#
# The site itself is static -- one HTML file, one stylesheet, no JavaScript, no third-party requests -- so
# there is nothing to compile and no runtime to keep alive beyond nginx.

set -euo pipefail

# --------------------------------------------------------------------------------------------------------
# Defaults (override with flags or environment)
# --------------------------------------------------------------------------------------------------------
DOMAIN="${GRAM_DOMAIN:-gram.maximgil.com}"
#: Extra hostnames to answer for, space-separated. Set this when a tunnel (e.g. Tailscale Funnel) forwards
#: requests with its own Host header -- without it nginx serves its default site for that Host.
EXTRA_SERVER_NAMES="${GRAM_EXTRA_SERVER_NAMES:-}"
WEB_ROOT="/var/www/gram"
NGINX_AVAILABLE="/etc/nginx/sites-available/gram"
NGINX_ENABLED="/etc/nginx/sites-enabled/gram"
SERVICE="nginx"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SITE_SRC="${SCRIPT_DIR}/site"

WANT_TLS=0
TLS_EMAIL=""
CHECK_ONLY=0
UNINSTALL=0

# --------------------------------------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------------------------------------
if [ -t 1 ] && command -v tput >/dev/null 2>&1 && [ "$(tput colors 2>/dev/null || echo 0)" -ge 8 ]; then
    BOLD="$(tput bold)"; DIM="$(tput dim)"; RED="$(tput setaf 1)"; GREEN="$(tput setaf 2)"; YELLOW="$(tput setaf 3)"; RESET="$(tput sgr0)"
else
    BOLD=""; DIM=""; RED=""; GREEN=""; YELLOW=""; RESET=""
fi

info()  { printf '%s==>%s %s\n' "${BOLD}${GREEN}" "${RESET}" "$*"; }
warn()  { printf '%s==>%s %s\n' "${BOLD}${YELLOW}" "${RESET}" "$*" >&2; }
fail()  { printf '%s==>%s %s\n' "${BOLD}${RED}" "${RESET}" "$*" >&2; exit 1; }
step()  { printf '\n%s[%s/%s]%s %s\n' "${DIM}" "$1" "$2" "${RESET}" "$3"; }

usage() {
    sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    cat <<EOF

Usage:
  sudo ./host-site.sh                 serve site/ on port 80 for ${DOMAIN}
  sudo ./host-site.sh --update        re-copy the files and reload (the update path)

Options:
  --domain NAME        domain to serve (default: ${DOMAIN})
  --web-root PATH      where the files are served from (default: ${WEB_ROOT})
  --tls EMAIL          also obtain a Let's Encrypt certificate (DNS must already point here)
  --check              validate the environment and the generated config, change nothing
  --uninstall          remove the nginx site this script created (files in the web root are kept)
  -h, --help           this message

Environment:
  GRAM_DOMAIN          same as --domain
  GRAM_EXTRA_SERVER_NAMES  extra hostnames to answer for (space-separated; e.g. a tunnel's hostname)
EOF
}

# --------------------------------------------------------------------------------------------------------
# Arguments
# --------------------------------------------------------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        --domain)      DOMAIN="${2:?--domain needs a value}"; shift 2 ;;
        --web-root)    WEB_ROOT="${2:?--web-root needs a value}"; shift 2 ;;
        --tls)         WANT_TLS=1; TLS_EMAIL="${2:?--tls needs the email address for the certificate}"; shift 2 ;;
        --update)      CHECK_ONLY=0; shift ;;
        --check)       CHECK_ONLY=1; shift ;;
        --uninstall)   UNINSTALL=1; shift ;;
        -h|--help)     usage; exit 0 ;;
        *)             fail "unknown argument: $1 (try --help)" ;;
    esac
done

if [ "${DOMAIN}" = "-" ]; then
    fail "--domain needs a real name"
fi

# --------------------------------------------------------------------------------------------------------
# Privileges
# --------------------------------------------------------------------------------------------------------
if [ "${CHECK_ONLY}" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        info "re-running with sudo (nginx configuration needs root)"
        exec sudo --preserve-env=GRAM_DOMAIN -- "$0" "$@"
    fi
    fail "run this as root, or install sudo"
fi

# --------------------------------------------------------------------------------------------------------
# Preflight
# --------------------------------------------------------------------------------------------------------
step 1 8 "Preflight"

[ -f "${SITE_SRC}/index.html" ] || fail "no site/index.html beside this script (looked in ${SITE_SRC})"
[ -f "${SITE_SRC}/style.css" ]  || fail "no site/style.css beside this script"

if [ "${UNINSTALL}" -eq 0 ] && ! command -v apt-get >/dev/null 2>&1; then
    fail "this script targets Debian/Ubuntu (apt-get not found); on another distribution install nginx and serve ${SITE_SRC} yourself"
fi

info "site source:   ${SITE_SRC}"
info "domain:        ${DOMAIN}"
info "web root:      ${WEB_ROOT}"
info "server:        nginx (systemd service '${SERVICE}')"

# --------------------------------------------------------------------------------------------------------
# Uninstall
# --------------------------------------------------------------------------------------------------------
if [ "${UNINSTALL}" -eq 1 ]; then
    step 2 2 "Removing the nginx site (files in ${WEB_ROOT} are kept)"
    rm -f "${NGINX_ENABLED}" "${NGINX_AVAILABLE}"
    if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
        systemctl reload "${SERVICE}" 2>/dev/null || true
        info "nginx reloaded; OUR site is no longer served"
        info "note: nginx's packaged default site may still answer 200 with its own welcome page -- that is"
        info "      not this site. Requests for ${DOMAIN} now fall through to whatever default_server is set."
    fi
    warn "${WEB_ROOT} still exists; remove it yourself if you want the files gone: sudo rm -rf ${WEB_ROOT}"
    exit 0
fi

# --------------------------------------------------------------------------------------------------------
# Install nginx
# --------------------------------------------------------------------------------------------------------
step 2 8 "nginx"
if command -v nginx >/dev/null 2>&1; then
    info "already installed: $(nginx -v 2>&1)"
else
    if [ "${CHECK_ONLY}" -eq 1 ]; then
        warn "nginx is not installed (a real run would run: apt-get update && apt-get install -y nginx)"
    else
        info "installing nginx"
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq nginx >/dev/null
        info "installed: $(nginx -v 2>&1)"
    fi
fi

# --------------------------------------------------------------------------------------------------------
# Publish the files
# --------------------------------------------------------------------------------------------------------
step 3 8 "Publishing the site"
if [ "${CHECK_ONLY}" -eq 1 ]; then
    info "would copy ${SITE_SRC}/ -> ${WEB_ROOT}/ and set root:root 755"
else
    install -d -m 0755 "${WEB_ROOT}"
    # Copy exactly the two files the site serves, and nothing else: a stray draft in site/ must not become
    # public because it happened to be in the directory.
    for file in index.html style.css; do
        install -m 0644 "${SITE_SRC}/${file}" "${WEB_ROOT}/${file}"
    done
    chown -R root:root "${WEB_ROOT}"
    info "published $(ls -1 "${WEB_ROOT}" | tr '\n' ' ')"
fi

# --------------------------------------------------------------------------------------------------------
# Write the nginx configuration
# --------------------------------------------------------------------------------------------------------
step 4 8 "nginx configuration"

CONFIG="$(mktemp)"
trap 'rm -f "${CONFIG}"' EXIT

# A self-signed certificate is not used: plain HTTP until Let's Encrypt issues one. That keeps the first run
# working behind NAT before DNS exists, which is the state an operator starts in.
TLS_BLOCK=""
if [ "${WANT_TLS}" -eq 1 ] && [ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]; then
    TLS_BLOCK=$(cat <<EOF
    listen 443 ssl;
    listen [::]:443 ssl;
    ssl_certificate     /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    add_header Strict-Transport-Security "max-age=31536000" always;
EOF
)
fi

cat > "${CONFIG}" <<EOF
# Managed by host-site.sh -- re-run that script rather than editing this file by hand.
server {
    listen 80;
    listen [::]:80;
${TLS_BLOCK}
    server_name ${DOMAIN} www.${DOMAIN}${EXTRA_SERVER_NAMES:+ ${EXTRA_SERVER_NAMES}};

    root ${WEB_ROOT};
    index index.html;

    charset utf-8;
    charset_types text/css application/javascript;

    # The site is three files. gzip is worth it for the HTML and CSS; images are already compressed.
    gzip on;
    gzip_types text/css application/javascript text/plain image/svg+xml;
    gzip_min_length 1024;

    # A long cache for the stylesheet is wrong: style.css changes with the page. Cache the page briefly and
    # always revalidate the stylesheet, so an edit is visible on the next load rather than in an hour.
    location = /style.css {
        add_header Cache-Control "no-cache";
        try_files \$uri =404;
    }

    location / {
        add_header Cache-Control "public, max-age=300";
        try_files \$uri \$uri/ =404;
    }

    # The site has no server-side code, so no request needs to reach anything but a file.
    location ~ /\. {
        deny all;
    }

    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    access_log /var/log/nginx/gram.access.log;
    error_log  /var/log/nginx/gram.error.log;
}
EOF

if [ "${CHECK_ONLY}" -eq 1 ]; then
    info "generated configuration:"
    sed 's/^/    /' "${CONFIG}"
else
    install -m 0644 "${CONFIG}" "${NGINX_AVAILABLE}"
    ln -sfn "${NGINX_AVAILABLE}" "${NGINX_ENABLED}"
    info "wrote ${NGINX_AVAILABLE} and linked it into sites-enabled"
fi

# --------------------------------------------------------------------------------------------------------
# Validate and start
# --------------------------------------------------------------------------------------------------------
step 5 8 "Validating and starting"
if [ "${CHECK_ONLY}" -eq 1 ]; then
    # Validate the config we just generated, NOT whatever is currently installed in /etc/nginx:
    # `nginx -t` alone would test the old system config and could pass while the template is broken.
    if command -v nginx >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
        TEST_DIR="$(mktemp -d)"
        trap 'rm -rf "${TEST_DIR}"' EXIT
        {
            printf 'events {}\n'
            printf 'http {\n'
            printf '    include /etc/nginx/mime.types;\n'
            printf '    access_log off;\n'
            printf '    error_log %s/test-error.log;\n' "${TEST_DIR}"
            sed 's/^/    /' "${CONFIG}"
            printf '}\n'
        } > "${TEST_DIR}/nginx.conf"
        if nginx -t -c "${TEST_DIR}/nginx.conf" -p "${TEST_DIR}/"; then
            info "nginx accepts the generated configuration"
        else
            fail "nginx rejected the generated configuration (see above); nothing was installed"
        fi
    elif command -v nginx >/dev/null 2>&1; then
        warn "running --check without root: validating the installed system config, not the generated one"
        nginx -t
    else
        info "nginx not installed; configuration not compiled (that is what a real run adds)"
    fi
    exit 0
fi

if ! nginx -t; then
    fail "nginx rejected the configuration above; nothing was reloaded, the previous config is still active"
fi

systemctl enable "${SERVICE}" >/dev/null 2>&1 || true
systemctl restart "${SERVICE}"

if ! systemctl is-active --quiet "${SERVICE}"; then
    fail "nginx did not start: systemctl status ${SERVICE} (journalctl -u ${SERVICE} -n 50)"
fi
info "nginx is running and enabled at boot (survives a reboot)"

# --------------------------------------------------------------------------------------------------------
# Firewall
# --------------------------------------------------------------------------------------------------------
step 6 8 "Firewall"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow 'Nginx Full' >/dev/null 2>&1 && info "ufw: allowed HTTP/HTTPS"
else
    info "ufw is not active; nothing to open here"
fi

# --------------------------------------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------------------------------------
step 7 8 "HTTPS"
if [ "${WANT_TLS}" -eq 1 ]; then
    if ! command -v certbot >/dev/null 2>&1; then
        info "installing certbot"
        export DEBIAN_FRONTEND=noninteractive
        apt-get install -y -qq certbot python3-certbot-nginx >/dev/null
    fi
    if certbot --nginx -d "${DOMAIN}" -d "www.${DOMAIN}" --non-interactive --agree-tos \
            -m "${TLS_EMAIL}" --redirect >/dev/null 2>&1; then
        info "certificate issued; HTTPS is live and HTTP redirects to it"
        info "renewal is handled by certbot's systemd timer (check: systemctl list-timers | grep certbot)"
        systemctl enable --now certbot.timer >/dev/null 2>&1 || true
    else
        warn "certbot could not issue a certificate. Almost always this means DNS for ${DOMAIN} does not"
        warn "point at this machine yet, or ports 80/443 are not reachable from the internet. Fix that and"
        warn "re-run: sudo ./host-site.sh --tls ${TLS_EMAIL}"
    fi
else
    info "HTTP only. Add HTTPS once DNS points here:"
    info "    sudo ./host-site.sh --tls you@example.com"
fi

# --------------------------------------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------------------------------------
step 8 8 "Done"

cat <<EOF

  Served from : ${WEB_ROOT}
  Domain      : ${DOMAIN}
  Server      : nginx, enabled at boot (${SERVICE}.service)
  Local test  : curl -I http://127.0.0.1/ -H 'Host: ${DOMAIN}'

  Next, and this script cannot do it for you:

  1. DNS. A record at your provider:
         ${DOMAIN}   A   <the public IP of this machine>
     A dynamic residential IP needs dynamic DNS or a stable address, or the site disappears on the next
     ISP lease change.

  2. Ports. Forward TCP 80 (and 443 for HTTPS) from your router to this machine. If the machine is behind
     CGNAT, no port forward will work: you need a tunnel (Cloudflare Tunnel, Tailscale Funnel, or a VPS
     relay) instead.

  3. HTTPS, once DNS resolves here:
         sudo ./host-site.sh --tls you@example.com

  To update the site later: git pull, then re-run this script (or just: sudo ./host-site.sh --update).
  To stop serving it:        sudo ./host-site.sh --uninstall

EOF
