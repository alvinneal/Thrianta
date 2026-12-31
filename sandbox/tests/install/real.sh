#!/bin/sh
# Installs a real release on this machine and removes it again. Only for a machine of CI
# that is thrown away.
#   tests/install/real.sh WEB VERSION   WEB/sandbox-vVERSION has the files of the release
# Only the address is another one: a server here, with a certificate that is made here.
set -eu
[ "${GITHUB_ACTIONS:-} ${RUNNER_ENVIRONMENT:-}" = "true github-hosted" ] || { echo "only on a machine of GitHub" >&2; exit 1; }
web=$1 version=$2
T=$(mktemp -d); chmod 755 "$T"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$T/server.pem" -out "$T/server.crt" 2>/dev/null
sudo cp "$T/server.crt" /usr/local/share/ca-certificates/install-test.crt
sudo update-ca-certificates >/dev/null 2>&1
python3 -I -c '
import functools, http.server, ssl, sys
web, cert, key = sys.argv[1:]
s = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), functools.partial(http.server.SimpleHTTPRequestHandler, directory=web))
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert, key)
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()' "$web" "$T/server.crt" "$T/server.pem" 2>"$T/server.log" &
server=$!
trap 'kill $server' EXIT
until curl -fsS -o /dev/null https://localhost:8443/; do sleep 1; done
sed 's|^releases=.*|releases=https://localhost:8443|' "$web/sandbox-v$version/install.sh" >"$T/install.sh"
[ "$(diff "$web/sandbox-v$version/install.sh" "$T/install.sh" | grep -c '^>')" = 1 ]

cat /sys/kernel/security/lsm; echo
if ! sh "$T/install.sh" check; then
  # Then this shows only that it says no, and leaves nothing.
  if sudo sh "$T/install.sh"; then echo "it installed on a machine that is not ready" >&2; exit 1; fi
  if [ -e /usr/bin/thrianta-sandbox ] || [ -e /usr/lib/thrianta ]; then echo "something was left" >&2; exit 1; fi
  echo "::warning::this machine cannot run the sandbox, so the installation itself was not tried"
  exit 0
fi
sudo sh "$T/install.sh"
systemctl is-active thriantad thrianta-proxy.socket
[ "$(stat -c '%U:%G %a' /usr/bin/thrianta-sandbox)" = "root:root 755" ]
sudo runuser -u "$USER" -- thrianta-sandbox ls
sudo sh "$T/install.sh" # again, as an update
sudo sh "$T/install.sh" uninstall --purge
left=$(sudo find /usr /etc /var/lib /run /sys/fs/bpf /sys/fs/cgroup -name '*thrianta*' 2>/dev/null || true)
[ -z "$left" ] || { echo "left: $left" >&2; exit 1; }
if getent passwd thrianta-proxy || getent group thrianta; then exit 1; fi
echo "installed, updated and removed"
