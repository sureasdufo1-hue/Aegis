#!/usr/bin/env bash
# Docker Desktop local file secrets have Windows-projected mode 0777.
# Keep that input read-only and adapt it to a private uid1000 tmpfs, never relax
# Elasticsearch's 0400/0600 requirement and never put a value in argv or stdout.
set -euo pipefail
umask 077
test "$(id -u)" = "1000"
test -f /run/secrets/es_bootstrap_password
test -r /run/secrets/es_bootstrap_password
test "$(stat -c '%u:%a' /run/aegis-bootstrap)" = "1000:700"
cp -- /run/secrets/es_bootstrap_password /run/aegis-bootstrap/bootstrap-password
chmod 0600 /run/aegis-bootstrap/bootstrap-password
export ELASTIC_PASSWORD_FILE=/run/aegis-bootstrap/bootstrap-password
exec /usr/local/bin/docker-entrypoint.sh "$@"
