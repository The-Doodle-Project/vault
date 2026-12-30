#!/usr/bin/env bash
# Rolls TDPVault production to one image: `deploy.sh <registry>/fleet/vault:<tag>@sha256:<digest>`, from
# .forgejo/workflows/deploy.yml through the deploy gate, or by hand in /home/derek/vault-stack on the primary.
#
# It dumps the database first. If the new image is not healthy it puts the old one back, unless the new one has
# already changed the database's schema: then it stops and leaves the choice (and the dump) to a person.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

new="${1:?usage: deploy.sh <registry/fleet/vault:tag@sha256:digest>}"
[[ "$new" =~ /fleet/vault(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$ ]] || { echo "pin the digest: $new" >&2; exit 2; }

migrations() { docker exec vault-db psql -U vault -d vault -Atc 'select count(*) from __diesel_schema_migrations'; }

healthy() {
  for _ in $(seq 1 90); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' vault 2>/dev/null)" = healthy ] && return 0
    sleep 2
  done
  return 1
}

roll() {
  if grep -q '^VAULT_IMAGE=' .env; then sed -i "s|^VAULT_IMAGE=.*|VAULT_IMAGE=$1|" .env; else echo "VAULT_IMAGE=$1" >> .env; fi
  docker compose up -d
}

exec 9>.deploy.lock
flock -w 600 9 || { echo "another deploy held .deploy.lock for 10 minutes" >&2; exit 1; }

# A deploy only ever moves a running vault. The first start belongs to the move itself.
[ "$(docker inspect -f '{{.State.Running}}' vault-db 2>/dev/null)" = true ] || { echo "vault-db is not running here" >&2; exit 1; }
previous="$(sed -n 's/^VAULT_IMAGE=//p' .env)"
[ -n "$previous" ] || { echo "no VAULT_IMAGE in .env" >&2; exit 1; }

docker pull --quiet "$new"
before="$(migrations)"
# On the database volume (the encrypted disk); the stack folder is not. One file, replaced each time.
docker exec vault-db sh -c 'umask 077; pg_dump -U vault -Fc vault > /var/lib/postgresql/data/pre-deploy.dump'

roll "$new"
if healthy; then
  echo "vault is healthy and serves $new"
  exit 0
fi

echo "vault is not healthy with $new" >&2
docker logs --tail=60 vault >&2 || true
after="$(migrations)"
if [ "$after" != "$before" ]; then
  echo "NOT rolled back: the schema changed ($before -> $after migrations). The dump from before is pre-deploy.dump on the database volume." >&2
  exit 1
fi
echo "rolling back to $previous" >&2
roll "$previous"
healthy || echo "the previous image is not healthy either" >&2
exit 1
