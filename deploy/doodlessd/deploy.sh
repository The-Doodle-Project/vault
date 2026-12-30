#!/usr/bin/env bash
# Rolls TDPVault production to one image: `deploy.sh <registry>/fleet/vault:<tag>@sha256:<digest>`, from
# .forgejo/workflows/deploy.yml through the deploy gate, or by hand in /home/derek/vault-stack on the primary.
#
# It dumps the database first. If the new image is not healthy it puts the old one back, unless the new one has
# already changed the database's schema: then it stops and leaves the choice (and the dump) to a person.
# Only the vault container is rolled; a change to vault-db in the compose file is applied by a person.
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
  # --no-deps: a deploy never recreates or restarts the database.
  docker compose up -d --no-deps vault
}

exec 9>.deploy.lock
flock -w 600 9 || { echo "another deploy held .deploy.lock for 10 minutes" >&2; exit 1; }

# A deploy only ever moves a running vault. The first start belongs to the move itself.
[ "$(docker inspect -f '{{.State.Running}}' vault-db 2>/dev/null)" = true ] || { echo "vault-db is not running here" >&2; exit 1; }
previous="$(sed -n 's/^VAULT_IMAGE=//p' .env)"
[ -n "$previous" ] || { echo "no VAULT_IMAGE in .env" >&2; exit 1; }

docker pull --quiet "$new"
before="$(migrations)"
# On the database volume (the encrypted disk); the stack folder is not. A new name each time, so a second run never
# replaces the copy from before a schema change. Removed after a good deploy (the hourly backup covers the rest, and
# old data must not outlive the backups' 90 days); kept after a failed one.
dump="/var/lib/postgresql/data/pre-deploy-$(date -u +%Y%m%dT%H%M%SZ).dump"
docker exec vault-db sh -c 'umask 077; pg_dump -U vault -Fc vault > "$1.part" && mv "$1.part" "$1"' sh "$dump"

# A failed `up` must reach the rollback too, not end the script with the new image written to .env.
if roll "$new" && healthy; then
  docker exec vault-db rm -f "$dump"
  echo "vault is healthy and serves $new"
  exit 0
fi

echo "vault is not healthy with $new" >&2
echo "the database from before this deploy is $dump on the database volume; delete it when done with it" >&2
docker logs --tail=60 vault >&2 || true
if ! after="$(migrations)"; then
  echo "NOT rolled back: the database does not answer, so whether the schema changed is unknown." >&2
  exit 1
fi
if [ "$after" != "$before" ]; then
  echo "NOT rolled back: the schema changed ($before -> $after migrations)." >&2
  exit 1
fi
echo "rolling back to $previous" >&2
roll "$previous" && healthy || echo "the previous image is not healthy either" >&2
exit 1
