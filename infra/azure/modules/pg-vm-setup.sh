#!/usr/bin/env bash
# Sets up PostgreSQL on vm-cv360-pg-<env>. Run as root by the managed run
# command in data-vm.bicep on every deployment; safe to run again.
#
# Environment (run command parameters):
#   PG_ADMIN            application/admin role (cvadmin)
#   PG_ADMIN_PASSWORD   its password (protected parameter, never printed)
#   ALLOWED_CIDR        the only network allowed to connect (Container Apps subnet)
#   BACKUP_URL          https://<account>.blob.core.windows.net/<container>
set -euo pipefail
: "${PG_ADMIN:?}" "${PG_ADMIN_PASSWORD:?}" "${ALLOWED_CIDR:?}" "${BACKUP_URL:?}"
export DEBIAN_FRONTEND=noninteractive

echo "== packages"
cloud-init status --wait >/dev/null 2>&1 || true
apt_get() { apt-get -o DPkg::Lock::Timeout=600 -q "$@"; }
if ! command -v pg_ctlcluster >/dev/null || ! ls /etc/postgresql/*/main/postgresql.conf >/dev/null 2>&1; then
    apt_get update
    apt_get install -y postgresql unattended-upgrades
fi
ver=$(ls /etc/postgresql | sort -V | tail -n1)
conf=/etc/postgresql/$ver/main
echo "PostgreSQL $ver"

echo "== automatic security updates (reboot 18:00 UTC when required)"
cat >/etc/apt/apt.conf.d/52cv360-unattended <<'EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "18:00";
EOF
cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

echo "== server settings"
changed=0
write_if_changed() {  # path, content
    if [[ ! -f $1 ]] || [[ $(cat "$1") != "$2" ]]; then
        printf '%s\n' "$2" >"$1"; changed=1; echo "updated $1"
    fi
}
# Ubuntu turns ssl on with the snakeoil certificate; the app connects with
# sslmode=require (encrypted, certificate not verified).
write_if_changed "$conf/conf.d/cv360.conf" "listen_addresses = '*'
ssl = on
password_encryption = scram-sha-256
max_connections = 100"
hba_line="hostssl saas all $ALLOWED_CIDR scram-sha-256"
if ! grep -qxF "$hba_line" "$conf/pg_hba.conf"; then
    sed -i '/# cv360-managed$/d' "$conf/pg_hba.conf"
    printf '%s # cv360-managed\n' "$hba_line" >>"$conf/pg_hba.conf"
    changed=1; echo "updated pg_hba.conf"
fi
systemctl enable --now postgresql >/dev/null
if (( changed )); then systemctl restart postgresql; echo "restarted"; fi

echo "== roles and database"
for _ in $(seq 1 30); do runuser -u postgres -- pg_isready -q && break; sleep 2; done
# The password goes in through the environment (\getenv), not the command line.
runuser -u postgres -- env PG_ADMIN="$PG_ADMIN" PG_ADMIN_PASSWORD="$PG_ADMIN_PASSWORD" \
    psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
\getenv admin PG_ADMIN
\getenv pw PG_ADMIN_PASSWORD
SELECT format('CREATE ROLE %I LOGIN', :'admin')
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'admin') \gexec
-- Like the Flexible Server admin: not a superuser, but may create roles
-- (sql.sh's cv_readonly) and owns the application database.
ALTER ROLE :"admin" WITH LOGIN CREATEROLE NOSUPERUSER PASSWORD :'pw';
SELECT format('CREATE DATABASE saas OWNER %I', :'admin')
 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'saas') \gexec
SQL
echo "role $PG_ADMIN and database saas ready"

echo "== nightly backup (17:00 UTC) to $BACKUP_URL"
printf 'BACKUP_URL=%s\n' "$BACKUP_URL" >/etc/cv360-pg-backup.env
cat >/usr/local/sbin/cv360-pg-backup <<'EOF'
#!/usr/bin/env bash
# pg_dump of the saas database: kept 7 days in /var/backups/cv360 and
# uploaded to blob storage with the VM's managed identity (14 days there).
set -euo pipefail
. /etc/cv360-pg-backup.env
dir=/var/backups/cv360; mkdir -p "$dir"; chmod 700 "$dir"
name=saas-$(date -u +%Y%m%dT%H%M%SZ).dump
runuser -u postgres -- pg_dump -Fc saas >"$dir/$name"
token=$(curl -fsS -H Metadata:true \
  'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://storage.azure.com/' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -fsS -X PUT -H "Authorization: Bearer $token" -H 'x-ms-version: 2021-08-06' \
  -H 'x-ms-blob-type: BlockBlob' --data-binary @"$dir/$name" "$BACKUP_URL/$name" -o /dev/null
find "$dir" -name 'saas-*.dump' -mtime +7 -delete
echo "$(date -u +%FT%TZ) backup $name ($(stat -c %s "$dir/$name") bytes) uploaded"
EOF
chmod 750 /usr/local/sbin/cv360-pg-backup
echo '0 17 * * * root /usr/local/sbin/cv360-pg-backup >>/var/log/cv360-pg-backup.log 2>&1' >/etc/cron.d/cv360-pg-backup

echo "== check"
runuser -u postgres -- psql -X -tAc "SELECT 'ssl=' || current_setting('ssl') || ' listen=' || current_setting('listen_addresses') || ' version=' || current_setting('server_version')"
echo "setup complete"
