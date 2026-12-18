#!/bin/sh
set -e

if [ -n "$DB_HOST" ] && [ -n "$DB_NAME" ] && [ -n "$DB_USER" ]; then
  export MYSQL_PWD="$DB_PASS"

  initialized=$(mysql --protocol=tcp \
    --host="$DB_HOST" \
    --port="${DB_PORT:-3306}" \
    --user="$DB_USER" \
    --batch --skip-column-names \
    --execute="SELECT 1 FROM deployment_schema_initialized LIMIT 1" \
    "$DB_NAME" 2>/dev/null || true)

  if [ "$initialized" != "1" ]; then
    mysql --protocol=tcp \
      --host="$DB_HOST" \
      --port="${DB_PORT:-3306}" \
      --user="$DB_USER" \
      "$DB_NAME" < /var/www/html/mubas.sql

    mysql --protocol=tcp \
      --host="$DB_HOST" \
      --port="${DB_PORT:-3306}" \
      --user="$DB_USER" \
      "$DB_NAME" < /var/www/html/admin_migration.sql

    mysql --protocol=tcp \
      --host="$DB_HOST" \
      --port="${DB_PORT:-3306}" \
      --user="$DB_USER" \
      --execute="CREATE TABLE IF NOT EXISTS deployment_schema_initialized (id TINYINT PRIMARY KEY, initializedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP); INSERT INTO deployment_schema_initialized (id) VALUES (1);" \
      "$DB_NAME"
  fi
fi

if [ -n "$DB_HOST" ] && [ -n "$DB_NAME" ] && [ -n "$DB_USER" ]; then
  mysql --protocol=tcp \
    --host="$DB_HOST" \
    --port="${DB_PORT:-3306}" \
    --user="$DB_USER" \
    --execute="INSERT IGNORE INTO admin_account (fullName, email, passwordHash) VALUES ('Demo Administrator', 'demo-admin@mubas.test', 'demo-password-disabled');" \
    "$DB_NAME"
fi

sed -i "s/Listen 80/Listen ${PORT:-8080}/" /etc/apache2/ports.conf
sed -i "s/<VirtualHost \*:80>/<VirtualHost *:${PORT:-8080}>/" /etc/apache2/sites-available/000-default.conf

exec apache2-foreground
