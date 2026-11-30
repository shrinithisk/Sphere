#!/bin/sh
set -e

# ==============================================================================
# Sphere Container Entrypoint: Root-Owned Mount Permissions Handler
# Render mounts persistent disks as root (UID 0). We initialize directories,
# set permissions for sphereuser (UID 10001), and drop privileges via gosu.
# ==============================================================================

mkdir -p /var/data /var/data/uploads /app/temp_clones /app/temp_uploads
chown -R sphereuser:sphereuser /var/data /app/temp_clones /app/temp_uploads

# If container started as root, step down privileges to unprivileged sphereuser
if [ "$(id -u)" = "0" ]; then
    exec gosu sphereuser "$@"
fi

exec "$@"
