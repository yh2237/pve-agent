# Deploying by push

Pushing to `main` runs the tests, builds a linux/amd64 binary, and publishes
it as the rolling `latest` GitHub release with a SHA-256 checksum.

On the management guest, a systemd timer polls that release every few
minutes. When the version changes it verifies the checksum, installs the
binary under `/opt/pve-agent/releases/<version>`, switches the `current`
symlink, restarts `svc-pve-agent`, and rolls back if the service does not
come up.

Run these commands once on the management guest as root.

```sh
install -m 755 deploy/pve-agent-update.sh /usr/local/sbin/pve-agent-update
install -m 644 deploy/pve-agent-update.service /etc/systemd/system/
install -m 644 deploy/pve-agent-update.timer /etc/systemd/system/
printf 'REPO=owner/pve-agent\n' > /etc/pve-agent/update.env
systemctl daemon-reload
systemctl enable --now pve-agent-update.timer
```

The repository is public, so the updater needs no token. Config, secrets,
and state under `/etc/pve-agent` and `/var/lib/pve-agent` are not touched
by updates.
