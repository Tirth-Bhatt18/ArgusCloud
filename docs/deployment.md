# Ubuntu EC2 deployment

Use only the application instance at 10.10.0.27. Administer over current Tailscale connections. Keep ARGUS on 127.0.0.1:3000, n8n on its internal port and the separate Wazuh Indexer and Manager on private 100.112.112.92 ports 9200 and 55000. This configuration has no inbound route to the lab. Juice Shop runs on a different host. To identify DVWA's actual published port, inspect the lab locally with `docker ps --format 'table {{.Names}}\t{{.Ports}}'` and `docker port CONTAINER_NAME`. Do not guess it. No lab proxy, DNS change, new instance, NAT, database or security-group change is part of this deployment.

## 1. Prepare a release

Install Node.js 24.x (24.12+), npm, OpenSSL, unzip and Caddy through your trusted Ubuntu package sources. Verify `node -v`, `npm -v`, `command -v node` and `caddy version`. Update ExecStart if the system-wide Node binary is outside /usr/bin. The service cannot use a binary in a home directory. Build as an unprivileged deployer. Where the host lacks registry access, build on a compatible Ubuntu machine with matching CPU architecture and Node version and transfer the built release with production dependencies over your private channel.

```sh
unzip ARGUS.zip
cd argus
npm ci
npm test
npm run build
npm prune --omit=dev
sudo useradd --system --home-dir /var/lib/argus --shell /usr/sbin/nologin argus
sudo install -d -m 0700 -o argus -g argus /var/lib/argus
sudo install -d -m 0750 -o root -g argus /etc/argus
release=/opt/argus/releases/$(date -u +%Y%m%d%H%M%S)
sudo mkdir -p "$release"
sudo cp -a backend frontend scripts docs package.json package-lock.json node_modules "$release/"
sudo chown -R root:root "$release"
sudo ln -sfn "$release" /opt/argus/current
sudo install -m 0640 -o root -g argus .env.example /etc/argus/argus.env
sudoedit /etc/argus/argus.env
```

User creation and initial configuration are first-install steps only. Set MODE=live, ORIGIN=https://argus.cysectirth.dev with no trailing slash, PORT=3000 and STATE_DIR=/var/lib/argus. Use absolute paths for certificates and FIELD_MAP. Quote values containing spaces or #. Never place secrets in frontend variables, release directories or Git. Keep separate mock and live state.

## 2. Establish trust and verify data

Copy the authentic CA chains from your trusted administrator using a private channel. Verify fingerprints independently. For each CA use a command like `sudo install -m 0640 -o root -g argus index-ca.pem /etc/argus/index-ca.pem`. Set INDEX_CA and MANAGER_CA to the corresponding files. The clients trust these CAs explicitly. Do not disable verification. For public n8n HTTPS, use its valid public chain.

Follow [the contracts guide](contracts.md). Run the commands below from the release directory as needed. Keep the inspection output private. Set the field map file to root:argus mode 0640. Leave the Manager version blank until its inspection succeeds. Skip optional integrations until verified.

```sh
cd /opt/argus/current
sudo -u argus /usr/bin/node --env-file=/etc/argus/argus.env scripts/inspect.ts
sudo -u argus /usr/bin/node --env-file=/etc/argus/argus.env scripts/manager.ts
sudo -u argus /usr/bin/node --env-file=/etc/argus/argus.env scripts/admin.ts operator
```

The last command prompts privately and refuses to overwrite the administrator. For rotation, stop the service, secure a backup, move admin.json to protected offline storage, recreate it and restart. Restart invalidates active sessions.

## 3. Start and proxy

```sh
sudo install -m 0644 docs/argus.service /etc/systemd/system/argus.service
sudo systemctl daemon-reload
sudo systemctl enable --now argus
curl --fail http://127.0.0.1:3000/api/health
sudo journalctl -u argus -n 50
```

Expect status ok and mock false. Confirm the existing Route 53 record for argus.cysectirth.dev resolves to the intended Caddy ingress and HTTPS issuance prerequisites are met. Preserve existing Caddy sites. Merge only the block in docs/Caddyfile into /etc/caddy/Caddyfile after backing up the original. Validate with `sudo caddy validate --config /etc/caddy/Caddyfile`. Reload a running service with `sudo systemctl reload caddy` or enable a new installation with `sudo systemctl enable --now caddy`. Caddy handles certificate issuance. No registrar change is required.

Sign in at [ARGUS](https://argus.cysectirth.dev). Check System Health and compare counts, timestamps, a known raw alert, evidence, MITRE technique, enrichment and agent status with the actual sources. Verify logout. Keep response disabled until the operator validates the exact contract with a non-destructive test receiver. Do not test by blocking a real address.

## 4. Operations and recovery

- Application and login events go to journalctl -u argus. Caddy events go to journalctl -u caddy. Approval and dispatch records live in /var/lib/argus/responses.jsonl. Restrict access, monitor disk use and retain the journal across releases. It supplies the replay guard. Never delete a record to enable another dispatch.
- Before changes record `readlink -f /opt/argus/current`. Stop ARGUS briefly and securely back up /var/lib/argus, /etc/argus, the unit and Caddy configuration with ownership preserved to encrypted storage. Protect password hashes and tokens. Keep the prior release. Test restore privately with response disabled.
- For updates repeat the build and release copy to a new timestamped directory. Preserve configuration, administrator and journal. Change the current symlink, run daemon-reload if the unit changed and `sudo systemctl restart argus`. Repeat health and login checks. For configuration-only changes restart the service.
- For rollback stop ARGUS, point current to the prior release with `sudo ln -sfn /opt/argus/releases/PREVIOUS /opt/argus/current`, restore compatible configuration, and restart. Preserve the latest journal. If state must be restored from backup, disable dispatch and reconcile every more recent action against n8n before re-enabling. Restore verified Caddy configuration separately if necessary.
