# Run the honeypot in Docker

Use a Linux server with **4 GB of memory** that has nothing else on it. The advice in [INSTALL.md](../INSTALL.md) on configuration, port 22 and firewalls applies here, too. Its service is locked down more tightly than a container; choose Docker if you prefer it.

1. Put `compose.yaml` and `seccomp.json` from this folder, and `honeypot.example.toml` as `honeypot.toml`, into a folder on the server.
2. In `honeypot.toml`, change `hostname`, `sensor_id` and the accounts, and set `public_ip` to the public address of the server. Leave `listen` as it is.
3. Create the file `.env` next to it. Attackers see ADDRESS as the address of the server; choose one of your own, in a network that the server does not use:
   ```
   PORT=2222
   SUBNET=10.132.0.0/24
   ADDRESS=10.132.0.14
   ```
   For port 22, first move the real SSH server, as INSTALL.md describes. Then set `PORT=22`.
4. Start it: `docker compose up -d`

Do not start the image without `compose.yaml`: Docker would give the honeypot an address by which attackers recognise Docker, and let it open connections. On Docker Desktop, all attackers seem to have the same address, so use that for trying only.

```
docker compose logs honeypot                                        # start, stop and errors
sudo sh -c 'tail -f /var/lib/docker/volumes/honeypot_data/_data/events/*'  # what attackers do
docker compose pull && docker compose up -d                         # update
```

The volume `honeypot_data` has the events, the host keys and the secret of this honeypot. `docker compose down -v` deletes it.

## Send the events to Grafana

Set up the log server as in [MONITORING.md](../monitoring/MONITORING.md). Copy its folder `for-sensor` next to `compose.yaml`, then:

```
cat for-sensor/shipper.env >> .env
sudo chown -R 10001 for-sensor
docker compose --profile shipper up -d
```

## Build the image

GitHub Actions ([image.yml](../../.github/workflows/image.yml)) tests every push and publishes the image: the branch `main` as `latest`, a tag such as `v1.2.3` as `1.2.3`. By hand:

```
python deploy/build.py
docker buildx build --platform linux/amd64,linux/arm64 -f deploy/docker/Dockerfile -t honeypot dist
sh deploy/docker/test.sh honeypot
```
