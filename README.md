# SSH Honeypot Dashboard

A deliberately exposed SSH server on Google Cloud that records real attacks from the internet and shows them on a live dashboard: who is attacking, from which countries, and which usernames, passwords and commands they try.

GVSU CIS 437 Cloud Computing Term Project, Fall 2026.
Team: Ben, Matt, Brenda.

## What the project does

Automated bots constantly scan the internet for SSH servers and try to log in with common passwords. We run a honeypot: a fake SSH server called Cowrie that looks real to attackers but runs nothing they type. Every connection, login attempt and command is recorded, streamed through a cloud pipeline, located on a map by IP address, stored in BigQuery, and displayed on a web dashboard within seconds.

## Architecture

```
Attacker on the internet
   │  SSH to port 22 (firewall rule hp-allow-honeypot-ssh)
   ▼
honeypot-vm  (Compute Engine, isolated network honeypot-vpc)
   │  iptables redirects port 22 to port 2222
   ▼
Cowrie fake SSH server (port 2222, user cowrie)
   │  writes one JSON line per event to cowrie.json
   ▼
honeypot_forwarder.py (reads new lines, keeps useful events)
   │  publishes with the VM's own service account
   ▼
Pub/Sub topic honeypot-events
   │  triggers once per message
   ▼
Cloud Run function process-honeypot-event
   │  parses the event, looks up the IP location on ip-api.com
   ▼
BigQuery table honeypot_data.cowrie_events
   │  queried by
   ▼
Cloud Run service honeypot-dashboard  ◀  Viewer's web browser
```

Administrators never use port 22. Real SSH runs on port 22222 and is reachable only through Google's Identity Aware Proxy (IAP).

## Cloud services and their roles

1. **Compute Engine** runs the honeypot VM (`honeypot-vm`, Debian 12, machine type `e2-small`) with Cowrie and the log forwarder.
2. **Pub/Sub** decouples the VM from processing. The forwarder publishes each event to topic `honeypot-events`, so the VM never needs access to the database.
3. **Cloud Run functions** run `process-honeypot-event` for every message: it parses the Cowrie JSON, adds country, city, latitude and longitude, and inserts a row into BigQuery.
4. **BigQuery** stores every event in table `honeypot_data.cowrie_events`, partitioned by day, and answers the dashboard's queries.
5. **Cloud Run** hosts the Flask dashboard that reads from BigQuery.

Supporting services used but not counted toward the four: IAM (one service account per component), VPC and firewall rules, Identity Aware Proxy, Cloud Shell, Cloud Logging.

## How the services work together

1. An attacker connects to the VM's public IP on port 22. Linux redirects the connection to Cowrie on port 2222.
2. Cowrie pretends to be a Debian server, accepts or rejects logins, fakes a shell, and logs every action to `cowrie.json`.
3. The forwarder follows that file and publishes connections, logins, commands and downloads to Pub/Sub. Protocol detail events stay on the VM to save cost.
4. Pub/Sub triggers the function, which geolocates the attacker's IP and writes one row to BigQuery. Geolocation results are cached per IP, and a failed lookup still writes the row with empty location fields.
5. The dashboard queries BigQuery and shows totals, top countries, top IPs and attempts over time.

## Security design

This is a security project, so the honeypot is built to be attacked safely.

* **Isolation.** Everything lives in its own GCP project and its own VPC, `honeypot-vpc`.
* **Only the fake server is public.** The only internet facing rule opens port 22, which leads to Cowrie. Real SSH on port 22222 accepts connections only from Google's IAP range (rule `hp-allow-admin-iap`), and IAP admits only Google accounts with permission on the project.
* **Least privilege service accounts.** Each component has its own identity with only what it needs:
  * `honeypot-vm` can only publish to topic `honeypot-events`. It cannot list or read anything else in the project.
  * `honeypot-processor` (the function) can only insert into table `cowrie_events` and is the only account allowed to invoke the function.
  * `honeypot-dashboard` can only read dataset `honeypot_data` and run queries.
* **Cowrie runs unprivileged.** It runs as user `cowrie`, never root, inside a systemd sandbox where the operating system is read only and it can write only to its own folder.
* **No stored keys.** The forwarder gets short lived tokens from the VM's metadata server. No key files exist on the VM or in this repository.
* **Cost limits.** The function is capped at 3 instances, and a $25 budget alert is set on the project.
* **We only attack what we own.** Our demo script targets only our own honeypot.

## Repository structure

```
dashboard/        Flask dashboard (app.py, templates/, requirements.txt)
docs/setup.md     Project, network, firewall and VM setup
honeypot/         Cowrie service, forwarder and its service
pipeline/         BigQuery schema, processing function, pipeline setup notes
sample_data/      Sample events for running the dashboard without BigQuery
simulator/        Attack demo script
```

## Setup and deployment

Project ID `cis437-cyberstudents-honeypot`, region `us-central1`, zone `us-central1-a`. Commands run in Cloud Shell unless marked "on the VM".

1. **Project, network, firewall and VM:** see `docs/setup.md`.
2. **Pipeline (topic, table, function):** see `pipeline/PIPELINE_SETUP.md`.
3. **Honeypot on the VM:**

   Connect through IAP. After step 3a, use the port 22222 tunnel shown in "Admin access" instead.
   ```bash
   gcloud compute ssh honeypot-vm --zone us-central1-a --tunnel-through-iap
   ```

   3a. Move real SSH to port 22222 (on the VM). Test the new port from a second session before closing the first one.
   ```bash
   echo "Port 22222" | sudo tee /etc/ssh/sshd_config.d/10-admin-port.conf
   sudo sshd -t && sudo systemctl restart ssh
   ```

   3b. Install Cowrie 3.1.11 as an unprivileged user (on the VM), following the official guide at https://docs.cowrie.org:
   ```bash
   sudo apt-get install -y python3-pip python3-venv libssl-dev libffi-dev build-essential libpython3-dev python3-minimal
   sudo adduser --disabled-password --gecos "" cowrie
   sudo su - cowrie
   mkdir ~/honeypot && cd ~/honeypot
   python3 -m venv cowrie-env && source cowrie-env/bin/activate
   python -m pip install --upgrade pip && python -m pip install cowrie
   cowrie init
   exit
   ```

   3c. Redirect port 22 to Cowrie and keep the rule after reboot (on the VM):
   ```bash
   sudo DEBIAN_FRONTEND=noninteractive apt-get install -y iptables iptables-persistent
   sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
   sudo netfilter-persistent save
   ```

   3d. Allow the VM to publish to the topic:
   ```bash
   gcloud pubsub topics add-iam-policy-binding honeypot-events --member="serviceAccount:honeypot-vm@cis437-cyberstudents-honeypot.iam.gserviceaccount.com" --role="roles/pubsub.publisher"
   ```

   3e. Install Cowrie and the forwarder as services that start at boot (on the VM, after copying the files in `honeypot/` to `/tmp`):
   ```bash
   sudo mkdir -p /opt/honeypot-forwarder
   sudo install -o root -g root -m 755 /tmp/honeypot_forwarder.py /opt/honeypot-forwarder/
   sudo install -o root -g root -m 644 /tmp/cowrie.service /tmp/honeypot-forwarder.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now cowrie honeypot-forwarder
   ```

   3f. Open the honeypot to the internet, only after 3a to 3e work:
   ```bash
   gcloud compute firewall-rules create hp-allow-honeypot-ssh --network honeypot-vpc --direction INGRESS --allow tcp:22 --source-ranges 0.0.0.0/0 --target-tags honeypot
   ```

4. **Dashboard:** deploy from `dashboard/` (in progress, see Project status).

## Admin access

Real SSH is on port 22222 and reachable only through IAP:
```bash
gcloud compute start-iap-tunnel honeypot-vm 22222 --local-host-port=localhost:2200 --zone us-central1-a &
ssh -i ~/.ssh/google_compute_engine -p 2200 $USER@localhost
```

## Checking that it works

```bash
# Find the honeypot's public IP
HONEYPOT_IP=$(gcloud compute instances describe honeypot-vm --zone us-central1-a --format="value(networkInterfaces[0].accessConfigs[0].natIP)")

# Cowrie answers with a fake Debian banner
timeout 5 bash -c "exec 3<>/dev/tcp/$HONEYPOT_IP/22 && head -1 <&3"

# Services on the VM (run on the VM)
sudo systemctl status cowrie honeypot-forwarder --no-pager
sudo journalctl -u honeypot-forwarder -n 10 --no-pager

# Newest attacks in BigQuery
bq query --use_legacy_sql=false 'SELECT event_time, event_type, src_ip, country, username, password FROM honeypot_data.cowrie_events ORDER BY event_time DESC LIMIT 20'
```

Note: `dst_port` shows 2222, the port after the redirect, not 22.

## Screenshots

### Infrastructure and security
![Isolated VPC; port 22 open to Cowrie, admin ports only through IAP](docs/screenshots/network-and-firewall.png)
![Honeypot VM and one service account per component](docs/screenshots/vm-and-service-accounts.png)

### Honeypot running
![Port 22 answers with Cowrie's fake SSH banner](docs/screenshots/port-22-is-cowrie.png)
![Cowrie and forwarder running; real SSH on 22222; port 22 redirected to Cowrie](docs/screenshots/honeypot-health-check.png)
![Demo attack against our own honeypot](docs/screenshots/demo-attack-run.png)

### Attack data in BigQuery
![Events collected by type](docs/screenshots/bigquery-event-counts.png)
![Real attackers by country](docs/screenshots/bigquery-attackers-by-country.png)

## What has been built so far

The project, network, firewall and VM are set up with a $25 budget alert and least privilege service accounts (see `docs/setup.md`). The data pipeline is complete: Pub/Sub topic, processing function with geolocation, and BigQuery table, all with permissions limited to what each piece needs (see `pipeline/PIPELINE_SETUP.md`). Cowrie is installed and running as an unprivileged user, real SSH has moved to port 22222 behind IAP, a forwarder sends Cowrie's events to Pub/Sub, both run as services that restart on their own, and the honeypot has been open to the internet since December 8. A first version of the Flask dashboard reads from BigQuery or sample data.

In simple words:
1. A fake server (Cowrie) waits at the front door, port 22, for attackers to walk in. Nothing they type runs for real.
2. The real login moved to a hidden side door, port 22222, that only our team can reach through Google.
3. A small program (the forwarder) watches the fake server's log and sends each new attack onto a conveyor belt (Pub/Sub).
4. At the end of the belt, another small program (the function) looks up where in the world each attacker is and saves the attack in a table (BigQuery).
5. The dashboard reads that table and shows the attacks on a web page.
6. Every piece has its own limited identity, so each one can only do its own job.
7. Everything restarts on its own if the VM reboots or a program crashes.

## Project status (December 8, 2026)

**Working end to end:**
* The honeypot went live on December 8 at 20:25 UTC. The first real scanner connected within one minute.
* Cowrie, the forwarder, Pub/Sub, the function and BigQuery were tested with a real SSH session: the connection, the login and four commands arrived in BigQuery with location data.

**Left to do:**
* Ben: create the dashboard service account and grant its two read roles; write the attack demo script in `simulator/`; teardown after grading.
* Brenda: add the world map and top usernames and passwords; add a Procfile; deploy the dashboard to Cloud Run; dashboard screenshots.
* Matt: delete test rows from BigQuery; update `pipeline/PIPELINE_SETUP.md`.
* Everyone: architecture diagram image, screenshots in this README, presentation and demo rehearsal.

## Credits

* **Cowrie** SSH honeypot by Michel Oosterhof and contributors, BSD 3 Clause license: https://github.com/cowrie/cowrie. Installed from PyPI following the official guide. The systemd service file is our own, because the official example did not match the pip install layout.
* **ip-api.com** free geolocation service.
* **AI use:** Claude (Anthropic) was used to review the configuration, design the pipeline and table schema, write and comment the function, forwarder and service files, and draft documentation. All commands were run, tested and verified by the team, and each member can explain every part.

## Teardown

Run after grading, in this order:
1. Delete firewall rule `hp-allow-honeypot-ssh`, which closes the honeypot immediately.
2. Delete `honeypot-vm`.
3. Delete the dashboard service, function `process-honeypot-event`, topic `honeypot-events` and subscription `honeypot-events-debug`, dataset `honeypot_data`, and the three service accounts.
4. Delete the unused `default` network, which still has SSH and RDP open to the internet, or shut down the whole project.
