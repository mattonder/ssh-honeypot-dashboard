# SSH Honeypot Dashboard

A deliberately exposed fake SSH server on Google Cloud that records real attacks from the internet and shows them on a live dashboard.

**Course:** GVSU CIS 437 Cloud Computing, Term Project, Fall 2026
**Team:** Ben, Matt, Brenda

Contents: [What it does](#what-the-project-does) · [Architecture](#architecture) · [Cloud services](#cloud-services) · [How they interact](#how-the-services-interact) · [Security](#security-design) · [Screenshots](#screenshots) · [Setup and deployment](#setup-and-deployment) · [Running it](#using-and-checking-the-application) · [Contributions](#team-contributions) · [Credits](#credits-and-ai-use) · [Teardown](#teardown)

## What the project does

Automated bots constantly scan the internet for SSH servers and try to log in with common passwords. Most server owners never see who is trying or what they would do once inside.

Our project makes that visible. We run Cowrie, a fake SSH server that looks real to attackers but never runs anything they type. Every connection, login attempt and command is recorded, sent through a cloud pipeline, matched to a location by IP address, stored in BigQuery, and shown on a web dashboard.

**Results so far:** the honeypot went live on December 8, 2026 at 20:25 UTC, and the first real scanner connected within one minute. By midday on December 10 it had recorded more than 22,500 events from 143 IP addresses, including more than 4,200 login attempts. These counts include a small number of our own tests.

## Architecture

![Architecture diagram: cloud services, components, users and data flow](docs/architecture.png)

## Cloud services

Five services form one pipeline. Each has a job the others depend on.

| Service | Role in the project | Why we chose it |
|---|---|---|
| **1. Compute Engine** (computing) | Runs the VM `honeypot-vm` with Cowrie and our log forwarder | A honeypot must listen on port 22 all the time and needs control of the operating system. Serverless products do not offer that. |
| **2. Pub/Sub** (messaging) | Receives every event on the topic `honeypot-events` | Separates the exposed VM from everything else. It absorbs bursts of attacks, and the VM never needs database access. |
| **3. Cloud Run functions** (computing) | `process-honeypot-event` parses each event, adds country, city and coordinates, and saves it | Runs only when an event arrives, scales with the number of attacks, and leaves no server to maintain. |
| **4. BigQuery** (storage) | Stores all events in `honeypot_data.cowrie_events`, partitioned by day | Built for counting and grouping many rows, which is exactly what a dashboard needs. No database server to run. |
| **5. Cloud Run** (computing) | Hosts the Flask dashboard | Gives a public HTTPS address from source code and scales to zero when nobody is looking. |

Supporting services, not counted above: IAM, VPC, firewall rules, Identity Aware Proxy (IAP), Cloud Shell, Cloud Build and Cloud Logging.

**How the cloud improves the design:**
* **Scaling:** an attack burst creates more messages, and the function scales up to a limit we set. Nothing needs resizing by hand.
* **Isolation:** an exposed server on a home or school network would put other machines at risk. Here it sits alone in its own project and network.
* **Separate identities:** each part has its own service account, so breaking into one part does not open the others.
* **Cost:** only the small VM runs all the time. Everything else costs nothing, or nearly nothing, when idle.

## How the services interact

1. An attacker connects to the VM's public IP on port 22. Linux redirects the connection to Cowrie on port 2222.
2. Cowrie accepts or rejects the login, fakes a shell, and writes each action as one JSON line to `cowrie.json`.
3. `honeypot_forwarder.py` follows that file and publishes connections, logins, commands and downloads to **Pub/Sub**.
4. Each message triggers the **Cloud Run function**. It looks up the IP address on ip-api.com and inserts one row into **BigQuery**. If the lookup fails, the row is still saved without a location.
5. When someone opens or refreshes the dashboard, **Cloud Run** queries the last 7 days of logins in BigQuery and shows totals, a world map, attempts per hour, and the top countries, IPs and usernames. Passwords are masked because the page is public.

Our team never uses port 22. The real SSH server is on port 22222 and only reachable through IAP, which checks the person's Google account first.

## Security design

* **Isolation:** the honeypot has its own Google Cloud project and its own network, `honeypot-vpc`.
* **Only the fake server is public:** the only rule open to the internet in that network is port 22, which leads to Cowrie.
* **Least privilege:**

  | Service account | What it can do |
  |---|---|
  | `honeypot-vm` | Publish to the topic `honeypot-events`, nothing else |
  | `honeypot-processor` | Write to the table `cowrie_events` and invoke the function |
  | `honeypot-dashboard` | Read the dataset `honeypot_data` and run queries |

* **Cowrie never runs as root:** it runs as the user `cowrie`, and systemd lets it write only to its own folder.
* **No stored keys:** the code uses short lived tokens from Google. There are no key files on the VM or in this repository.
* **Cost limits:** the function is capped at 3 instances, the dashboard at 2, and a $25 budget alert is set.
* **We only attack what we own:** the demo script looks up our VM's address itself and accepts no other target.

## Screenshots

### The dashboard
![Live dashboard with real attack data](docs/screenshots/dashboard.png)

### Demo attack against our own honeypot
![Demo attack script output](docs/screenshots/demo-attack-run.png)

### Attack data in BigQuery
![Events collected by type](docs/screenshots/bigquery-event-counts.png)
![Attackers by country](docs/screenshots/bigquery-attackers-by-country.png)

### Honeypot running on Compute Engine
![Port 22 answers with Cowrie's fake SSH banner](docs/screenshots/port-22-is-cowrie.png)
![Cowrie and forwarder running, real SSH on port 22222](docs/screenshots/honeypot-health-check.png)

### Network and identities
![Isolated network and firewall rules](docs/screenshots/network-and-firewall.png)
![VM and one service account per component](docs/screenshots/vm-and-service-accounts.png)

## Repository structure

```
README.md         This file
dashboard/        Flask dashboard (app.py, templates/, requirements.txt, Procfile)
docs/             Architecture diagram and screenshots
honeypot/         Log forwarder, and service files for Cowrie and the forwarder
pipeline/         BigQuery table schema and the processing function
sample_data/      Sample events for running the dashboard without Google Cloud
simulator/        Demo attack script
```

## Setup and deployment

**You need** a Google Cloud project with billing enabled, and the Owner role on it. Run the commands in order in **Cloud Shell**, except where marked **on the VM**. Start every block from the repository folder.

### Try the dashboard without Google Cloud

This uses the sample data, so it is the quickest way to see the app:

```bash
cd dashboard
pip install -r requirements.txt
flask --app app run
```

Then open http://127.0.0.1:5000.

### 1. Project

```bash
git clone https://github.com/mattonder/ssh-honeypot-dashboard.git
cd ssh-honeypot-dashboard

export PROJECT_ID=your-project-id
gcloud config set project $PROJECT_ID

# The code contains our project ID. Replace it with yours in the code files.
grep -rl cis437-cyberstudents-honeypot --include='*.py' . | xargs sed -i "s/cis437-cyberstudents-honeypot/$PROJECT_ID/g"

gcloud services enable compute.googleapis.com iap.googleapis.com pubsub.googleapis.com run.googleapis.com bigquery.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com cloudfunctions.googleapis.com eventarc.googleapis.com
```

Also create a budget alert in the console under **Billing**, then **Budgets & alerts**. If Cloud Shell restarts later, run the `export` line again.

### 2. Network, firewall and VM

```bash
# A separate network, so the honeypot shares nothing with other machines
gcloud compute networks create honeypot-vpc --subnet-mode=custom
gcloud compute networks subnets create honeypot-subnet --network=honeypot-vpc --region=us-central1 --range=10.10.0.0/24

# Admin access only from Google's IAP address range
gcloud compute firewall-rules create hp-allow-admin-iap --network=honeypot-vpc --direction=INGRESS --action=ALLOW --rules=tcp:22,tcp:22222 --source-ranges=35.235.240.0/20 --target-tags=honeypot

# The VM gets its own identity, which starts with no permissions
gcloud iam service-accounts create honeypot-vm --display-name="Honeypot VM"

gcloud compute instances create honeypot-vm --zone=us-central1-a --machine-type=e2-small --network-interface=subnet=honeypot-subnet --image-family=debian-12 --image-project=debian-cloud --boot-disk-size=20GB --boot-disk-type=pd-standard --service-account=honeypot-vm@$PROJECT_ID.iam.gserviceaccount.com --scopes=cloud-platform --tags=honeypot --shielded-secure-boot
```

### 3. Pub/Sub and BigQuery

```bash
gcloud pubsub topics create honeypot-events

# The VM may publish to this one topic and do nothing else
gcloud pubsub topics add-iam-policy-binding honeypot-events --member="serviceAccount:honeypot-vm@$PROJECT_ID.iam.gserviceaccount.com" --role="roles/pubsub.publisher"

# Dataset, and a table split into one partition per day
bq --location=us-central1 mk --dataset honeypot_data
bq mk --table --time_partitioning_field event_time --time_partitioning_type DAY honeypot_data.cowrie_events pipeline/cowrie_events_schema.json
```

### 4. Processing function

```bash
gcloud iam service-accounts create honeypot-processor --display-name="Honeypot event processor"

# The function may write to this one table
bq query --use_legacy_sql=false "GRANT \`roles/bigquery.dataEditor\` ON TABLE \`$PROJECT_ID.honeypot_data.cowrie_events\` TO 'serviceAccount:honeypot-processor@$PROJECT_ID.iam.gserviceaccount.com'"

gcloud functions deploy process-honeypot-event --gen2 --region us-central1 --runtime python312 --source pipeline/process_event --entry-point process_honeypot_event --trigger-topic honeypot-events --service-account honeypot-processor@$PROJECT_ID.iam.gserviceaccount.com --trigger-service-account honeypot-processor@$PROJECT_ID.iam.gserviceaccount.com --memory 256Mi --timeout 60s --max-instances 3

# Let the Pub/Sub trigger call the function
gcloud run services add-iam-policy-binding process-honeypot-event --region us-central1 --member="serviceAccount:honeypot-processor@$PROJECT_ID.iam.gserviceaccount.com" --role="roles/run.invoker"
```

### 5. Honeypot on the VM

**a. Copy our files to the VM, then connect:**

```bash
gcloud compute scp honeypot/honeypot_forwarder.py honeypot/cowrie.service honeypot/honeypot-forwarder.service honeypot-vm:/tmp --zone us-central1-a --tunnel-through-iap
gcloud compute ssh honeypot-vm --zone us-central1-a --tunnel-through-iap
```

**b. Move the real SSH server to port 22222 (on the VM):**

```bash
echo "Port 22222" | sudo tee /etc/ssh/sshd_config.d/10-admin-port.conf
sudo sshd -t && sudo systemctl restart ssh
```

Keep this session open. Confirm that you can connect on the new port from a second Cloud Shell tab (see [Admin access](#admin-access)) before you continue, or you could lock yourself out.

**c. Install Cowrie as an unprivileged user (on the VM):**

```bash
sudo apt-get update
sudo apt-get install -y python3-pip python3-venv libssl-dev libffi-dev build-essential libpython3-dev python3-minimal
sudo adduser --disabled-password --gecos "" cowrie
sudo su - cowrie
mkdir ~/honeypot && cd ~/honeypot
python3 -m venv cowrie-env && source cowrie-env/bin/activate
python -m pip install --upgrade pip && python -m pip install cowrie==3.1.11
cowrie init
exit
```

**d. Send port 22 to Cowrie and start both services (on the VM):**

```bash
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y iptables iptables-persistent
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo netfilter-persistent save

sudo mkdir -p /opt/honeypot-forwarder
sudo install -o root -g root -m 755 /tmp/honeypot_forwarder.py /opt/honeypot-forwarder/
sudo install -o root -g root -m 644 /tmp/cowrie.service /tmp/honeypot-forwarder.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cowrie honeypot-forwarder
```

**e. Open the honeypot to the internet (Cloud Shell), only after everything above works:**

```bash
gcloud compute firewall-rules create hp-allow-honeypot-ssh --network honeypot-vpc --direction INGRESS --allow tcp:22 --source-ranges 0.0.0.0/0 --target-tags honeypot
```

### 6. Dashboard

```bash
gcloud iam service-accounts create honeypot-dashboard --display-name="Honeypot dashboard (read only)"

# Read the dataset, and run queries
bq query --use_legacy_sql=false "GRANT \`roles/bigquery.dataViewer\` ON SCHEMA \`$PROJECT_ID.honeypot_data\` TO 'serviceAccount:honeypot-dashboard@$PROJECT_ID.iam.gserviceaccount.com'"
gcloud projects add-iam-policy-binding $PROJECT_ID --member="serviceAccount:honeypot-dashboard@$PROJECT_ID.iam.gserviceaccount.com" --role="roles/bigquery.jobUser"

gcloud run deploy honeypot-dashboard --source dashboard --region us-central1 --service-account honeypot-dashboard@$PROJECT_ID.iam.gserviceaccount.com --set-env-vars DASHBOARD_DATA_SOURCE=bigquery --max-instances 2 --allow-unauthenticated
```

The last command prints the dashboard's web address.

## Using and checking the application

**Dashboard address** (refresh the page to see new attacks):

```bash
gcloud run services describe honeypot-dashboard --region us-central1 --format="value(status.url)"
```

**Run the demo attack.** It tries six common passwords, logs in once, and types six harmless commands into the fake shell:

```bash
pip install paramiko
python3 simulator/demo_attack.py
```

**See the newest events:**

```bash
bq query --use_legacy_sql=false 'SELECT event_time, event_type, src_ip, country, username, password FROM honeypot_data.cowrie_events ORDER BY event_time DESC LIMIT 20'
```

### Admin access

```bash
gcloud compute start-iap-tunnel honeypot-vm 22222 --local-host-port=localhost:2200 --zone us-central1-a &
sleep 5
ssh -i ~/.ssh/google_compute_engine -p 2200 $USER@localhost
```

### Health check (on the VM)

```bash
sudo systemctl status cowrie honeypot-forwarder --no-pager | grep -E "●|Active"
sudo journalctl -u honeypot-forwarder -n 5 --no-pager
```

Both services should say `active (running)`. Restart one with `sudo systemctl restart cowrie` or `sudo systemctl restart honeypot-forwarder`.

**Safety:** never open files in `/home/cowrie/honeypot/var/lib/cowrie/downloads`. They may be malware that attackers tried to download.

**Emergency stop.** This closes the honeypot to the internet within seconds:

```bash
gcloud compute firewall-rules delete hp-allow-honeypot-ssh
```

## Team contributions

* **Ben:** Google Cloud project, budget alert, isolated network, firewall and VM; demo attack script; infrastructure screenshots.
* **Matt:** data pipeline (Pub/Sub, processing function, geolocation, BigQuery table); Cowrie setup and log forwarder; documentation.
* **Brenda:** dashboard web app, including the queries, world map and tables; sample data; Cloud Run deployment.

All three members can explain every part of the architecture and code.

## Credits and AI use

* **Cowrie** SSH honeypot by Michel Oosterhof and contributors, BSD 3 Clause license: https://github.com/cowrie/cowrie. Installed by following the official guide at https://docs.cowrie.org. The forwarder, pipeline, dashboard, demo script and service files are our own work.
* **ip-api.com** free geolocation service, and **Plotly** for the world map.
* **AI use:** Claude (Anthropic) was used to review the configuration, design the pipeline and table schema, write and comment code, draw the architecture diagram, and draft documentation. The team ran, tested and verified the work.

## Teardown

After grading, in this order:

1. Delete the firewall rule `hp-allow-honeypot-ssh`, which closes the honeypot immediately.
2. Delete `honeypot-vm`, the only resource that costs money all the time.
3. Delete the Cloud Run service `honeypot-dashboard`, the function `process-honeypot-event`, the topic `honeypot-events`, the dataset `honeypot_data` and the three service accounts. Or shut down the whole project, which removes everything.
