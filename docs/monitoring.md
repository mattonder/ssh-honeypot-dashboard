# Honeypot Monitoring and Daily Checks

How to check that the honeypot is healthy and collecting data. Anyone on the team can do this. It takes about five minutes.

**When:** once each evening until teardown, and once more right before the presentation.

**Where:** some commands run in **Cloud Shell** and some run **on the VM**. Always check your prompt first:
* `yourname@cloudshell` means Cloud Shell.
* `yourname@honeypot-vm` means you are on the VM.

## 1. Connect to the VM

Port 22 is the honeypot, so the real login is on port 22222 and only reachable through Google's IAP tunnel. In **Cloud Shell**:

```bash
gcloud compute start-iap-tunnel honeypot-vm 22222 --local-host-port=localhost:2200 --zone us-central1-a > /dev/null 2>&1 &
sleep 5
ssh -i ~/.ssh/google_compute_engine -p 2200 $USER@localhost
```

* The first line opens a private tunnel from port 2200 in Cloud Shell to port 22222 on the VM, in the background.
* The last line logs you in through that tunnel.
* If it asks to trust the host key, type `yes`.

**First time only:** if you have never connected to this VM, you do not have a key on it yet and the login above will be refused. Run this once in Cloud Shell first:

```bash
gcloud compute ssh honeypot-vm --zone us-central1-a --tunnel-through-iap
```

This creates your SSH key and installs it on the VM. It then connects to port 22, which is **Cowrie, the fake server**. When it asks for a password, press **Ctrl+C**. Your key is installed anyway. Then use the three commands above.

## 2. Health check (on the VM)

```bash
sudo systemctl status cowrie honeypot-forwarder --no-pager | grep -E "●|Active"
sudo journalctl -u honeypot-forwarder -n 5 --no-pager
sudo tail -n 3 /home/cowrie/honeypot/var/log/cowrie/cowrie.json
df -h /
```

What good looks like:
1. **Services:** both `cowrie.service` and `honeypot-forwarder.service` show `active (running)`.
2. **Forwarder log:** recent lines saying `Published ... event(s)`. That means attacks are being sent to the pipeline.
3. **Cowrie log:** recent events with attacker IP addresses in `src_ip`.
4. **Disk:** the `Use%` column under about 80%.

## 3. If something is wrong (on the VM)

A service shows `failed` or `inactive`:
```bash
sudo systemctl restart cowrie
sudo systemctl restart honeypot-forwarder
sudo systemctl status cowrie honeypot-forwarder --no-pager | grep -E "●|Active"
```

Still failing? Read its recent output and share it with the team:
```bash
sudo journalctl -u cowrie -n 30 --no-pager
sudo journalctl -u honeypot-forwarder -n 30 --no-pager
```

Forwarder says `Publish failed: HTTP 403`: the VM lost permission to publish. Check the grant in Cloud Shell:
```bash
gcloud pubsub topics get-iam-policy honeypot-events
```
It must list `honeypot-vm@cis437-cyberstudents-honeypot.iam.gserviceaccount.com` with `roles/pubsub.publisher`.

## 4. Check the data (in Cloud Shell)

How much has been collected, by event type:
```bash
bq query --use_legacy_sql=false 'SELECT event_type, COUNT(*) AS events, COUNT(DISTINCT src_ip) AS attackers FROM honeypot_data.cowrie_events GROUP BY event_type ORDER BY events DESC'
```

The 20 newest attacks:
```bash
bq query --use_legacy_sql=false 'SELECT event_time, event_type, src_ip, country, username, password FROM honeypot_data.cowrie_events ORDER BY event_time DESC LIMIT 20'
```

Remove our own test traffic so it does not show on the dashboard. Our tests come through Google's IAP range (`35.235.x.x`) or use sessions starting with `e2etest`:
```bash
bq query --use_legacy_sql=false 'DELETE FROM honeypot_data.cowrie_events WHERE session LIKE "e2etest%" OR src_ip LIKE "35.235.%"'
```
If this says the rows are "in the streaming buffer", they are too new to delete. Try again in about 90 minutes.

## 5. Emergency: close the honeypot

If anything looks wrong (strange outgoing traffic, a surprising bill, the VM acting oddly), close it to the internet first and investigate after. In Cloud Shell:
```bash
gcloud compute firewall-rules delete hp-allow-honeypot-ssh
```
This takes effect in seconds. Admin access through IAP still works.

To reopen it later:
```bash
gcloud compute firewall-rules create hp-allow-honeypot-ssh --network honeypot-vpc --direction INGRESS --allow tcp:22 --source-ranges 0.0.0.0/0 --target-tags honeypot
```

## Rules

* **Never use port 22 for admin work.** Port 22 is the fake server. Admin login is only on port 22222 through the IAP tunnel.
* **Never open or run files** in `/home/cowrie/honeypot/var/lib/cowrie/downloads`. They are malware that attackers tried to download, kept only as evidence.
* **Only attack our own honeypot** when testing or demoing.
