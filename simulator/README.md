# Demo attack script

`demo_attack.py` runs a short, scripted attack against **our own** honeypot so the dashboard updates live during the presentation.

It does what a typical bot does:
1. Tries six common username/password pairs, one connection each. Cowrie rejects them (`cowrie.login.failed`).
2. Logs in as `root` with the marker password `cis437-demo`, which Cowrie accepts (`cowrie.login.success`).
3. Runs six harmless recon commands (`whoami`, `uname -a`, `free -m`, ...) in Cowrie's fake shell (`cowrie.command.input`).

## Run it (Cloud Shell)

```bash
pip install paramiko
cd ~/ssh-honeypot-dashboard/simulator
python3 demo_attack.py --dry-run      # show the plan, no connections
python3 demo_attack.py                # one round, about 20 seconds
python3 demo_attack.py --rounds 3     # more activity on the dashboard
```

Events reach BigQuery in about a minute. The script prints a query that shows only the demo rows.

## Safety

* The target is never typed in. The script asks `gcloud` for `honeypot-vm`'s public IP and connects only there, on port 22 (Cowrie). It never touches the real admin port 22222.
* No `wget` or `curl` commands, so Cowrie never fetches anything from the internet.
* Nothing runs on a real system. Cowrie fakes every command.

## Cleanup

Every demo login uses the password `cis437-demo`, so the demo rows can be found by source IP. After the presentation (wait about 90 minutes for BigQuery's streaming buffer), run the `DELETE` query the script prints at the end.
