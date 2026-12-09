#!/usr/bin/env python3
"""
demo_attack.py: a safe, scripted "attack" on OUR OWN honeypot for the live demo.

What it does:
  1. Tries a handful of common username/password pairs that bots really use.
     Each try is a separate SSH connection, the way real bots behave.
     Rejected tries -> cowrie.login.failed rows; accepted ones ->
     cowrie.login.success rows.
  2. Logs in once with a password Cowrie accepts -> cowrie.login.success row.
  3. Types a few harmless reconnaissance commands into Cowrie's FAKE shell
     -> cowrie.command.input rows. Nothing runs on a real system.

The events then travel the normal path: Cowrie -> forwarder -> Pub/Sub ->
function -> BigQuery -> dashboard, so the audience can watch them appear.

Safety:
  * It only ever connects to honeypot-vm. It asks gcloud for the VM's public
    IP and refuses any other target. Run it from Cloud Shell.
  * No downloads (wget/curl). Those would make Cowrie fetch real URLs.
  * Every demo run uses the marker password below for its successful login,
    so the demo rows are easy to find and delete afterwards.

Usage (Cloud Shell):
    pip install paramiko
    python3 demo_attack.py               # one run
    python3 demo_attack.py --rounds 3    # three runs
    python3 demo_attack.py --dry-run     # show the plan without connecting

AI use: written with help from Claude (Anthropic), reviewed and tested by the team.
"""

import argparse
import subprocess
import sys
import time

PROJECT_ID = "cis437-cyberstudents-honeypot"
ZONE = "us-central1-a"
VM_NAME = "honeypot-vm"
PORT = 22  # the honeypot port; never the real admin port 22222

# Real-world bot favorites. Cowrie rejects root with "root" or "123456";
# depending on its user database it may let the other usernames in, which is
# fine: that is exactly what a honeypot is for.
PASSWORD_TRIES = [
    ("root", "123456"),
    ("root", "root"),
    ("admin", "admin"),
    ("ubuntu", "ubuntu"),
    ("pi", "raspberry"),
    ("oracle", "oracle"),
]

# Cowrie accepts root with almost any other password. This one marks demo rows.
DEMO_USER = "root"
DEMO_PASSWORD = "cis437-demo"

# Typical things a bot runs right after getting in. All harmless; Cowrie fakes them.
COMMANDS = [
    "whoami",
    "uname -a",
    "cat /proc/cpuinfo | grep 'model name' | head -1",
    "free -m",
    "cat /etc/passwd | head -5",
    "ls -la /tmp",
]

CLIENT_VERSION = "SSH-2.0-CIS437_DemoAttack"


def honeypot_ip():
    """Ask gcloud for honeypot-vm's public IP. This is the only allowed target."""
    try:
        out = subprocess.run(
            [
                "gcloud", "compute", "instances", "describe", VM_NAME,
                "--project", PROJECT_ID, "--zone", ZONE,
                "--format=value(networkInterfaces[0].accessConfigs[0].natIP)",
            ],
            capture_output=True, text=True, timeout=60, check=True,
        )
    except FileNotFoundError:
        sys.exit("gcloud not found. Run this from Cloud Shell.")
    except subprocess.CalledProcessError as e:
        sys.exit(f"Could not look up {VM_NAME}'s IP:\n{e.stderr.strip()}")
    ip = out.stdout.strip()
    if not ip:
        sys.exit(f"{VM_NAME} has no public IP. Is it running?")
    return ip


def open_transport(host):
    """Start an SSH connection. Host key isn't checked: the target is our own decoy."""
    import paramiko

    t = paramiko.Transport((host, PORT))
    t.local_version = CLIENT_VERSION
    t.banner_timeout = 15
    t.start_client(timeout=15)
    return t


def try_login(host, user, password):
    """One connection, one password attempt. Returns True if Cowrie let us in."""
    import paramiko

    t = open_transport(host)
    try:
        t.auth_password(user, password)
        return t.is_authenticated()
    except paramiko.AuthenticationException:
        return False
    finally:
        t.close()


def read_available(chan, wait):
    """Collect whatever the fake shell sends within `wait` seconds."""
    out = b""
    end = time.time() + wait
    while time.time() < end:
        if chan.recv_ready():
            out += chan.recv(4096)
        else:
            time.sleep(0.1)
    return out.decode(errors="replace")


def run_session(host, delay):
    """Log in with the demo password and type each command into the fake shell.

    Uses an interactive shell (like a person or bot typing), which is how most
    real attackers use Cowrie. Each command is logged as cowrie.command.input.
    """
    t = open_transport(host)
    try:
        t.auth_password(DEMO_USER, DEMO_PASSWORD)
        print(f"  [+] {DEMO_USER + ' / ' + DEMO_PASSWORD:<22}  ACCEPTED (fake shell)")
        chan = t.open_session()
        chan.get_pty(term="xterm", width=120, height=40)
        chan.invoke_shell()
        read_available(chan, 2)  # skip the login banner and first prompt
        for cmd in COMMANDS:
            time.sleep(delay)
            chan.send(cmd + "\n")
            output = read_available(chan, 2)
            # Drop the echoed command and the prompt; keep the first real line.
            lines = [
                ln.strip() for ln in output.replace("\r", "").splitlines()
                if ln.strip() and cmd not in ln and not ln.rstrip().endswith(("#", "$"))
            ]
            preview = lines[0][:70] if lines else "(no output)"
            print(f"      $ {cmd}\n        {preview}")
        chan.send("exit\n")
        time.sleep(0.5)
        chan.close()
    finally:
        t.close()


def main():
    p = argparse.ArgumentParser(description="Scripted demo attack on our own honeypot.")
    p.add_argument("--rounds", type=int, default=1, help="how many times to repeat (default 1)")
    p.add_argument("--delay", type=float, default=1.5,
                   help="seconds between steps, so the audience can follow (default 1.5)")
    p.add_argument("--dry-run", action="store_true", help="print the plan without connecting")
    args = p.parse_args()

    if args.dry_run:
        print(f"Target: {VM_NAME} port {PORT} (IP looked up with gcloud at run time)")
        print("Password tries:", ", ".join(f"{u}/{pw}" for u, pw in PASSWORD_TRIES))
        print(f"Successful login: {DEMO_USER}/{DEMO_PASSWORD}")
        print("Commands:", "; ".join(COMMANDS))
        return

    try:
        import paramiko  # noqa: F401
    except ImportError:
        sys.exit("paramiko is missing. Run: pip install paramiko")

    host = honeypot_ip()
    print(f"Target: {VM_NAME} at {host}, port {PORT}\n")

    for r in range(1, args.rounds + 1):
        print(f"Round {r} of {args.rounds}")
        for user, password in PASSWORD_TRIES:
            try:
                ok = try_login(host, user, password)
                status = "ACCEPTED" if ok else "rejected"
            except Exception as e:
                status = f"error: {e}"
            mark = "+" if status == "ACCEPTED" else "-"
            print(f"  [{mark}] {user + ' / ' + password:<22}  {status}")
            time.sleep(args.delay)
        try:
            run_session(host, args.delay)
        except Exception as e:
            print(f"  [!] demo session failed: {e}")
        print()

    print("Done. Events should reach BigQuery within about a minute.\n")
    print("Check them (Cloud Shell):")
    print("  bq query --use_legacy_sql=false 'SELECT event_time, event_type, username, "
          "password, command_input FROM honeypot_data.cowrie_events "
          f"WHERE src_ip IN (SELECT src_ip FROM honeypot_data.cowrie_events "
          f"WHERE password = \"{DEMO_PASSWORD}\") ORDER BY event_time DESC LIMIT 30'\n")
    print("Remove demo rows after the presentation (wait ~90 min for the streaming buffer):")
    print("  bq query --use_legacy_sql=false 'DELETE FROM honeypot_data.cowrie_events "
          "WHERE src_ip IN (SELECT src_ip FROM honeypot_data.cowrie_events "
          f"WHERE password = \"{DEMO_PASSWORD}\")'")


if __name__ == "__main__":
    main()
