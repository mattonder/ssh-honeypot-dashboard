#!/usr/bin/env python3
"""
honeypot_forwarder.py: sends Cowrie honeypot events to Google Cloud Pub/Sub.

Where this fits in the project:
    Cowrie (on honeypot-vm) writes one JSON line per event to cowrie.json
      -> THIS SCRIPT follows that file, like `tail -F`
      -> publishes each useful line, unchanged, to Pub/Sub topic "honeypot-events"
      -> Pub/Sub triggers the process-honeypot-event function
      -> the function geolocates the IP and writes a row to BigQuery

Design choices (so the team can explain them):
  1. Standard library only. No pip install is needed on the VM, which means
     fewer things to break. We call the Pub/Sub REST API directly with urllib.
  2. Authentication uses the VM's own service account (honeypot-vm). We ask
     the VM's metadata server for a short lived access token. No key files
     are stored anywhere on the VM, so there is nothing for an attacker to steal
     from disk. That account can ONLY publish to this one topic.
  3. Only selected event types are forwarded (FORWARD_EVENTS below). Cowrie
     logs many protocol detail events per connection; sending all of them
     would cost more function calls and more geolocation lookups for no
     benefit to the dashboard.
  4. The script remembers how far it has read (STATE_PATH), so a restart
     does not resend old events, and it notices Cowrie's daily log rotation.

Run it with DRY_RUN=1 to print what WOULD be published without contacting
Google. That is how we tested it before installing it.

AI use: written with help from Claude (Anthropic), reviewed and tested by the team.
"""

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

# ----------------------------------------------------------------------------
# Settings. Each can be overridden with an environment variable, so the same
# script can be tested on another machine without editing it.
# ----------------------------------------------------------------------------

# Cowrie's JSON log. Cowrie appends one event per line to this file.
LOG_PATH = os.environ.get(
    "COWRIE_LOG", "/home/cowrie/honeypot/var/log/cowrie/cowrie.json"
)

# Small file where we save our read position: "<inode> <byte offset>".
STATE_PATH = os.environ.get(
    "FORWARDER_STATE", "/home/cowrie/honeypot/var/lib/cowrie/forwarder.state"
)

PROJECT_ID = os.environ.get("GCP_PROJECT", "cis437-cyberstudents-honeypot")
TOPIC = os.environ.get("PUBSUB_TOPIC", "honeypot-events")

# Pub/Sub REST endpoint for publishing to one topic.
PUBLISH_URL = (
    f"https://pubsub.googleapis.com/v1/projects/{PROJECT_ID}/topics/{TOPIC}:publish"
)

# Every Compute Engine VM can ask this internal address for an access token
# for the service account attached to the VM. It is only reachable from
# inside the VM itself.
TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/"
    "instance/service-accounts/default/token"
)

# Event types worth sending to the pipeline. Add or remove names here to
# change what reaches BigQuery. Everything else stays only in cowrie.json.
FORWARD_EVENTS = {
    "cowrie.session.connect",        # someone connected (gives us their IP)
    "cowrie.login.failed",           # username and password that did not work
    "cowrie.login.success",          # Cowrie "let them in" (fake shell)
    "cowrie.command.input",          # a command typed in the fake shell
    "cowrie.command.failed",         # a command Cowrie did not recognize
    "cowrie.session.file_download",  # attacker tried to download malware
}

BATCH_MAX = 100        # most lines sent in one publish request
POLL_SECONDS = 1.0     # how often to check the file when nothing is new
RETRY_SECONDS = 5.0    # wait after a failed publish before trying again
MAX_PENDING = 5000     # memory safety cap if Pub/Sub is down for a long time

DRY_RUN = os.environ.get("DRY_RUN") == "1"


def log(message):
    """Print with flush=True so lines show up immediately in journalctl."""
    print(message, flush=True)


# ----------------------------------------------------------------------------
# Authentication: get and cache an access token from the metadata server.
# ----------------------------------------------------------------------------

_token = None
_token_expires_at = 0.0


def get_access_token():
    """Return a valid access token, asking the metadata server only when needed."""
    global _token, _token_expires_at

    # Reuse the cached token until 60 seconds before it expires.
    if _token and time.time() < _token_expires_at - 60:
        return _token

    # The "Metadata-Flavor: Google" header is required. It proves the request
    # came from a program on the VM and was not tricked through a web redirect.
    request = urllib.request.Request(TOKEN_URL, headers={"Metadata-Flavor": "Google"})
    with urllib.request.urlopen(request, timeout=5) as response:
        data = json.load(response)

    _token = data["access_token"]
    _token_expires_at = time.time() + data["expires_in"]
    return _token


# ----------------------------------------------------------------------------
# Publishing
# ----------------------------------------------------------------------------

def publish(lines):
    """
    Publish a list of JSON lines to Pub/Sub in one request.
    Returns True on success, False on any failure (the caller retries).
    """
    if DRY_RUN:
        for line in lines:
            log(f"DRY_RUN would publish: {line}")
        return True

    # Pub/Sub requires each message body to be base64 encoded.
    body = {
        "messages": [
            {"data": base64.b64encode(line.encode("utf-8")).decode("ascii")}
            for line in lines
        ]
    }

    try:
        request = urllib.request.Request(
            PUBLISH_URL,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {get_access_token()}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            response.read()
        log(f"Published {len(lines)} event(s)")
        return True
    except urllib.error.HTTPError as err:
        # For example 403 if the publisher role was removed.
        log(f"Publish failed: HTTP {err.code} {err.read()[:300]!r}")
    except (urllib.error.URLError, OSError, KeyError, ValueError) as err:
        # Network problem, metadata server unreachable, or a bad response.
        log(f"Publish failed: {err}")
    return False


def should_forward(line):
    """True if this log line is valid JSON with an event type we want."""
    try:
        event = json.loads(line)
    except ValueError:
        return False  # a broken line; skip it rather than crash
    return event.get("eventid") in FORWARD_EVENTS


# ----------------------------------------------------------------------------
# Remembering our position in the file
# ----------------------------------------------------------------------------

def load_state():
    """Return (inode, offset) saved by a previous run, or (None, None)."""
    try:
        with open(STATE_PATH) as f:
            inode, offset = f.read().split()
            return int(inode), int(offset)
    except (OSError, ValueError):
        return None, None


def save_state(inode, offset):
    """Save our position. Written to a temp file then renamed, so a crash
    halfway through never leaves a corrupted state file."""
    tmp_path = STATE_PATH + ".tmp"
    with open(tmp_path, "w") as f:
        f.write(f"{inode} {offset}")
    os.replace(tmp_path, STATE_PATH)


def open_log(start_at_end):
    """
    Wait until the log file exists, open it, and return (file, inode).
    start_at_end=True skips everything already in the file.
    """
    while not os.path.exists(LOG_PATH):
        log(f"Waiting for {LOG_PATH} to exist...")
        time.sleep(5)

    f = open(LOG_PATH, "r", encoding="utf-8", errors="replace")
    inode = os.fstat(f.fileno()).st_ino
    if start_at_end:
        f.seek(0, os.SEEK_END)
    return f, inode


# ----------------------------------------------------------------------------
# Main loop
# ----------------------------------------------------------------------------

def main():
    log(f"Forwarding {LOG_PATH} to {PUBLISH_URL}" + ("  [DRY_RUN]" if DRY_RUN else ""))

    # On startup, continue where we left off if the file is the same one
    # (same inode). Otherwise start at the end, so we never flood the
    # pipeline with a backlog of old events.
    saved_inode, saved_offset = load_state()
    f, inode = open_log(start_at_end=True)
    if saved_inode == inode and saved_offset is not None and saved_offset <= os.fstat(f.fileno()).st_size:
        f.seek(saved_offset)
        log(f"Resuming at byte {saved_offset}")
    else:
        log("Starting at the end of the current log")

    pending = []   # lines waiting to be published
    partial = ""   # an incomplete last line Cowrie has not finished writing

    while True:
        line = f.readline()

        if line:
            partial += line
            if not partial.endswith("\n"):
                # Cowrie is mid write. Keep what we have and read again soon.
                time.sleep(0.1)
                continue
            complete, partial = partial.strip(), ""
            if complete and should_forward(complete):
                pending.append(complete)
            # Keep reading quickly until the batch is full or the file is idle.
            if len(pending) < BATCH_MAX:
                continue

        # We get here when the file has nothing new, or the batch is full.
        if pending:
            if publish(pending):
                pending = []
                save_state(inode, f.tell())
            else:
                # Keep the events and retry later. Drop the oldest only if
                # Pub/Sub has been unreachable for a very long time.
                if len(pending) > MAX_PENDING:
                    dropped = len(pending) - MAX_PENDING
                    pending = pending[dropped:]
                    log(f"Dropped {dropped} old event(s) to limit memory")
                time.sleep(RETRY_SECONDS)
                continue
        elif not line:
            # Nothing pending and nothing new: still record our position.
            save_state(inode, f.tell())

        if not line:
            # Check for log rotation. At midnight Cowrie renames cowrie.json
            # and starts a new file. A different inode, or a file smaller
            # than our position, means we must switch to the new file.
            try:
                stat = os.stat(LOG_PATH)
            except FileNotFoundError:
                time.sleep(POLL_SECONDS)
                continue
            if stat.st_ino != inode or stat.st_size < f.tell():
                log("Log rotated, switching to the new file")
                f.close()
                f, inode = open_log(start_at_end=False)  # read the new file from the top
                continue
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
