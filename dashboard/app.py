"""
SSH Honeypot Dashboard: Flask web app that runs on Cloud Run.

Data flow:
    viewer opens the page
      -> this app asks BigQuery for the last 7 days of login attempts
      -> the rows are added up in Python (totals, countries, IPs, usernames)
      -> templates/index.html turns the results into the page

The page is built fresh on every request, so refreshing the browser shows the
newest attacks.

Set the environment variable DASHBOARD_DATA_SOURCE=bigquery to use real data.
Without it the app reads sample_data/demo_events.json, so it can be run and
tested on a laptop with no Google Cloud access.
"""

import json
import os
from collections import Counter
from pathlib import Path

from flask import Flask, render_template

app = Flask(__name__)

PROJECT_ID = "cis437-cyberstudents-honeypot"
# Sample events used when the app runs without BigQuery.
SAMPLE_FILE = Path(__file__).resolve().parents[1] / "sample_data" / "demo_events.json"
# Cowrie logs many event types. The dashboard only counts login attempts.
LOGIN_TYPES = {"cowrie.login.failed", "cowrie.login.success"}

# BigQuery does the heavy work: GROUP BY combines identical attempts into one row
# with a count, so the app downloads a small summary and not every event.
# NULLIF and TRIM turn empty text into NULL so blank values are never counted.
# The event_time filter also saves money: the table is partitioned by day, so
# BigQuery only scans the days it needs.
LOGIN_QUERY = """
SELECT
  FORMAT_TIMESTAMP('%Y-%m-%d %H:00', event_time, 'UTC') AS hour_utc,
  event_type,
  NULLIF(TRIM(country), '') AS country,
  NULLIF(TRIM(src_ip), '') AS src_ip,
  NULLIF(TRIM(username), '') AS username,
  NULLIF(password, '') AS password,
  COUNT(*) AS attempts
FROM `cis437-cyberstudents-honeypot.honeypot_data.cowrie_events`
WHERE event_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)
  AND event_type IN ('cowrie.login.failed', 'cowrie.login.success')
GROUP BY hour_utc, event_type, country, src_ip, username, password
"""


def load_sample_rows():
    """Return sample events in the same shape as the BigQuery rows."""
    events = json.loads(SAMPLE_FILE.read_text(encoding="utf-8"))
    for event in events:
        if event["event_type"] in LOGIN_TYPES:
            timestamp = event.get("event_time") or event.get("timestamp")
            # "2026-12-10T14:05:09Z" becomes "2026-12-10 14:00", matching the query.
            yield {
                "hour_utc": timestamp[:13].replace("T", " ") + ":00" if timestamp else None,
                "event_type": event["event_type"],
                "country": event.get("country"),
                "src_ip": event.get("src_ip"),
                "username": (event.get("username") or "").strip(),
                "password": event.get("password"),
                "attempts": 1,
            }


def load_bigquery_rows():
    """
    Run LOGIN_QUERY and return its rows.

    No password or key appears here. On Cloud Run the client signs in as the
    service account honeypot-dashboard, which can only read this dataset.
    """
    # Imported here so sample mode works without this library's credentials.
    from google.cloud import bigquery

    with bigquery.Client(project=PROJECT_ID) as client:
        yield from client.query_and_wait(LOGIN_QUERY)


@app.route("/")
def dashboard():
    """Build the page: load rows, add them up, and fill in the template."""
    use_bigquery = os.getenv("DASHBOARD_DATA_SOURCE") == "bigquery"
    rows = load_bigquery_rows() if use_bigquery else load_sample_rows()

    # A Counter is a dictionary that starts every key at zero, ideal for totals.
    hourly = Counter()
    countries = Counter()
    source_ips = Counter()
    usernames = Counter()
    passwords = Counter()
    total = failed = 0

    # Each row stands for "attempts" identical logins, so add that number, not 1.
    for row in rows:
        count = row["attempts"]
        total += count
        if row["event_type"] == "cowrie.login.failed":
            failed += count
        if row["hour_utc"]:
            hourly[row["hour_utc"]] += count
        if row["country"]:
            countries[row["country"]] += count
        if row["src_ip"]:
            source_ips[row["src_ip"]] += count
        if row["username"]:
            usernames[row["username"]] += count
        if row["password"]:
            passwords[row["password"]] += count

    # The page is public, so show how often the top passwords were used but not
    # the passwords themselves. The real values stay in BigQuery.
    top_passwords = [
        (f"Masked password #{rank}", count)
        for rank, (_, count) in enumerate(passwords.most_common(10), start=1)
    ]

    # Everything passed here becomes a variable inside templates/index.html.
    return render_template(
        "index.html",
        data_label="BigQuery · Last 7 days" if use_bigquery else "Demo · Sample data",
        total_attempts=total,
        failed_logins=failed,
        country_count=len(countries),
        unique_ips=len(source_ips),
        hourly_attempts=sorted(hourly.items()),
        top_countries=countries.most_common(10),
        map_countries=dict(countries),
        top_ips=source_ips.most_common(10),
        top_usernames=usernames.most_common(10),
        top_passwords=top_passwords,
    )
