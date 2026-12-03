
from flask import Flask, render_template, jsonify
import csv
import os
import psutil
from datetime import datetime, timedelta
from collections import Counter

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TRAFFIC_FILE = os.path.join(BASE_DIR, "network_traffic.csv")
ALERT_FILE = os.path.join(BASE_DIR, "security_alerts.csv")


# Read CSV file
def read_csv(filename):
    if not os.path.exists(filename):
        return []

    try:
        with open(filename, "r", newline="", encoding="utf-8-sig") as file:
            return list(csv.DictReader(file))
    except (OSError, csv.Error):
        return []


# Convert timestamp
def parse_time(value):
    try:
        return datetime.fromisoformat(value.strip())
    except (ValueError, AttributeError):
        return None


# Calculate packet statistics
def get_traffic_data(traffic):

    total = len(traffic)

    tcp = sum(1 for p in traffic if p.get("Protocol") == "TCP")
    udp = sum(1 for p in traffic if p.get("Protocol") == "UDP")
    icmp = sum(1 for p in traffic if p.get("Protocol") == "ICMP")

    other = total - tcp - udp - icmp

    protocols = [
        {"name": "TCP", "count": tcp, "color": "#3b82f6"},
        {"name": "UDP", "count": udp, "color": "#22c55e"},
        {"name": "ICMP", "count": icmp, "color": "#f59e0b"},
        {"name": "Other", "count": other, "color": "#a855f7"}
    ]

    for item in protocols:
        item["percentage"] = round(
            item["count"] / total * 100, 1
        ) if total else 0

    return {
        "total": total,
        "tcp": tcp,
        "udp": udp,
        "icmp": icmp,
        "other": other,
        "protocols": protocols
    }


# Calculate attack types
def get_alert_data(alerts):

    attack_types = Counter(
        a.get("Alert Type", "Unknown") for a in alerts
    )

    return [
        {"name": name, "count": count}
        for name, count in attack_types.items()
    ]


# Seven-day traffic overview
def get_traffic_trend(traffic):

    today = datetime.now().date()

    labels = []
    counts = []

    for i in range(6, -1, -1):

        day = today - timedelta(days=i)
        count = 0

        for packet in traffic:

            timestamp = parse_time(packet.get("Timestamp"))

            if timestamp and timestamp.date() == day:
                count += 1

        labels.append(day.strftime("%b %d"))
        counts.append(count)

    return {
        "labels": labels,
        "packets": counts
    }


# System information
def get_system_status():

    try:
        cpu = psutil.cpu_percent(interval=None)
        memory = psutil.virtual_memory().percent
        disk = psutil.disk_usage(BASE_DIR).percent

        try:
            connections = psutil.net_connections(kind="inet")

            active = sum(
                1 for c in connections
                if c.status == psutil.CONN_ESTABLISHED
            )

        except (psutil.AccessDenied, OSError):
            active = None

        return {
            "cpu": cpu,
            "memory": memory,
            "disk": disk,
            "active_connections": active
        }

    except Exception:

        return {
            "cpu": None,
            "memory": None,
            "disk": None,
            "active_connections": None
        }


# Prepare dashboard information
def get_dashboard_data():

    traffic = read_csv(TRAFFIC_FILE)
    alerts = read_csv(ALERT_FILE)

    stats = get_traffic_data(traffic)
    system = get_system_status()

    return {
        "stats": stats,
        "alert_total": len(alerts),
        "attack_types": get_alert_data(alerts),
        "traffic_trend": get_traffic_trend(traffic),
        "recent_traffic": traffic[-15:][::-1],
        "recent_alerts": alerts[-10:][::-1],
        "system": system
    }


# Main dashboard
@app.route("/")
def dashboard():

    return render_template("index.html")


# Dashboard data API
@app.route("/api/dashboard")
def dashboard_api():

    return jsonify(get_dashboard_data())


# Traffic API
@app.route("/api/traffic")
def traffic_api():

    traffic = read_csv(TRAFFIC_FILE)

    return jsonify(traffic[-100:][::-1])


# Alerts API
@app.route("/api/alerts")
def alerts_api():

    alerts = read_csv(ALERT_FILE)

    return jsonify(alerts[-100:][::-1])

@app.route("/api/dns")
def dns_api():
    dns_file = os.path.join(BASE_DIR, "dns_logs.csv")
    dns_data = read_csv(dns_file)
    return jsonify(dns_data[-100:][::-1])

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
