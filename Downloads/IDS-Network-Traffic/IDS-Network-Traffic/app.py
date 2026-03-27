"""
IDS Network Traffic Analysis - Flask Application
Intrusion Detection System using ML Models
"""

import os
import json
import random
from datetime import datetime, timedelta

from flask import Flask, render_template, request, jsonify

app = Flask(__name__)
app.secret_key = "ids_secret_key_2026"

# ---------------------------------------------------------------------------
# Simulated data helpers (replace with real model / DB in production)
# ---------------------------------------------------------------------------

ATTACK_TYPES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
PROTOCOLS = ["TCP", "UDP", "ICMP"]
SERVICES = ["http", "ftp", "smtp", "ssh", "dns", "telnet", "pop3"]
SEVERITY_MAP = {"Normal": "safe", "DoS": "high", "Probe": "medium", "R2L": "high", "U2R": "critical"}

# Store alerts in memory (would be a DB in production)
alerts_store = []
traffic_history = []


def generate_traffic_record():
    """Generate a single simulated network traffic record."""
    attack = random.choices(
        ATTACK_TYPES, weights=[60, 15, 12, 8, 5], k=1
    )[0]
    return {
        "id": random.randint(10000, 99999),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}",
        "dst_ip": f"10.0.{random.randint(0, 10)}.{random.randint(1, 254)}",
        "src_port": random.randint(1024, 65535),
        "dst_port": random.choice([80, 443, 22, 21, 25, 53, 3306, 8080]),
        "protocol": random.choice(PROTOCOLS),
        "service": random.choice(SERVICES),
        "duration": round(random.uniform(0, 300), 2),
        "bytes_sent": random.randint(0, 50000),
        "bytes_received": random.randint(0, 80000),
        "packets": random.randint(1, 500),
        "classification": attack,
        "severity": SEVERITY_MAP[attack],
        "confidence": round(random.uniform(0.75, 0.99), 2),
    }


def generate_bulk_traffic(n=50):
    """Generate n traffic records."""
    return [generate_traffic_record() for _ in range(n)]


def get_model_metrics():
    """Return pre-computed model comparison metrics."""
    return {
        "Logistic Regression": {
            "accuracy": 0.8732,
            "precision": 0.8645,
            "recall": 0.8590,
            "f1_score": 0.8617,
        },
        "Decision Tree": {
            "accuracy": 0.9341,
            "precision": 0.9290,
            "recall": 0.9310,
            "f1_score": 0.9300,
        },
        "Random Forest": {
            "accuracy": 0.9678,
            "precision": 0.9650,
            "recall": 0.9620,
            "f1_score": 0.9635,
        },
        "SVM": {
            "accuracy": 0.9215,
            "precision": 0.9180,
            "recall": 0.9130,
            "f1_score": 0.9155,
        },
        "KNN": {
            "accuracy": 0.9456,
            "precision": 0.9410,
            "recall": 0.9380,
            "f1_score": 0.9395,
        },
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    """Dashboard home page."""
    return render_template("index.html")


@app.route("/monitor")
def monitor():
    """Real-time traffic monitoring page."""
    return render_template("monitor.html")


@app.route("/models")
def models():
    """Model comparison page."""
    metrics = get_model_metrics()
    return render_template("models.html", metrics=metrics)


@app.route("/alerts")
def alerts():
    """Alerts page."""
    return render_template("alerts.html")


@app.route("/analyze")
def analyze():
    """Manual traffic analysis page."""
    return render_template("analyze.html")


# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------

@app.route("/api/traffic")
def api_traffic():
    """Return simulated live traffic data."""
    records = generate_bulk_traffic(20)
    return jsonify(records)


@app.route("/api/stats")
def api_stats():
    """Return dashboard statistics."""
    total = random.randint(12000, 15000)
    malicious = random.randint(800, 1500)
    return jsonify({
        "total_packets": total,
        "malicious_count": malicious,
        "safe_count": total - malicious,
        "detection_rate": round(random.uniform(95, 99), 1),
        "false_positive_rate": round(random.uniform(0.5, 3.0), 1),
        "active_alerts": random.randint(3, 15),
        "uptime_hours": random.randint(100, 720),
        "attack_distribution": {
            "DoS": random.randint(200, 500),
            "Probe": random.randint(150, 350),
            "R2L": random.randint(50, 200),
            "U2R": random.randint(10, 80),
        },
        "hourly_traffic": [random.randint(300, 900) for _ in range(24)],
        "hourly_attacks": [random.randint(10, 80) for _ in range(24)],
    })


@app.route("/api/alerts")
def api_alerts():
    """Return recent alerts."""
    alert_list = []
    for i in range(random.randint(5, 12)):
        attack = random.choice(["DoS", "Probe", "R2L", "U2R"])
        minutes_ago = random.randint(1, 120)
        alert_list.append({
            "id": random.randint(1000, 9999),
            "timestamp": (datetime.now() - timedelta(minutes=minutes_ago)).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "type": attack,
            "severity": SEVERITY_MAP[attack],
            "src_ip": f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}",
            "dst_ip": f"10.0.{random.randint(0, 10)}.{random.randint(1, 254)}",
            "message": f"{attack} attack detected from external source",
            "status": random.choice(["new", "investigating", "resolved"]),
        })
    alert_list.sort(key=lambda x: x["timestamp"], reverse=True)
    return jsonify(alert_list)


@app.route("/api/models")
def api_models():
    """Return model metrics as JSON."""
    return jsonify(get_model_metrics())


@app.route("/api/predict", methods=["POST"])
def api_predict():
    """Predict classification for manually entered traffic data."""
    data = request.get_json()
    # Simulated prediction – replace with real model inference
    attack = random.choices(
        ATTACK_TYPES, weights=[50, 20, 15, 10, 5], k=1
    )[0]
    confidence = round(random.uniform(0.80, 0.99), 2)
    return jsonify({
        "classification": attack,
        "severity": SEVERITY_MAP[attack],
        "confidence": confidence,
        "model_used": "Random Forest",
        "features_analyzed": len(data) if data else 0,
    })


@app.route("/api/confusion-matrix")
def api_confusion_matrix():
    """Return confusion matrix data for the best model."""
    # Simulated confusion matrix for Random Forest on NSL-KDD
    matrix = {
        "labels": ["Normal", "DoS", "Probe", "R2L", "U2R"],
        "matrix": [
            [9500, 50, 30, 15, 5],
            [40, 4800, 20, 10, 3],
            [25, 15, 2300, 8, 2],
            [20, 10, 12, 980, 5],
            [5, 3, 4, 6, 220],
        ],
    }
    return jsonify(matrix)


# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True, port=5000)
