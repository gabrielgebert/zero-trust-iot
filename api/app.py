"""
api/app.py — API Flask + servidor do dashboard.

Endpoints:
  GET  /                                -> dashboard (Chart.js)
  GET  /api/stats                       -> contadores gerais para os cards do topo
  GET  /api/devices                     -> lista de dispositivos com trust score atual
  GET  /api/devices/<device_id>         -> detalhe de um dispositivo
  GET  /api/devices/<device_id>/telemetry?limit=50
  GET  /api/trust-history               -> histórico recente de TODOS os dispositivos (gráfico geral)
  GET  /api/trust-history/<device_id>   -> histórico de um dispositivo específico
  GET  /api/alerts?unresolved=1&limit=50
  POST /api/alerts/<id>/resolve

A API é somente leitura sobre o estado calculado pelo Zero Trust Engine
(mqtt_listener.py), exceto por /resolve que marca alertas como tratados.
"""
import os
import sys

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config
from core.logger import get_logger
from database import db

log = get_logger("api")

STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")

app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="/static")


@app.before_request
def _log_request():
    log.debug("%s %s args=%s", request.method, request.path, dict(request.args))


@app.errorhandler(Exception)
def _log_unhandled_exception(e):
    # Erros HTTP esperados (404, 405, etc.) seguem o fluxo normal do Flask
    # com seu próprio status code — só erros realmente inesperados (bugs,
    # exceções do código da aplicação) são logados como ERROR e viram 500.
    if isinstance(e, HTTPException):
        return e
    log.error("erro não tratado em %s %s", request.method, request.path, exc_info=True)
    return jsonify({"error": "erro interno"}), 500


@app.route("/")
def dashboard():
    return send_from_directory(STATIC_DIR, "dashboard.html")


@app.route("/api/stats")
def api_stats():
    return jsonify(db.get_stats())


@app.route("/api/devices")
def api_devices():
    devices = db.get_all_devices()
    for d in devices:
        d.pop("secret_key", None)  # nunca expor segredos pela API
    return jsonify(devices)


@app.route("/api/devices/<device_id>")
def api_device_detail(device_id):
    device = db.get_device(device_id)
    if device is None:
        return jsonify({"error": "dispositivo não encontrado"}), 404
    device.pop("secret_key", None)
    return jsonify(device)


@app.route("/api/devices/<device_id>/telemetry")
def api_device_telemetry(device_id):
    limit = request.args.get("limit", default=50, type=int)
    rows = db.get_recent_telemetry(device_id, limit=limit)
    return jsonify(list(reversed(rows)))


@app.route("/api/trust-history")
def api_trust_history_all():
    rows = db.get_trust_history_all(limit_per_device=60)
    return jsonify(rows)


@app.route("/api/trust-history/<device_id>")
def api_trust_history_device(device_id):
    limit = request.args.get("limit", default=100, type=int)
    rows = db.get_trust_history(device_id, limit=limit)
    return jsonify(rows)


@app.route("/api/alerts")
def api_alerts():
    limit = request.args.get("limit", default=50, type=int)
    only_unresolved = request.args.get("unresolved", default="0") == "1"
    rows = db.get_alerts(limit=limit, only_unresolved=only_unresolved)
    return jsonify(rows)


@app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
def api_resolve_alert(alert_id):
    db.resolve_alert(alert_id)
    log.info("alerta #%s marcado como resolvido", alert_id)
    return jsonify({"ok": True})


@app.route("/api/logs")
def api_logs():
    limit = request.args.get("limit", default=200, type=int)
    level = request.args.get("level", default=None, type=str)
    component = request.args.get("component", default=None, type=str)
    device_id = request.args.get("device_id", default=None, type=str)
    rows = db.get_logs(limit=limit, level=level, component=component, device_id=device_id)
    return jsonify(rows)


if __name__ == "__main__":
    db.init_db()
    log.info("iniciando API/dashboard em %s:%s", config.API_HOST, config.API_PORT)
    app.run(host=config.API_HOST, port=config.API_PORT, debug=False)
