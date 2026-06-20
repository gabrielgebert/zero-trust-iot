"""
mqtt_listener.py — Processo principal do Zero Trust Engine.

Assina os tópicos MQTT publicados pelos dispositivos IoT (via Mosquitto) e,
para cada mensagem recebida, executa o pipeline completo:

    1. Auth        -> core.auth.verify_message()
    2. Anomaly      -> core.anomaly_detector.detector.analyze()
    3. Trust Engine -> core.trust_engine.evaluate()
    4. Alert Engine -> core.alert_engine.evaluate()
    5. Persistência -> database.db
    6. Publica a decisão de volta para o dispositivo em
       zerotrust/{device_id}/decision

Execute com:  python mqtt_listener.py
Requer um broker Mosquitto rodando em config.MQTT_BROKER_HOST:PORT.
"""
import json
import threading
import time

import paho.mqtt.client as mqtt

from core import config, auth, trust_engine, alert_engine
from core.anomaly_detector import detector
from core.logger import get_logger, get_security_logger
from database import db

log = get_logger("mqtt_listener")
sec_log = get_security_logger()


def handle_message(device_id, topic, message):
    device = db.get_device(device_id)

    if device is None:
        log.warning("mensagem de dispositivo DESCONHECIDO '%s' — ignorando dados, registrando tentativa", device_id)
        sec_log.warning("UNKNOWN_DEVICE device=%s topic=%s", device_id, topic)
        db.insert_auth_log(device_id, success=False, reason="dispositivo não registrado")
        alert_engine.raise_alert(
            device_id, "HIGH", "UNKNOWN_DEVICE",
            "Mensagem recebida de dispositivo não registrado no sistema."
        )
        return

    # 1) Autenticação
    auth_result = auth.verify_message(message, device["secret_key"])
    db.insert_auth_log(device_id, success=auth_result.ok, reason=auth_result.reason)
    if auth_result.ok:
        sec_log.info("AUTH_OK device=%s", device_id)
    else:
        sec_log.warning("AUTH_FAIL device=%s reason=%s", device_id, auth_result.reason)

    payload = message.get("payload", {})

    # 2) Detecção de anomalias (mesmo se a auth falhar, queremos visibilidade do payload)
    anomaly_score, anomaly_details = detector.analyze(device_id, payload) if auth_result.ok else (0.0, {})
    if anomaly_score >= 0.4:
        sec_log.warning("ANOMALY device=%s score=%.3f details=%s", device_id, anomaly_score, anomaly_details)
    else:
        log.debug("anomaly_score device=%s score=%.3f", device_id, anomaly_score)

    db.insert_telemetry(device_id, topic, payload, auth_result.ok, anomaly_score)

    # 3) Trust Engine - reavaliação contínua
    recent_failures = db.count_recent_auth_failures(device_id, config.BRUTE_FORCE_WINDOW_SECONDS)
    trust_result = trust_engine.evaluate(device_id, auth_result.ok, anomaly_score, recent_failures)

    # 4) Alert Engine
    alerts = alert_engine.evaluate(
        device_id, trust_result, anomaly_score, anomaly_details, auth_result, recent_failures
    )
    for a in alerts:
        log.warning("ALERTA [%s] %s: %s", a["severity"], device_id, a["message"])
        sec_log.warning("ALERT severity=%s type=%s device=%s message=%s",
                         a["severity"], a["alert_type"], device_id, a["message"])

    status_icon = {"ALLOW": "✅", "CHALLENGE": "⚠️ ", "DENY": "⛔"}.get(trust_result["decision"], "?")
    log.info("%s %-14s auth=%-4s anomaly=%.2f trust=%.1f -> %s",
              status_icon, device_id, "OK" if auth_result.ok else "FAIL",
              anomaly_score, trust_result["score"], trust_result["decision"])

    if trust_result["decision"] in ("DENY", "CHALLENGE"):
        sec_log.info("DECISION device=%s decision=%s trust_score=%.1f",
                      device_id, trust_result["decision"], trust_result["score"])

    return trust_result


def on_connect(client, userdata, flags, reason_code, properties=None):
    log.info("conectado ao broker MQTT (%s:%s), rc=%s", config.MQTT_BROKER_HOST, config.MQTT_BROKER_PORT, reason_code)
    client.subscribe(config.TOPIC_TELEMETRY)
    client.subscribe(config.TOPIC_HEARTBEAT)
    log.info("inscrito em: %s, %s", config.TOPIC_TELEMETRY, config.TOPIC_HEARTBEAT)


def on_message(client, userdata, msg):
    try:
        parts = msg.topic.split("/")
        device_id = parts[1] if len(parts) > 1 else "unknown"
        message = json.loads(msg.payload.decode("utf-8"))
    except (json.JSONDecodeError, IndexError, UnicodeDecodeError) as e:
        log.warning("mensagem malformada no tópico %s: %s", msg.topic, e)
        return

    try:
        trust_result = handle_message(device_id, msg.topic, message)
    except Exception:
        log.error("erro processando mensagem de %s", device_id, exc_info=True)
        return

    if trust_result is not None:
        decision_topic = config.TOPIC_DECISION_FMT.format(device_id=device_id)
        client.publish(decision_topic, json.dumps({
            "device_id": device_id,
            "decision": trust_result["decision"],
            "trust_score": trust_result["score"],
            "timestamp": time.time(),
        }))


def idle_decay_loop(interval_seconds=30):
    """Thread em background: aplica decaimento de confiança a dispositivos ociosos."""
    while True:
        time.sleep(interval_seconds)
        try:
            trust_engine.decay_all_idle_devices()
        except Exception:
            log.error("erro no decaimento periódico", exc_info=True)


def main():
    db.init_db()
    log.info("banco de dados pronto")

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="zerotrust-engine")
    client.on_connect = on_connect
    client.on_message = on_message

    threading.Thread(target=idle_decay_loop, daemon=True).start()

    log.info("conectando em %s:%s ...", config.MQTT_BROKER_HOST, config.MQTT_BROKER_PORT)
    client.connect(config.MQTT_BROKER_HOST, config.MQTT_BROKER_PORT, config.MQTT_KEEPALIVE)
    client.loop_forever()


if __name__ == "__main__":
    main()
