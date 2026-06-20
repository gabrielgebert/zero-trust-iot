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
from database import db


def log(msg):
    print(f"[engine] {time.strftime('%H:%M:%S')} {msg}", flush=True)


def handle_message(device_id, topic, message):
    device = db.get_device(device_id)

    if device is None:
        log(f"⚠ mensagem de dispositivo DESCONHECIDO '{device_id}' — ignorando dados, registrando tentativa")
        db.insert_auth_log(device_id, success=False, reason="dispositivo não registrado")
        alert_engine.raise_alert(
            device_id, "HIGH", "UNKNOWN_DEVICE",
            "Mensagem recebida de dispositivo não registrado no sistema."
        )
        return

    # 1) Autenticação
    auth_result = auth.verify_message(message, device["secret_key"])
    db.insert_auth_log(device_id, success=auth_result.ok, reason=auth_result.reason)

    payload = message.get("payload", {})

    # 2) Detecção de anomalias (mesmo se a auth falhar, queremos visibilidade do payload)
    anomaly_score, anomaly_details = detector.analyze(device_id, payload) if auth_result.ok else (0.0, {})

    db.insert_telemetry(device_id, topic, payload, auth_result.ok, anomaly_score)

    # 3) Trust Engine - reavaliação contínua
    recent_failures = db.count_recent_auth_failures(device_id, config.BRUTE_FORCE_WINDOW_SECONDS)
    trust_result = trust_engine.evaluate(device_id, auth_result.ok, anomaly_score, recent_failures)

    # 4) Alert Engine
    alerts = alert_engine.evaluate(
        device_id, trust_result, anomaly_score, anomaly_details, auth_result, recent_failures
    )
    for a in alerts:
        log(f"🚨 ALERTA [{a['severity']}] {device_id}: {a['message']}")

    status_icon = {"ALLOW": "✅", "CHALLENGE": "⚠️ ", "DENY": "⛔"}.get(trust_result["decision"], "?")
    log(f"{status_icon} {device_id:<14} auth={'OK' if auth_result.ok else 'FAIL':<4} "
        f"anomaly={anomaly_score:.2f} trust={trust_result['score']:.1f} -> {trust_result['decision']}")

    return trust_result


def on_connect(client, userdata, flags, reason_code, properties=None):
    log(f"conectado ao broker MQTT ({config.MQTT_BROKER_HOST}:{config.MQTT_BROKER_PORT}), rc={reason_code}")
    client.subscribe(config.TOPIC_TELEMETRY)
    client.subscribe(config.TOPIC_HEARTBEAT)
    log(f"inscrito em: {config.TOPIC_TELEMETRY}, {config.TOPIC_HEARTBEAT}")


def on_message(client, userdata, msg):
    try:
        parts = msg.topic.split("/")
        device_id = parts[1] if len(parts) > 1 else "unknown"
        message = json.loads(msg.payload.decode("utf-8"))
    except (json.JSONDecodeError, IndexError, UnicodeDecodeError) as e:
        log(f"⚠ mensagem malformada no tópico {msg.topic}: {e}")
        return

    try:
        trust_result = handle_message(device_id, msg.topic, message)
    except Exception as e:
        log(f"⚠ erro processando mensagem de {device_id}: {e}")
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
        except Exception as e:
            log(f"⚠ erro no decaimento periódico: {e}")


def main():
    db.init_db()
    log("banco de dados pronto")

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="zerotrust-engine")
    client.on_connect = on_connect
    client.on_message = on_message

    threading.Thread(target=idle_decay_loop, daemon=True).start()

    log(f"conectando em {config.MQTT_BROKER_HOST}:{config.MQTT_BROKER_PORT} ...")
    client.connect(config.MQTT_BROKER_HOST, config.MQTT_BROKER_PORT, config.MQTT_KEEPALIVE)
    client.loop_forever()


if __name__ == "__main__":
    main()
