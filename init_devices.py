"""
init_devices.py — Provisiona dispositivos de demonstração no sistema.

Em um cenário real, o provisionamento aconteceria em uma etapa de onboarding
segura (ex.: fábrica grava o segredo num elemento seguro do dispositivo).
Aqui geramos os segredos e os salvamos tanto no banco (servidor) quanto em
um arquivo JSON local que o simulador usa para "conhecer" suas credenciais.

Execute com:  python init_devices.py
"""
import json
import os
import secrets

from database import db
from core.logger import get_logger

log = get_logger("init_devices")

DEVICES = [
    {"device_id": "temp-sensor-01", "name": "Sensor de Temperatura - Sala Servidores", "device_type": "temperature_sensor"},
    {"device_id": "smart-lock-01",  "name": "Fechadura Inteligente - Porta Principal", "device_type": "smart_lock"},
    {"device_id": "ip-camera-01",   "name": "Câmera IP - Corredor B", "device_type": "ip_camera"},
    {"device_id": "rogue-device-01","name": "Dispositivo Não Confiável (demo de ataque)", "device_type": "unknown"},
]

CREDENTIALS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "simulator", "device_credentials.json")


def main():
    db.init_db()
    credentials = {}

    for d in DEVICES:
        secret = secrets.token_hex(32)
        db.upsert_device(d["device_id"], d["name"], d["device_type"], secret)
        existing = db.get_device(d["device_id"])
        credentials[d["device_id"]] = {
            "name": d["name"],
            "device_type": d["device_type"],
            "secret_key": existing["secret_key"],  # usa o que está no banco (não sobrescreve se já existia)
        }
        print(f"✔ {d['device_id']:<18} registrado (trust inicial 55.0)")
        log.info("dispositivo provisionado: %s (%s)", d["device_id"], d["device_type"])

    os.makedirs(os.path.dirname(CREDENTIALS_PATH), exist_ok=True)
    with open(CREDENTIALS_PATH, "w") as f:
        json.dump(credentials, f, indent=2)

    print(f"\nCredenciais salvas em: {CREDENTIALS_PATH}")
    print("Pronto! Agora inicie o broker Mosquitto, depois mqtt_listener.py e por fim o simulador.")
    log.info("provisionamento concluído: %d dispositivo(s), credenciais em %s", len(DEVICES), CREDENTIALS_PATH)


if __name__ == "__main__":
    main()
