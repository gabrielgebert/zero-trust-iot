"""
device_simulator.py — Simula dispositivos IoT publicando telemetria via MQTT.

Modo normal: cada dispositivo publica leituras realistas (com pequena
variação aleatória) em intervalos próprios, assinando cada mensagem com seu
segredo (HMAC), exatamente como um dispositivo legítimo faria.

Modo de ataque (--attacks): adicionalmente, um thread separado simula um
agente malicioso tentando, periodicamente e de forma aleatória, um destes
padrões — útil para testar a detecção do próprio sistema:
  - assinatura inválida (credencial errada / dispositivo clonado)
  - replay de mensagem antiga
  - valores de payload fora da faixa normal (sensor comprometido / sabotagem)
  - flood (taxa de mensagens muito acima do padrão)

Uso:
    python simulator/device_simulator.py                # só tráfego normal
    python simulator/device_simulator.py --attacks       # + cenários de ataque
    python simulator/device_simulator.py --duration 300  # roda por 5 minutos
"""
import argparse
import json
import os
import random
import sys
import threading
import time

import paho.mqtt.client as mqtt

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config, auth

CREDENTIALS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "device_credentials.json")


def load_credentials():
    if not os.path.exists(CREDENTIALS_PATH):
        print("Credenciais não encontradas. Rode primeiro: python init_devices.py")
        sys.exit(1)
    with open(CREDENTIALS_PATH) as f:
        return json.load(f)


def log(tag, msg):
    print(f"[{tag}] {time.strftime('%H:%M:%S')} {msg}", flush=True)


# --------------------------------------------------------------------------
# Geradores de telemetria realista por tipo de dispositivo
# --------------------------------------------------------------------------
class TemperatureSensorState:
    def __init__(self):
        self.temperature = 21.5
        self.humidity = 45.0

    def next_reading(self):
        self.temperature += random.uniform(-0.3, 0.3)
        self.temperature = max(18.0, min(26.0, self.temperature))
        self.humidity += random.uniform(-1.0, 1.0)
        self.humidity = max(30.0, min(60.0, self.humidity))
        return {"temperature": round(self.temperature, 2), "humidity": round(self.humidity, 2)}


class SmartLockState:
    def __init__(self):
        self.battery = 95.0
        self.locked = True

    def next_reading(self):
        self.battery = max(5.0, self.battery - random.uniform(0, 0.05))
        if random.random() < 0.05:
            self.locked = not self.locked
        return {"battery": round(self.battery, 1), "locked": int(self.locked)}


class IpCameraState:
    def __init__(self):
        self.bitrate_kbps = 2200.0

    def next_reading(self):
        self.bitrate_kbps += random.uniform(-150, 150)
        self.bitrate_kbps = max(800.0, min(4000.0, self.bitrate_kbps))
        motion = 1 if random.random() < 0.15 else 0
        return {"bitrate_kbps": round(self.bitrate_kbps, 1), "motion_detected": motion}


GENERATORS = {
    "temperature_sensor": (TemperatureSensorState, 5),   # (classe de estado, intervalo em segundos)
    "smart_lock": (SmartLockState, 12),
    "ip_camera": (IpCameraState, 4),
}


# --------------------------------------------------------------------------
# Dispositivo simulado "legítimo"
# --------------------------------------------------------------------------
class SimulatedDevice(threading.Thread):
    def __init__(self, device_id, info, client, stop_event):
        super().__init__(daemon=True)
        self.device_id = device_id
        self.name = info["name"]
        self.device_type = info["device_type"]
        self.secret_key = info["secret_key"]
        self.client = client
        self.stop_event = stop_event

        state_cls, interval = GENERATORS.get(self.device_type, (TemperatureSensorState, 8))
        self.state = state_cls()
        self.interval = interval
        self.topic = f"iot/{self.device_id}/telemetry"

    def run(self):
        log(self.device_id, f"iniciado ({self.device_type}), publicando a cada {self.interval}s")
        while not self.stop_event.is_set():
            payload = self.state.next_reading()
            message = auth.sign_message(self.device_id, payload, self.secret_key)
            self.client.publish(self.topic, json.dumps(message))
            self.stop_event.wait(self.interval)


# --------------------------------------------------------------------------
# Simulador de agente malicioso (para testar a detecção)
# --------------------------------------------------------------------------
class AttackSimulator(threading.Thread):
    SCENARIOS = ["bad_signature", "replay", "payload_spike", "flood"]

    def __init__(self, client, all_device_ids, stop_event, min_gap=25, max_gap=50):
        super().__init__(daemon=True)
        self.client = client
        self.all_device_ids = all_device_ids
        self.stop_event = stop_event
        self.min_gap = min_gap
        self.max_gap = max_gap
        self._captured_message = None  # usado pelo cenário de replay

    def run(self):
        log("attacker", "thread de simulação de ataques iniciada")
        # espera inicial para deixar a baseline 'normal' se estabelecer primeiro
        self.stop_event.wait(20)
        while not self.stop_event.is_set():
            scenario = random.choice(self.SCENARIOS)
            target = random.choice(self.all_device_ids)
            try:
                getattr(self, f"_scenario_{scenario}")(target)
            except Exception as e:
                log("attacker", f"erro executando cenário {scenario}: {e}")
            gap = random.uniform(self.min_gap, self.max_gap)
            self.stop_event.wait(gap)

    def _publish_raw(self, device_id, message):
        self.client.publish(f"iot/{device_id}/telemetry", json.dumps(message))

    def _scenario_bad_signature(self, target):
        log("attacker", f"-> assinatura inválida visando '{target}' (credencial errada / dispositivo clonado)")
        fake_secret = "chave-roubada-incorreta"
        payload = {"temperature": 22.0, "humidity": 40.0}
        message = auth.sign_message(target, payload, fake_secret)
        self._publish_raw(target, message)
        # mantém uma cópia válida em cache (de uma execução anterior, se houver) para o cenário de replay

    def _scenario_replay(self, target):
        if self._captured_message is None:
            # 'captura' uma mensagem própria válida (simulação simplificada de um attacker
            # que interceptou tráfego anteriormente) e a reenvia mais tarde, fora da janela.
            log("attacker", f"-> capturando uma mensagem de '{target}' para reenviar depois (replay)")
            payload = {"temperature": 99.9, "humidity": 5.0}
            # usamos um segredo fictício pois o atacante NÃO conhece o segredo real;
            # ele está reenviando bytes que capturou de uma mensagem antiga (aqui simulado).
            self._captured_message = {
                "device_id": target,
                "timestamp": time.time() - 120,  # mensagem 'antiga'
                "nonce": "captured-nonce-demo",
                "payload": payload,
                "signature": "assinatura-capturada-mas-agora-invalida-pela-janela",
            }
        log("attacker", f"-> reenviando mensagem antiga capturada de '{target}' (replay attack)")
        self._publish_raw(target, self._captured_message)

    def _scenario_payload_spike(self, target):
        log("attacker", f"-> injetando leitura fora da faixa normal em '{target}' (possível sabotagem)")
        # usa um segredo plausível mas incorreto -> também vai falhar na auth,
        # simulando alguém sem acesso ao segredo tentando forjar dados extremos.
        # Para também exercitar a detecção de ANOMALIA (e não só falha de auth),
        # o cenário mais realista é um dispositivo legítimo só que comprometido —
        # aqui simulamos isso assinando com um segredo "vazado" hipotético.
        payload = {"temperature": 95.0, "humidity": 1.5, "bitrate_kbps": 9999.0}
        message = auth.sign_message(target, payload, "chave-vazada-dispositivo-comprometido")
        self._publish_raw(target, message)

    def _scenario_flood(self, target):
        bursts = random.randint(25, 40)
        log("attacker", f"-> flood de {bursts} mensagens em '{target}' em poucos segundos (DoS local)")
        for _ in range(bursts):
            payload = {"temperature": round(random.uniform(20, 23), 1)}
            message = auth.sign_message(target, payload, "chave-de-flood-invalida")
            self._publish_raw(target, message)
            time.sleep(0.05)


# --------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Simulador de dispositivos IoT para o sistema Zero Trust")
    parser.add_argument("--attacks", action="store_true", help="habilita cenários de ataque periódicos")
    parser.add_argument("--duration", type=int, default=0, help="duração em segundos (0 = executa indefinidamente)")
    args = parser.parse_args()

    credentials = load_credentials()
    legit_devices = {k: v for k, v in credentials.items() if v["device_type"] != "unknown"}
    rogue_id = next((k for k, v in credentials.items() if v["device_type"] == "unknown"), None)

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="zerotrust-simulator")
    client.connect(config.MQTT_BROKER_HOST, config.MQTT_BROKER_PORT, config.MQTT_KEEPALIVE)
    client.loop_start()

    stop_event = threading.Event()
    threads = []

    for device_id, info in legit_devices.items():
        t = SimulatedDevice(device_id, info, client, stop_event)
        t.start()
        threads.append(t)

    if args.attacks:
        attack_targets = list(legit_devices.keys())
        if rogue_id:
            attack_targets.append(rogue_id)
        attacker = AttackSimulator(client, attack_targets, stop_event)
        attacker.start()
        threads.append(attacker)
        log("simulator", "cenários de ataque HABILITADOS — alertas devem aparecer no dashboard periodicamente")
    else:
        log("simulator", "rodando apenas com tráfego normal (use --attacks para testar a detecção)")

    try:
        if args.duration > 0:
            time.sleep(args.duration)
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        log("simulator", "encerrando...")
        stop_event.set()
        for t in threads:
            t.join(timeout=2)
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
