# Zero Trust Security System para Dispositivos IoT

Sistema de referência que implementa os princípios de **Zero Trust**
("never trust, always verify, continuously") aplicados a dispositivos IoT
comunicando-se via **MQTT (Mosquitto)**. Cada mensagem publicada por um
dispositivo é autenticada, analisada por anomalias e usada para recalcular
em tempo real um **trust score** que determina se o dispositivo é permitido,
desafiado ou colocado em quarentena.

## Arquitetura

```
 ┌─────────────────┐        MQTT (iot/{id}/telemetry)         ┌─────────────────────┐
 │ device_simulator│ ───────────────────────────────────────▶│  mosquitto (broker)  │
 │  (dispositivos  │◀─────────────────────────────────────── │                      │
 │   IoT simulados)│        MQTT (zerotrust/{id}/decision)    └──────────┬──────────┘
 └─────────────────┘                                                     │
                                                                         ▼
                                                          ┌────────────────────────────┐
                                                          │   mqtt_listener.py         │
                                                          │  (Zero Trust Engine)       │
                                                          │  1. auth.py    (HMAC)      │
                                                          │  2. anomaly_detector.py    │
                                                          │  3. trust_engine.py        │
                                                          │  4. alert_engine.py        │
                                                          └──────────────┬─────────────┘
                                                                         ▼
                                                              ┌──────────────────┐
                                                              │  SQLite (db.py)  │
                                                              └─────────┬────────┘
                                                                         ▼
                                                          ┌────────────────────────────┐
                                                          │   api/app.py (Flask)       │
                                                          │   + static/dashboard.html  │
                                                          │   (Chart.js)               │
                                                          └────────────────────────────┘
```

### Componentes

| Componente | Arquivo | Responsabilidade |
|---|---|---|
| Simulador IoT | `simulator/device_simulator.py` | Simula 3 dispositivos legítimos (sensor de temperatura, fechadura, câmera IP) publicando telemetria inscrita via MQTT. Com `--attacks`, também simula um agente malicioso (assinatura inválida, replay, payload fora da faixa, flood). |
| Autenticação | `core/auth.py` | Verifica assinatura HMAC-SHA256 de cada mensagem, janela anti-replay por timestamp e cache de nonces usados. |
| Detecção de Anomalias | `core/anomaly_detector.py` | Z-score por métrica numérica (janela deslizante) + detecção de taxa de mensagens anômala. |
| Trust Engine | `core/trust_engine.py` | Recalcula o trust score (0–100) a cada mensagem, com decaimento por inatividade, e decide ALLOW / CHALLENGE / DENY. |
| Alert Engine | `core/alert_engine.py` | Gera alertas (com cooldown anti-spam) para falhas de auth, brute force, anomalias e revogação de acesso. |
| Persistência | `database/db.py` | Schema e acesso SQLite (devices, telemetry, trust_history, auth_log, alerts). |
| API / Dashboard | `api/app.py`, `static/dashboard.html` | API REST somente leitura + dashboard SOC-style com Chart.js, atualizado a cada 3s. |

## Pré-requisitos

- Python 3.9+
- Mosquitto instalado (`mosquitto` no PATH do windows). Em Ubuntu/Debian: `sudo apt install mosquitto mosquitto-clients`. Em macOS: `brew install mosquitto`.

## Instalação

```bash
cd zero-trust-iot
python -m venv .venv && source .venv/bin/activate   # opcional, recomendado
pip install -r requirements.txt
```

## Como executar (4 terminais)

**1. Broker MQTT**
```bash
mosquitto -c mosquitto/mosquitto.conf -v
```

**2. Provisionar os dispositivos (gera credenciais e popula o banco)**
```bash
python init_devices.py
```

**3. Zero Trust Engine** (consome o MQTT, roda auth → anomalia → trust → alertas)
```bash
python mqtt_listener.py
```

**4. API + Dashboard**
```bash
python api/app.py
```
Acesse **http://localhost:5000**

**5. Simulador de dispositivos** (em outro terminal)
```bash
# apenas tráfego normal:
python simulator/device_simulator.py

# com cenários de ataque periódicos (para ver o sistema detectar/alertar):
python simulator/device_simulator.py --attacks
```

Em poucos segundos os trust scores aparecem no dashboard e, com `--attacks`,
alertas começam a aparecer no feed em tempo real conforme o motor detecta
assinaturas inválidas, replay attacks, leituras fora do padrão e flood.

## Modelo de confiança (resumo)

- Cada dispositivo recebe  um **segredo HMAC exclusivo** (`init_devices.py`).
- **Toda** mensagem MQTT publicada carrega `device_id`, `timestamp`, `nonce`, `payload` e `signature` — a confiança não é garantida apenas por estar conectado ao broker.
- O **trust score começa neutro** (55/100) e só sobe com sucessos repetidos de autenticação; nunca é fixado permanentemente.
- O score **diminui com inatividade**, forçando reverificação contínua mesmo sem eventos.
- Decisão de acesso: `score ≥ 70` → **ALLOW**, `40 ≤ score < 70` → **CHALLENGE**, `score < 40` → **DENY** (quarentena lógica — a decisão é publicada de volta em `zerotrust/{device_id}/decision`, e um sistema downstream real usaria isso para bloquear o tráfego do dispositivo no gateway/firewall).
