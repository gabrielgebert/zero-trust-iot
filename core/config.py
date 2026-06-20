"""
Configurações centrais do sistema Zero Trust para IoT.
Todos os módulos (engine, API, simulador) importam deste arquivo
para garantir consistência de parâmetros.
"""
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# --- Banco de dados ---
DB_PATH = os.path.join(BASE_DIR, "database", "zerotrust.db")

# --- MQTT / Mosquitto ---
MQTT_BROKER_HOST = os.environ.get("MQTT_BROKER_HOST", "localhost")
MQTT_BROKER_PORT = int(os.environ.get("MQTT_BROKER_PORT", 1883))
MQTT_KEEPALIVE = 30

# Tópicos
TOPIC_TELEMETRY = "iot/+/telemetry"        # dados de telemetria dos dispositivos
TOPIC_HEARTBEAT = "iot/+/heartbeat"        # sinais de vida
TOPIC_DECISION_FMT = "zerotrust/{device_id}/decision"  # decisão publicada de volta ao dispositivo
TOPIC_ALERTS = "zerotrust/alerts"          # canal de alertas globais

# --- Autenticação (camada de aplicação, independente do broker) ---
# Zero Trust = nunca confiar apenas no transporte (TLS do broker).
# Cada mensagem precisa ser assinada (HMAC) e verificada individualmente.
AUTH_TIMESTAMP_WINDOW_SECONDS = 30   # janela anti-replay
NONCE_CACHE_SIZE = 5000              # nonces recentes mantidos em memória por dispositivo

# --- Trust Engine ---
TRUST_SCORE_INITIAL = 55.0           # score inicial neutro para dispositivo novo
TRUST_SCORE_MIN = 0.0
TRUST_SCORE_MAX = 100.0

TRUST_WEIGHT_AUTH_SUCCESS = 3.0      # recompensa por autenticação válida
TRUST_WEIGHT_AUTH_FAILURE = 18.0     # penalidade por falha de autenticação
TRUST_WEIGHT_ANOMALY = 35.0          # penalidade máxima por anomalia (score 0-1 * peso)
TRUST_WEIGHT_RATE_ABUSE = 20.0       # penalidade por flood / taxa anômala de mensagens
TRUST_DECAY_PER_MINUTE_IDLE = 0.4    # decaimento de confiança por minuto sem novas verificações

# Limiares de decisão de acesso (princípio: never trust, always verify)
TRUST_THRESHOLD_ALLOW = 70.0
TRUST_THRESHOLD_CHALLENGE = 40.0
# abaixo de CHALLENGE => DENY / quarentena

# --- Detecção de anomalias ---
ANOMALY_MIN_SAMPLES = 12             # amostras mínimas antes de calcular z-score
ANOMALY_Z_SOFT_THRESHOLD = 2.0       # |z| abaixo disso = variação normal, sem penalidade
ANOMALY_Z_SCORE_LIMIT = 3.0          # |z| acima disso é marcado como "anômalo" (para relatórios/alertas)
ANOMALY_Z_HARD_THRESHOLD = 5.0       # |z| a partir do qual o anomaly_score satura em 1.0
ANOMALY_WINDOW_SIZE = 50             # tamanho da janela deslizante por métrica
RATE_WINDOW_SECONDS = 60             # janela para cálculo de taxa de mensagens
RATE_BASELINE_MULTIPLIER = 4.0       # acima de N vezes a taxa basal -> anômalo

# --- Alert Engine ---
ALERT_COOLDOWN_SECONDS = 60          # evita spam do mesmo tipo de alerta por dispositivo
BRUTE_FORCE_FAIL_THRESHOLD = 5       # falhas de auth em janela curta -> alerta crítico
BRUTE_FORCE_WINDOW_SECONDS = 60

# --- API / Dashboard ---
API_HOST = os.environ.get("API_HOST", "0.0.0.0")
API_PORT = int(os.environ.get("API_PORT", 5000))

# --- Logging ---
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")          # DEBUG, INFO, WARNING, ERROR
LOG_TO_CONSOLE = os.environ.get("LOG_TO_CONSOLE", "1") == "1"
LOG_MAX_BYTES = 5 * 1024 * 1024     # 5 MB por arquivo antes de rotacionar
LOG_BACKUP_COUNT = 5                # mantém os últimos 5 arquivos rotacionados
LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
