"""
Motor de Detecção de Anomalias.

Abordagem estatística, sem dependências externas pesadas (numpy/sklearn):
  1) Para cada métrica numérica do payload, mantemos uma janela deslizante
     por dispositivo e calculamos média/desvio-padrão -> z-score do valor
     mais recente. |z| alto = valor estatisticamente incomum.
  2) Detecção de taxa: comparamos a frequência de mensagens na última janela
     com a taxa basal aprendida do próprio dispositivo (flood / DDoS local).

O resultado é um anomaly_score contínuo entre 0.0 (normal) e 1.0 (altamente
anômalo), combinando os dois sinais acima.
"""
import math
import time
from collections import deque, defaultdict

import sys, os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config
from core.logger import get_logger

log = get_logger("core.anomaly_detector")


class _MetricWindow:
    """Janela deslizante simples para uma métrica numérica de um dispositivo."""

    def __init__(self, size=config.ANOMALY_WINDOW_SIZE):
        self.values = deque(maxlen=size)

    def add(self, value):
        self.values.append(value)

    def mean_std(self):
        n = len(self.values)
        if n == 0:
            return 0.0, 0.0
        mean = sum(self.values) / n
        if n < 2:
            return mean, 0.0
        # desvio-padrão AMOSTRAL (divisor n-1, correção de Bessel). Usar o
        # divisor populacional (n) aqui subestima o desvio em amostras
        # pequenas e infla artificialmente o z-score, gerando falsos
        # positivos logo no início da coleta de baseline de um dispositivo.
        variance = sum((v - mean) ** 2 for v in self.values) / (n - 1)
        return mean, math.sqrt(variance)

    def z_score(self, value):
        mean, std = self.mean_std()
        if std < 1e-9:
            return 0.0
        return (value - mean) / std


class AnomalyDetector:
    """
    Mantém estado em memória por dispositivo/métrica. Em um sistema com
    múltiplos processos do engine seria necessário compartilhar esse estado
    (ex.: Redis); aqui o engine roda como processo único, então memória local
    é suficiente.
    """

    def __init__(self):
        # device_id -> { metric_name -> _MetricWindow }
        self._windows = defaultdict(dict)
        # device_id -> deque[timestamps] para cálculo de taxa
        self._message_times = defaultdict(lambda: deque(maxlen=500))
        # device_id -> taxa basal aprendida (mensagens/segundo)
        self._baseline_rate = {}

    def _get_window(self, device_id, metric):
        windows = self._windows[device_id]
        if metric not in windows:
            windows[metric] = _MetricWindow()
        return windows[metric]

    def _numeric_fields(self, payload):
        for key, value in payload.items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                yield key, float(value)

    def analyze(self, device_id, payload):
        """
        Retorna (anomaly_score: float 0..1, details: dict) avaliando o payload
        recebido contra o histórico do dispositivo.
        """
        details = {"metric_scores": {}, "rate_score": 0.0}
        metric_z_scores = []

        for metric, value in self._numeric_fields(payload):
            window = self._get_window(device_id, metric)
            if len(window.values) >= config.ANOMALY_MIN_SAMPLES:
                z = window.z_score(value)
                abs_z = abs(z)
                if abs_z <= config.ANOMALY_Z_SOFT_THRESHOLD:
                    # dentro da variação estatística normal -> nenhuma penalidade.
                    # Sem este piso, ruído comum (|z| ~ 1-2, esperado em boa parte
                    # das leituras) corroeria a confiança de um dispositivo saudável.
                    normalized = 0.0
                else:
                    span = config.ANOMALY_Z_HARD_THRESHOLD - config.ANOMALY_Z_SOFT_THRESHOLD
                    normalized = min((abs_z - config.ANOMALY_Z_SOFT_THRESHOLD) / span, 1.0)
                metric_z_scores.append(normalized)
                details["metric_scores"][metric] = {
                    "value": value,
                    "z_score": round(z, 2),
                    "anomalous": abs_z > config.ANOMALY_Z_SCORE_LIMIT,
                }
                if abs_z > config.ANOMALY_Z_SCORE_LIMIT:
                    log.debug("métrica anômala: device=%s metric=%s value=%.2f z=%.2f",
                              device_id, metric, value, z)
            # sempre atualiza a janela com o novo valor (aprendizado contínuo)
            window.add(value)

        rate_score = self._evaluate_rate(device_id)
        details["rate_score"] = round(rate_score, 3)

        metric_score = max(metric_z_scores) if metric_z_scores else 0.0
        # combina os dois sinais, dando peso um pouco maior ao desvio de métricas
        combined = max(metric_score, rate_score)
        details["metric_component"] = round(metric_score, 3)

        return round(combined, 3), details

    def _evaluate_rate(self, device_id):
        now = time.time()
        times = self._message_times[device_id]
        times.append(now)

        window_start = now - config.RATE_WINDOW_SECONDS
        recent = [t for t in times if t >= window_start]
        current_rate = len(recent) / config.RATE_WINDOW_SECONDS

        baseline = self._baseline_rate.get(device_id)
        if baseline is None:
            # primeira observação: aprende a taxa basal gradualmente
            self._baseline_rate[device_id] = current_rate
            return 0.0

        # atualização suave da taxa basal (média móvel exponencial)
        self._baseline_rate[device_id] = 0.9 * baseline + 0.1 * current_rate

        if baseline <= 1e-6:
            return 0.0

        ratio = current_rate / baseline
        if ratio <= config.RATE_BASELINE_MULTIPLIER:
            return 0.0
        # normaliza: quanto mais acima do limiar, mais perto de 1.0
        excess = (ratio - config.RATE_BASELINE_MULTIPLIER) / config.RATE_BASELINE_MULTIPLIER
        log.warning("taxa de mensagens anômala: device=%s rate=%.3f baseline=%.3f ratio=%.1fx",
                    device_id, current_rate, baseline, ratio)
        return min(0.3 + excess, 1.0)


# instância global compartilhada pelo processo do engine
detector = AnomalyDetector()
