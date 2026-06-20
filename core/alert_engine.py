"""
Alert Engine.

Observa as saídas do Trust Engine e do Anomaly Detector e decide quando
emitir um alerta de segurança, evitando spam através de um cooldown por
(dispositivo, tipo de alerta).
"""
import time

import sys, os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config
from core.logger import get_logger
from database import db

log = get_logger("core.alert_engine")


def _cooldown_active(device_id, alert_type):
    last = db.get_last_alert_of_type(device_id, alert_type)
    if last is None:
        return False
    return (time.time() - last["timestamp"]) < config.ALERT_COOLDOWN_SECONDS


def raise_alert(device_id, severity, alert_type, message):
    """Cria um alerta respeitando o cooldown por (dispositivo, tipo). Pode ser
    chamado por outros módulos (ex.: mqtt_listener para dispositivos desconhecidos)."""
    if _cooldown_active(device_id, alert_type):
        log.debug("alerta suprimido por cooldown: device=%s type=%s", device_id, alert_type)
        return None
    db.insert_alert(device_id, severity, alert_type, message)
    log.info("alerta criado: device=%s severity=%s type=%s", device_id, severity, alert_type)
    return {"device_id": device_id, "severity": severity, "alert_type": alert_type, "message": message}


# alias interno mantido por compatibilidade com chamadas dentro deste módulo
_raise = raise_alert


def evaluate(device_id, trust_result, anomaly_score, anomaly_details, auth_result, recent_auth_failures):
    """
    Avalia todos os sinais de uma interação e emite 0..N alertas.
    Retorna a lista de alertas efetivamente criados (já filtrando cooldown).
    """
    created = []
    score = trust_result["score"]
    decision = trust_result["decision"]

    # 1) Possível brute force / credential stuffing
    if recent_auth_failures >= config.BRUTE_FORCE_FAIL_THRESHOLD:
        alert = _raise(
            device_id, "CRITICAL", "BRUTE_FORCE",
            f"{recent_auth_failures} falhas de autenticação em "
            f"{config.BRUTE_FORCE_WINDOW_SECONDS}s — possível ataque de força bruta."
        )
        if alert:
            created.append(alert)

    # 2) Falha de autenticação isolada (assinatura inválida / replay)
    elif not auth_result.ok:
        alert = _raise(
            device_id, "MEDIUM", "AUTH_FAILURE",
            f"Falha de autenticação: {auth_result.reason}."
        )
        if alert:
            created.append(alert)

    # 3) Anomalia comportamental relevante
    if anomaly_score >= 0.75:
        alert = _raise(
            device_id, "HIGH", "ANOMALY",
            f"Comportamento altamente anômalo detectado (score={anomaly_score:.2f}). "
            f"Detalhes: {_summarize_anomaly(anomaly_details)}"
        )
        if alert:
            created.append(alert)
    elif anomaly_score >= 0.4:
        alert = _raise(
            device_id, "LOW", "ANOMALY",
            f"Comportamento incomum detectado (score={anomaly_score:.2f}). "
            f"Detalhes: {_summarize_anomaly(anomaly_details)}"
        )
        if alert:
            created.append(alert)

    # 4) Mudança de decisão de acesso para DENY
    if decision == "DENY" and trust_result.get("previous_score") not in (None,):
        if trust_result["previous_score"] >= config.TRUST_THRESHOLD_CHALLENGE:
            alert = _raise(
                device_id, "CRITICAL", "ACCESS_DENIED",
                f"Trust score caiu para {score:.1f} — acesso do dispositivo foi REVOGADO (quarentena)."
            )
            if alert:
                created.append(alert)

    return created


def _summarize_anomaly(details):
    flagged = [m for m, d in details.get("metric_scores", {}).items() if d.get("anomalous")]
    parts = []
    if flagged:
        parts.append("métricas fora do padrão: " + ", ".join(flagged))
    if details.get("rate_score", 0) > 0.3:
        parts.append("taxa de mensagens muito acima do normal")
    return "; ".join(parts) if parts else "padrão geral fora do histórico"
