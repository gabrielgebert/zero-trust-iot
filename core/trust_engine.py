"""
Trust Engine - o coração do sistema Zero Trust.

Princípio "never trust, always verify, continuously": cada dispositivo
carrega um trust_score (0-100) que é recalculado a CADA mensagem recebida,
nunca fixado após o login inicial. O score também decai com o tempo quando
o dispositivo fica em silêncio, forçando reverificação periódica.

Fatores considerados a cada atualização:
  - Resultado da autenticação da mensagem (HMAC válido/ inválido)
  - Score de anomalia vindo do AnomalyDetector (comportamento do payload e taxa)
  - Decaimento por inatividade desde a última verificação
  - Falhas de autenticação recentes (possível brute force / dispositivo comprometido)

A saída é (novo_score, decisão), onde decisão ∈ {ALLOW, CHALLENGE, DENY}.
"""
import time

import sys, os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config
from core.logger import get_logger
from database import db

log = get_logger("core.trust_engine")


def _decide(score):
    if score >= config.TRUST_THRESHOLD_ALLOW:
        return "ALLOW"
    if score >= config.TRUST_THRESHOLD_CHALLENGE:
        return "CHALLENGE"
    return "DENY"


def _apply_idle_decay(current_score, last_seen):
    if last_seen is None:
        return current_score
    idle_minutes = max(0.0, (time.time() - last_seen) / 60.0)
    decay = idle_minutes * config.TRUST_DECAY_PER_MINUTE_IDLE
    return max(config.TRUST_SCORE_MIN, current_score - decay)


def evaluate(device_id, auth_ok, anomaly_score, recent_auth_failures):
    """
    Recalcula o trust score de um dispositivo a partir do estado persistido
    e dos sinais da mensagem atual. Persiste o novo estado e o histórico.

    Retorna dict: {score, previous_score, decision, factors}
    """
    device = db.get_device(device_id)
    if device is None:
        # dispositivo desconhecido tentando se comunicar -> zero confiança
        score = 0.0
        factors = {"reason": "dispositivo não registrado"}
        decision = "DENY"
        log.warning("avaliação para dispositivo não registrado: %s", device_id)
        db.insert_trust_history(device_id, score, decision, factors)
        return {"score": score, "previous_score": None, "decision": decision, "factors": factors}

    previous_score = device["trust_score"]
    score = _apply_idle_decay(previous_score, device["last_seen"])

    factors = {
        "idle_decay_applied": round(previous_score - score, 2),
        "auth_ok": auth_ok,
        "anomaly_score": anomaly_score,
        "recent_auth_failures": recent_auth_failures,
    }

    if auth_ok:
        score += config.TRUST_WEIGHT_AUTH_SUCCESS
    else:
        score -= config.TRUST_WEIGHT_AUTH_FAILURE

    anomaly_penalty = anomaly_score * config.TRUST_WEIGHT_ANOMALY
    score -= anomaly_penalty
    factors["anomaly_penalty"] = round(anomaly_penalty, 2)

    # falhas repetidas de autenticação pesam progressivamente mais
    if recent_auth_failures >= config.BRUTE_FORCE_FAIL_THRESHOLD:
        brute_force_penalty = config.TRUST_WEIGHT_AUTH_FAILURE
        score -= brute_force_penalty
        factors["brute_force_penalty"] = brute_force_penalty

    score = max(config.TRUST_SCORE_MIN, min(config.TRUST_SCORE_MAX, score))
    decision = _decide(score)

    factors["final_score"] = round(score, 2)

    db.update_device_trust(device_id, score, decision, last_seen=time.time())
    db.insert_trust_history(device_id, score, decision, factors)

    if decision != _decide(previous_score):
        log.info("mudança de decisão: device=%s %.1f(%s) -> %.1f(%s)",
                  device_id, previous_score, _decide(previous_score), score, decision)
    else:
        log.debug("trust avaliado: device=%s score=%.1f decision=%s", device_id, score, decision)

    return {
        "score": round(score, 2),
        "previous_score": round(previous_score, 2),
        "decision": decision,
        "factors": factors,
    }


def decay_all_idle_devices():
    """
    Tarefa periódica: aplica decaimento de confiança a TODOS os dispositivos
    registrados, mesmo os que não enviaram mensagens recentemente. Isso é o
    que torna a verificação "contínua" e não apenas reativa a eventos.
    """
    affected = 0
    for device in db.get_all_devices():
        new_score = _apply_idle_decay(device["trust_score"], device["last_seen"])
        if new_score != device["trust_score"]:
            decision = _decide(new_score)
            db.update_device_trust(device["device_id"], new_score, decision, last_seen=device["last_seen"])
            affected += 1
    log.debug("decaimento periódico aplicado a %d dispositivo(s)", affected)
