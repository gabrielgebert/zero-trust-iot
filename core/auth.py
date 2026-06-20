"""
Módulo de Autenticação - camada de aplicação.

Princípio Zero Trust: a confiança no transporte (TLS do broker MQTT) NÃO é
suficiente. Cada mensagem publicada por um dispositivo precisa carregar uma
assinatura HMAC-SHA256 própria, calculada com um segredo exclusivo daquele
dispositivo, mais um nonce e timestamp para impedir ataques de repetição
(replay attacks).

Formato esperado da mensagem (JSON):
{
    "device_id": "dev-001",
    "timestamp": 1718800000.123,
    "nonce": "0d2f...",
    "payload": { ... dados do sensor ... },
    "signature": "hex hmac-sha256"
}
"""
import hmac
import hashlib
import json
import time
from collections import deque, defaultdict

import sys, os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config
from core.logger import get_logger

log = get_logger("core.auth")


class NonceCache:
    """Mantém os nonces recentes por dispositivo para detectar replay attacks."""

    def __init__(self, max_size=config.NONCE_CACHE_SIZE):
        self.max_size = max_size
        self._seen = defaultdict(set)
        self._order = defaultdict(deque)

    def seen_before(self, device_id, nonce):
        return nonce in self._seen[device_id]

    def remember(self, device_id, nonce):
        seen = self._seen[device_id]
        order = self._order[device_id]
        seen.add(nonce)
        order.append(nonce)
        if len(order) > self.max_size:
            oldest = order.popleft()
            seen.discard(oldest)


# instância global compartilhada pelo processo do engine
_nonce_cache = NonceCache()


def compute_signature(device_id, timestamp, nonce, payload, secret_key):
    """Calcula a assinatura HMAC-SHA256 de uma mensagem."""
    canonical = f"{device_id}|{timestamp}|{nonce}|{json.dumps(payload, sort_keys=True, separators=(',', ':'))}"
    digest = hmac.new(secret_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()


def sign_message(device_id, payload, secret_key, nonce=None):
    """Usado pelo simulador de dispositivo para montar uma mensagem assinada."""
    timestamp = time.time()
    nonce = nonce or hashlib.sha256(os.urandom(16)).hexdigest()[:16]
    signature = compute_signature(device_id, timestamp, nonce, payload, secret_key)
    return {
        "device_id": device_id,
        "timestamp": timestamp,
        "nonce": nonce,
        "payload": payload,
        "signature": signature,
    }


class AuthResult:
    def __init__(self, ok, reason):
        self.ok = ok
        self.reason = reason

    def __bool__(self):
        return self.ok


def verify_message(message, secret_key):
    """
    Verifica uma mensagem recebida via MQTT.

    Retorna AuthResult(ok, reason). 'reason' é sempre preenchido, mesmo em
    sucesso, para fins de auditoria (auth_log).
    """
    required_fields = ("device_id", "timestamp", "nonce", "payload", "signature")
    for field in required_fields:
        if field not in message:
            return AuthResult(False, f"campo ausente: {field}")

    device_id = message["device_id"]
    timestamp = message["timestamp"]
    nonce = message["nonce"]
    payload = message["payload"]
    claimed_sig = message["signature"]

    # 1) Janela de tempo - impede mensagens muito antigas (replay) ou do futuro
    now = time.time()
    if abs(now - float(timestamp)) > config.AUTH_TIMESTAMP_WINDOW_SECONDS:
        log.debug("timestamp fora da janela: device=%s delta=%.1fs", device_id, now - float(timestamp))
        return AuthResult(False, "timestamp fora da janela permitida (possível replay)")

    # 2) Nonce não pode ter sido usado antes por esse dispositivo
    if _nonce_cache.seen_before(device_id, nonce):
        log.warning("nonce reutilizado: device=%s nonce=%s", device_id, nonce)
        return AuthResult(False, "nonce reutilizado (replay attack)")

    # 3) Verificação da assinatura HMAC (comparação em tempo constante)
    expected_sig = compute_signature(device_id, timestamp, nonce, payload, secret_key)
    if not hmac.compare_digest(expected_sig, claimed_sig):
        log.warning("assinatura HMAC inválida: device=%s", device_id)
        return AuthResult(False, "assinatura HMAC inválida")

    # Sucesso -> registra nonce para não ser reaproveitado
    _nonce_cache.remember(device_id, nonce)
    return AuthResult(True, "autenticado")
