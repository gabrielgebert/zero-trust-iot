"""
Sistema central de logs do Zero Trust Engine.

Por que um módulo dedicado em vez de prints espalhados:
  - Persistência: prints somem quando o processo roda em background /
    systemd / docker; logs em arquivo sobrevivem e podem ser auditados.
  - Rotação: arquivos são limitados em tamanho (LOG_MAX_BYTES) e rotacionados
    automaticamente, evitando que cresçam sem limite.
  - Separação por preocupação: além do log geral por componente
    (engine.log, api.log, ...), eventos de segurança (auth, anomalias,
    alertas, decisões DENY/CHALLENGE) também vão para um arquivo dedicado
    security.log, e exceções não tratadas vão para errors.log — facilita
    auditoria e troubleshooting sem precisar grep no log geral.
  - Consistência: mesmo formato/timestamp em todos os módulos
    (mqtt_listener, api, auth, trust_engine, anomaly_detector, alert_engine,
    db, simulador, scripts de provisionamento).

Uso típico em qualquer módulo:

    from core.logger import get_logger
    log = get_logger(__name__)

    log.info("mensagem")
    log.warning("algo suspeito")
    log.error("falha", exc_info=True)   # dentro de um except

Eventos de segurança (auth, anomalias, decisões de acesso, alertas) devem
usar o logger de segurança dedicado:

    from core.logger import get_security_logger
    sec_log = get_security_logger()
    sec_log.warning("AUTH_FAILURE device=%s reason=%s", device_id, reason)
"""
import logging
import os
import re
import sys
from logging.handlers import RotatingFileHandler

import sys as _sys
import os as _os
_sys.path.append(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
from core import config

_CONFIGURED_LOGGERS = set()
_SECURITY_LOGGER_NAME = "security"
_DEVICE_ID_RE = re.compile(r"device=([^\s,;]+)")


class _DBLogHandler(logging.Handler):
    """
    Handler que persiste registros de log na tabela `logs` do SQLite, para
    que possam ser consultados pela API/dashboard (não apenas em arquivo).

    O import de database.db é feito sob demanda (dentro de emit) para evitar
    import circular, já que database.db também usa core.logger para seu
    próprio logger de componente.
    """

    _in_emit = False  # guarda de reentrância: evita loop se a própria
                       # gravação no banco falhar e gerar um novo log.error

    def emit(self, record):
        if _DBLogHandler._in_emit:
            return
        try:
            _DBLogHandler._in_emit = True
            from database import db as _db
            message = record.getMessage()
            device_match = _DEVICE_ID_RE.search(message)
            device_id = device_match.group(1) if device_match else None
            _db.insert_log(record.levelname, record.name, message, device_id)
        except Exception:
            # logging nunca deve derrubar a aplicação
            self.handleError(record)
        finally:
            _DBLogHandler._in_emit = False


def _ensure_log_dir():
    os.makedirs(config.LOG_DIR, exist_ok=True)


def _build_formatter():
    return logging.Formatter(fmt=config.LOG_FORMAT, datefmt=config.LOG_DATE_FORMAT)


def _add_rotating_file_handler(logger, filename, level=None):
    _ensure_log_dir()
    path = os.path.join(config.LOG_DIR, filename)
    handler = RotatingFileHandler(
        path,
        maxBytes=config.LOG_MAX_BYTES,
        backupCount=config.LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    handler.setFormatter(_build_formatter())
    if level is not None:
        handler.setLevel(level)
    logger.addHandler(handler)
    return handler


def get_logger(name):
    """
    Retorna um logger configurado para o módulo chamador.

    - Grava em logs/<componente>.log (rotativo), onde <componente> é
      derivado do nome do módulo (ex.: 'mqtt_listener', 'api.app').
    - Também grava em logs/errors.log qualquer mensagem de nível ERROR ou
      acima, vinda de QUALQUER módulo, centralizando falhas para revisão
      rápida.
    - Opcionalmente espelha no console (config.LOG_TO_CONSOLE), útil para
      desenvolvimento/execução em primeiro plano.
    """
    logger = logging.getLogger(name)

    if name in _CONFIGURED_LOGGERS:
        return logger

    logger.setLevel(getattr(logging, config.LOG_LEVEL.upper(), logging.INFO))
    logger.propagate = False  # evita duplicar linhas via o root logger

    # arquivo específico do componente (usa só o primeiro segmento do nome
    # do módulo, ex.: 'core.trust_engine' -> 'core.log' ficaria genérico
    # demais; preferimos o nome completo do arquivo de origem)
    component = name.replace(".", "_")
    _add_rotating_file_handler(logger, f"{component}.log")

    # arquivo central de erros, agregando ERROR/CRITICAL de todos os módulos
    _add_rotating_file_handler(logger, "errors.log", level=logging.ERROR)

    if config.LOG_TO_CONSOLE:
        console = logging.StreamHandler(sys.stdout)
        console.setFormatter(_build_formatter())
        logger.addHandler(console)

    # Persistência no banco para consulta via API/dashboard. O logger de
    # segurança já é curado (só eventos relevantes), então grava tudo a
    # partir de INFO; os demais componentes só gravam WARNING+ no banco
    # para não poluir a tabela com ruído de DEBUG/INFO operacional (esses
    # continuam disponíveis nos arquivos .log de cada componente).
    db_handler = _DBLogHandler()
    db_handler.setLevel(logging.INFO if name == _SECURITY_LOGGER_NAME else logging.WARNING)
    logger.addHandler(db_handler)

    _CONFIGURED_LOGGERS.add(name)
    return logger


def get_security_logger():
    """
    Logger dedicado a eventos de segurança Zero Trust: autenticação
    (sucesso/falha), anomalias relevantes, decisões ALLOW/CHALLENGE/DENY e
    alertas emitidos. Grava em logs/security.log, separado dos logs
    operacionais para facilitar auditoria.
    """
    return get_logger(_SECURITY_LOGGER_NAME)
