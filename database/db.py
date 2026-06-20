"""
Camada de persistência (SQLite).

Cada chamada abre sua própria conexão (modo WAL + busy_timeout) em vez de
compartilhar uma conexão global entre threads, o que é a forma mais segura
de usar SQLite quando o engine MQTT, o simulador e a API Flask acessam o
banco a partir de processos/threads diferentes.
"""
import sqlite3
import time
import json
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config
from core.logger import get_logger

log = get_logger("database")


def get_connection():
    try:
        conn = sqlite3.connect(config.DB_PATH, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error:
        log.error("falha ao conectar ao banco em %s", config.DB_PATH, exc_info=True)
        raise


def init_db():
    os.makedirs(os.path.dirname(config.DB_PATH), exist_ok=True)
    conn = get_connection()
    cur = conn.cursor()

    cur.executescript("""
    CREATE TABLE IF NOT EXISTS devices (
        device_id       TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        device_type     TEXT NOT NULL,
        secret_key      TEXT NOT NULL,
        trust_score     REAL NOT NULL DEFAULT 55.0,
        status          TEXT NOT NULL DEFAULT 'CHALLENGE',
        first_seen      REAL,
        last_seen       REAL,
        created_at      REAL NOT NULL
    );

    CREATE TABLE IF NOT EXISTS telemetry (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id   TEXT NOT NULL,
        timestamp   REAL NOT NULL,
        topic       TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        auth_ok     INTEGER NOT NULL,
        anomaly_score REAL DEFAULT 0.0
    );

    CREATE TABLE IF NOT EXISTS trust_history (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id   TEXT NOT NULL,
        timestamp   REAL NOT NULL,
        score       REAL NOT NULL,
        decision    TEXT NOT NULL,
        factors_json TEXT
    );

    CREATE TABLE IF NOT EXISTS auth_log (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id   TEXT NOT NULL,
        timestamp   REAL NOT NULL,
        success     INTEGER NOT NULL,
        reason      TEXT
    );

    CREATE TABLE IF NOT EXISTS alerts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id   TEXT NOT NULL,
        timestamp   REAL NOT NULL,
        severity    TEXT NOT NULL,
        alert_type  TEXT NOT NULL,
        message     TEXT NOT NULL,
        resolved    INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS logs (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   REAL NOT NULL,
        level       TEXT NOT NULL,
        component   TEXT NOT NULL,
        device_id   TEXT,
        message     TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_telemetry_device ON telemetry(device_id, timestamp);
    CREATE INDEX IF NOT EXISTS idx_trust_device ON trust_history(device_id, timestamp);
    CREATE INDEX IF NOT EXISTS idx_auth_device ON auth_log(device_id, timestamp);
    CREATE INDEX IF NOT EXISTS idx_alerts_device ON alerts(device_id, timestamp);
    CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
    CREATE INDEX IF NOT EXISTS idx_logs_level ON logs(level);
    CREATE INDEX IF NOT EXISTS idx_logs_device ON logs(device_id);
    """)
    conn.commit()
    conn.close()
    log.info("schema do banco verificado/criado em %s", config.DB_PATH)
def upsert_device(device_id, name, device_type, secret_key):
    """Cria o dispositivo se não existir. Não sobrescreve se já existir."""
    conn = get_connection()
    now = time.time()
    conn.execute(
        """INSERT INTO devices (device_id, name, device_type, secret_key,
                                 trust_score, status, first_seen, last_seen, created_at)
           VALUES (?, ?, ?, ?, ?, 'CHALLENGE', ?, ?, ?)
           ON CONFLICT(device_id) DO NOTHING""",
        (device_id, name, device_type, secret_key, config.TRUST_SCORE_INITIAL,
         now, now, now),
    )
    conn.commit()
    conn.close()


def get_device(device_id):
    conn = get_connection()
    row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_all_devices():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM devices ORDER BY trust_score ASC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_device_trust(device_id, new_score, status, last_seen=None):
    conn = get_connection()
    conn.execute(
        "UPDATE devices SET trust_score = ?, status = ?, last_seen = ? WHERE device_id = ?",
        (new_score, status, last_seen or time.time(), device_id),
    )
    conn.commit()
    conn.close()


def touch_device_last_seen(device_id):
    conn = get_connection()
    conn.execute("UPDATE devices SET last_seen = ? WHERE device_id = ?", (time.time(), device_id))
    conn.commit()
    conn.close()


# ------------------------------------------------------------- telemetry --
def insert_telemetry(device_id, topic, payload, auth_ok, anomaly_score=0.0, timestamp=None):
    conn = get_connection()
    conn.execute(
        """INSERT INTO telemetry (device_id, timestamp, topic, payload_json, auth_ok, anomaly_score)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (device_id, timestamp or time.time(), topic, json.dumps(payload), int(auth_ok), anomaly_score),
    )
    conn.commit()
    conn.close()


def get_recent_telemetry(device_id, limit=100):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM telemetry WHERE device_id = ? ORDER BY timestamp DESC LIMIT ?",
        (device_id, limit),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_telemetry_window(device_id, seconds):
    """Retorna telemetria dos últimos N segundos (usado para cálculo de taxa)."""
    conn = get_connection()
    cutoff = time.time() - seconds
    rows = conn.execute(
        "SELECT * FROM telemetry WHERE device_id = ? AND timestamp >= ? ORDER BY timestamp ASC",
        (device_id, cutoff),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ---------------------------------------------------------- trust history --
def insert_trust_history(device_id, score, decision, factors):
    conn = get_connection()
    conn.execute(
        """INSERT INTO trust_history (device_id, timestamp, score, decision, factors_json)
           VALUES (?, ?, ?, ?, ?)""",
        (device_id, time.time(), score, decision, json.dumps(factors)),
    )
    conn.commit()
    conn.close()


def get_trust_history(device_id, limit=200):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM trust_history WHERE device_id = ? ORDER BY timestamp DESC LIMIT ?",
        (device_id, limit),
    ).fetchall()
    conn.close()
    return [dict(r) for r in reversed(rows)]


def get_trust_history_all(limit_per_device=60):
    """Histórico recente de TODOS os dispositivos, usado no gráfico geral do dashboard."""
    conn = get_connection()
    rows = conn.execute(
        """SELECT * FROM (
               SELECT *, ROW_NUMBER() OVER (PARTITION BY device_id ORDER BY timestamp DESC) rn
               FROM trust_history
           ) WHERE rn <= ? ORDER BY timestamp ASC""",
        (limit_per_device,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# -------------------------------------------------------------- auth_log --
def insert_auth_log(device_id, success, reason):
    conn = get_connection()
    conn.execute(
        "INSERT INTO auth_log (device_id, timestamp, success, reason) VALUES (?, ?, ?, ?)",
        (device_id, time.time(), int(success), reason),
    )
    conn.commit()
    conn.close()


def count_recent_auth_failures(device_id, seconds):
    conn = get_connection()
    cutoff = time.time() - seconds
    row = conn.execute(
        """SELECT COUNT(*) AS c FROM auth_log
           WHERE device_id = ? AND success = 0 AND timestamp >= ?""",
        (device_id, cutoff),
    ).fetchone()
    conn.close()
    return row["c"] if row else 0


# ---------------------------------------------------------------- alerts --
def insert_alert(device_id, severity, alert_type, message):
    conn = get_connection()
    conn.execute(
        """INSERT INTO alerts (device_id, timestamp, severity, alert_type, message, resolved)
           VALUES (?, ?, ?, ?, ?, 0)""",
        (device_id, time.time(), severity, alert_type, message),
    )
    conn.commit()
    conn.close()


def get_last_alert_of_type(device_id, alert_type):
    conn = get_connection()
    row = conn.execute(
        """SELECT * FROM alerts WHERE device_id = ? AND alert_type = ?
           ORDER BY timestamp DESC LIMIT 1""",
        (device_id, alert_type),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_alerts(limit=100, only_unresolved=False):
    conn = get_connection()
    query = "SELECT * FROM alerts"
    if only_unresolved:
        query += " WHERE resolved = 0"
    query += " ORDER BY timestamp DESC LIMIT ?"
    rows = conn.execute(query, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def resolve_alert(alert_id):
    conn = get_connection()
    conn.execute("UPDATE alerts SET resolved = 1 WHERE id = ?", (alert_id,))
    conn.commit()
    conn.close()


# ------------------------------------------------------------------ logs --
LOGS_MAX_ROWS = 20000  # retenção: evita que a tabela cresça indefinidamente


def insert_log(level, component, message, device_id=None):
    conn = get_connection()
    cur = conn.execute(
        "INSERT INTO logs (timestamp, level, component, device_id, message) VALUES (?, ?, ?, ?, ?)",
        (time.time(), level, component, device_id, message),
    )
    # poda esporádica: a cada ~500 inserções, remove o excedente mais antigo
    if cur.lastrowid % 500 == 0:
        conn.execute(
            """DELETE FROM logs WHERE id IN (
                   SELECT id FROM logs ORDER BY id DESC LIMIT -1 OFFSET ?
               )""",
            (LOGS_MAX_ROWS,),
        )
    conn.commit()
    conn.close()


def get_logs(limit=200, level=None, component=None, device_id=None):
    conn = get_connection()
    query = "SELECT * FROM logs WHERE 1=1"
    params = []
    if level:
        query += " AND level = ?"
        params.append(level.upper())
    if component:
        query += " AND component = ?"
        params.append(component)
    if device_id:
        query += " AND device_id = ?"
        params.append(device_id)
    query += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_stats():
    conn = get_connection()
    total_devices = conn.execute("SELECT COUNT(*) c FROM devices").fetchone()["c"]
    avg_trust = conn.execute("SELECT AVG(trust_score) a FROM devices").fetchone()["a"] or 0
    active_alerts = conn.execute("SELECT COUNT(*) c FROM alerts WHERE resolved = 0").fetchone()["c"]
    denied = conn.execute("SELECT COUNT(*) c FROM devices WHERE status = 'DENY'").fetchone()["c"]
    allowed = conn.execute("SELECT COUNT(*) c FROM devices WHERE status = 'ALLOW'").fetchone()["c"]
    challenge = conn.execute("SELECT COUNT(*) c FROM devices WHERE status = 'CHALLENGE'").fetchone()["c"]
    conn.close()
    return {
        "total_devices": total_devices,
        "avg_trust_score": round(avg_trust, 1),
        "active_alerts": active_alerts,
        "devices_allow": allowed,
        "devices_challenge": challenge,
        "devices_deny": denied,
    }


if __name__ == "__main__":
    init_db()
    print(f"Banco de dados inicializado em: {config.DB_PATH}")
