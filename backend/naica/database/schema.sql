-- NAICA v2.0 Database Schema
-- SQLite database for network compliance and monitoring

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- Équipements réseau
CREATE TABLE IF NOT EXISTS devices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname    TEXT NOT NULL UNIQUE,
    ip          TEXT NOT NULL,
    site        TEXT NOT NULL,
    role        TEXT,             -- core / distribution / access / poe / firewall
    model       TEXT,
    ios_version TEXT,
    serial      TEXT,
    protocol    TEXT DEFAULT 'telnet',
    last_seen   DATETIME,
    is_reachable BOOLEAN,   -- NULL = jamais mesuré (inconnu), jamais « joignable » par défaut
    is_online   BOOLEAN,    -- idem ; voir naica/status.py
    ping_latency_ms REAL,
    last_ping   DATETIME,
    snmp_enabled BOOLEAN DEFAULT 0,
    snmp_community TEXT,
    requires_jump BOOLEAN DEFAULT 0,
    jump_host_hostname TEXT,
    note        TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Configurations collectées (une ligne par collecte)
CREATE TABLE IF NOT EXISTS configs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    collected_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    running_config  TEXT,
    show_version    TEXT,
    show_trunk      TEXT,
    show_vlan       TEXT,
    show_stp        TEXT,
    checksum        TEXT,          -- SHA256 du running_config
    UNIQUE(device_id, checksum)
);

-- Diffs de configuration
CREATE TABLE IF NOT EXISTS config_diffs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id           INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    detected_at         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    prev_config_id      INTEGER REFERENCES configs(id),
    curr_config_id      INTEGER REFERENCES configs(id),
    diff_text           TEXT,
    affected_sections   TEXT,     -- JSON array: ["vlan", "vty", "snmp", ...]
    severity            TEXT      -- CRITIQUE / HAUTE / MOYENNE
);

-- Résultats d'analyse CIS
CREATE TABLE IF NOT EXISTS findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    config_id       INTEGER REFERENCES configs(id),
    detected_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    rule_id         TEXT,         -- ex: CIS-1.5.2
    rule_name       TEXT,
    description     TEXT,
    severity        TEXT,         -- CRITIQUE / HAUTE / MOYENNE
    remediation_cmd TEXT,
    llm_context     TEXT,         -- analyse contextuelle LLM si disponible
    is_resolved     BOOLEAN DEFAULT 0,
    resolved_at     DATETIME
);

-- CVE associées aux équipements
CREATE TABLE IF NOT EXISTS cve_findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    cve_id          TEXT NOT NULL,
    cvss_score      REAL,
    cvss_vector     TEXT,
    description     TEXT,
    advisory_url    TEXT,
    detected_at     DATETIME DEFAULT CURRENT_TIMESTAMP,
    ios_version     TEXT,
    is_resolved     BOOLEAN DEFAULT 0,
    resolved_at     DATETIME
);

-- Métriques SNMP (rétention 30 jours)
CREATE TABLE IF NOT EXISTS snmp_metrics (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    interface_name  TEXT,
    collected_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    in_bps          REAL,         -- bits/s calculé depuis octets
    out_bps         REAL,
    in_errors       INTEGER,
    out_errors      INTEGER,
    oper_status     TEXT,         -- up / down
    cpu_pct         REAL,
    mem_pct         REAL
);

-- Alertes
CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    device_id       INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    alert_type      TEXT,         -- config_drift / cve / cis_finding / traffic / device_down
    severity        TEXT,
    title           TEXT,
    description     TEXT,
    remediation     TEXT,
    llm_analysis    TEXT,
    notified_mail   BOOLEAN DEFAULT 0,
    notified_teams  BOOLEAN DEFAULT 0,
    is_acked        BOOLEAN DEFAULT 0,
    acked_at        DATETIME
);

-- Scores de conformité (historique pour Grafana)
CREATE TABLE IF NOT EXISTS compliance_scores (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    site            TEXT,
    scored_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    score           INTEGER,
    findings_crit   INTEGER DEFAULT 0,
    findings_high   INTEGER DEFAULT 0,
    findings_med    INTEGER DEFAULT 0,
    cve_critical    INTEGER DEFAULT 0,
    cve_high        INTEGER DEFAULT 0
);

-- Index pour les requêtes Grafana (time series) et performance
CREATE INDEX IF NOT EXISTS idx_snmp_device_time ON snmp_metrics(device_id, collected_at);
CREATE INDEX IF NOT EXISTS idx_scores_site_time ON compliance_scores(site, scored_at);
CREATE INDEX IF NOT EXISTS idx_scores_device_id ON compliance_scores(device_id, id);
CREATE INDEX IF NOT EXISTS idx_configs_device_id ON configs(device_id, id);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at, severity);
CREATE INDEX IF NOT EXISTS idx_findings_device ON findings(device_id, detected_at);
CREATE INDEX IF NOT EXISTS idx_configs_device ON configs(device_id, collected_at);
CREATE INDEX IF NOT EXISTS idx_cve_device ON cve_findings(device_id, detected_at);
CREATE INDEX IF NOT EXISTS idx_devices_site ON devices(site);
CREATE INDEX IF NOT EXISTS idx_devices_reachable ON devices(is_reachable);

-- Trigger pour updated_at sur devices
CREATE TRIGGER IF NOT EXISTS trg_devices_updated_at
AFTER UPDATE ON devices
FOR EACH ROW
WHEN NEW.updated_at IS OLD.updated_at
BEGIN
    UPDATE devices SET updated_at = datetime('now','localtime') WHERE id = OLD.id;
END;
