"""
NAICA CFAO — Operational Assurance & Incident Intelligence Schema (v1).

DDL additive uniquement (CREATE TABLE IF NOT EXISTS, CREATE INDEX IF NOT EXISTS).
Aucune table existante n'est supprimée ou modifiée de manière destructive.
Garantit la persistance durable de :
- Événements (transitions d'état significatives uniquement)
- Suivi d'état d'entités (pour filtrer les instantanés répétés)
- Alertes opérationnelles (dédoublonnées par empreinte stable, cycle de vie complet)
- Incidents corrélés (regroupement déterministe sous cause commune)
- Chronologie de preuves d'incident
- Corrélations alertes <-> incidents
- Journal d'audit humain exhaustif
- Règles et enregistrements de suppression
"""

OPERATIONAL_MIGRATIONS = [
    # 1. Événements opérationnels : persistance des TRANSITIONS d'état (jamais d'instantanés répétés)
    """CREATE TABLE IF NOT EXISTS operational_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_key TEXT NOT NULL,
        site TEXT NOT NULL,
        hostname TEXT,
        event_type TEXT NOT NULL,
        previous_state TEXT,
        current_state TEXT NOT NULL,
        transition_time DATETIME NOT NULL,
        confidence REAL DEFAULT 1.0,
        evidence_json TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )""",
    "CREATE INDEX IF NOT EXISTS idx_opev_key_time ON operational_events(event_key, transition_time)",
    "CREATE INDEX IF NOT EXISTS idx_opev_site_time ON operational_events(site, transition_time)",
    "CREATE INDEX IF NOT EXISTS idx_opev_type ON operational_events(event_type)",

    # 2. Suivi du dernier état des entités pour garantir : UP -> DOWN -> DOWN -> DOWN ne produit qu'une transition
    """CREATE TABLE IF NOT EXISTS operational_entity_states (
        entity_key TEXT PRIMARY KEY,
        site TEXT NOT NULL,
        hostname TEXT,
        event_type TEXT NOT NULL,
        last_state TEXT NOT NULL,
        last_transition_at DATETIME NOT NULL,
        last_observed_at DATETIME NOT NULL,
        observation_count INTEGER DEFAULT 1,
        evidence_json TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_opstate_site ON operational_entity_states(site)",

    # 3. Alertes opérationnelles : distinctes des constats (findings) et des incidents
    """CREATE TABLE IF NOT EXISTS operational_alerts (
        id TEXT PRIMARY KEY,
        fingerprint TEXT UNIQUE NOT NULL,
        site TEXT NOT NULL,
        device_hostname TEXT,
        device_role TEXT,
        finding_type TEXT NOT NULL,
        target TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        source_severity TEXT NOT NULL,
        operational_priority TEXT NOT NULL,
        priority_score REAL NOT NULL,
        priority_components_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN',
        evidence_state TEXT NOT NULL,
        evidence_timestamp DATETIME,
        evidence_freshness TEXT NOT NULL,
        site_trust TEXT NOT NULL,
        eligibility_reason TEXT NOT NULL,
        suppression_reason TEXT,
        suppression_note TEXT,
        suppressed_until DATETIME,
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        occurrence_count INTEGER DEFAULT 1,
        acknowledged_at DATETIME,
        acknowledged_by TEXT,
        acknowledged_note TEXT,
        resolved_at DATETIME,
        resolved_by TEXT,
        resolution_reason TEXT,
        resolution_note TEXT,
        blast_radius_json TEXT,
        change_correlation_json TEXT,
        evidence_payload_json TEXT,
        incident_id TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )""",
    "CREATE INDEX IF NOT EXISTS idx_opalert_site_status ON operational_alerts(site, status)",
    "CREATE INDEX IF NOT EXISTS idx_opalert_prio_status ON operational_alerts(operational_priority, status)",
    "CREATE INDEX IF NOT EXISTS idx_opalert_fingerprint ON operational_alerts(fingerprint)",
    "CREATE INDEX IF NOT EXISTS idx_opalert_incident ON operational_alerts(incident_id)",

    # 4. Incidents opérationnels corrélés
    """CREATE TABLE IF NOT EXISTS operational_incidents (
        id TEXT PRIMARY KEY,
        incident_number INTEGER UNIQUE,
        site TEXT NOT NULL,
        title TEXT NOT NULL,
        kind TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN',
        severity TEXT NOT NULL,
        priority_score REAL DEFAULT 0.0,
        primary_device TEXT,
        owner TEXT,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        resolved_at DATETIME,
        resolution_reason TEXT,
        resolution_summary TEXT,
        scope_json TEXT NOT NULL,
        llm_summary TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_opinc_site_status ON operational_incidents(site, status)",
    "CREATE INDEX IF NOT EXISTS idx_opinc_status_sev ON operational_incidents(status, severity)",

    # 5. Chronologie de preuves d'incident (Incident Evidence Timeline)
    """CREATE TABLE IF NOT EXISTS incident_timeline (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES operational_incidents(id) ON DELETE CASCADE,
        timestamp DATETIME NOT NULL,
        source TEXT NOT NULL,
        event TEXT NOT NULL,
        state_transition TEXT,
        evidence TEXT NOT NULL,
        confidence REAL DEFAULT 1.0
    )""",
    "CREATE INDEX IF NOT EXISTS idx_inctime_inc_time ON incident_timeline(incident_id, timestamp)",

    # 6. Corrélations Alertes <-> Incidents
    """CREATE TABLE IF NOT EXISTS alert_incident_correlations (
        incident_id TEXT NOT NULL REFERENCES operational_incidents(id) ON DELETE CASCADE,
        alert_id TEXT NOT NULL REFERENCES operational_alerts(id) ON DELETE CASCADE,
        correlated_at DATETIME NOT NULL,
        correlation_rule TEXT NOT NULL,
        PRIMARY KEY (incident_id, alert_id)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_aic_alert ON alert_incident_correlations(alert_id)",

    # 7. Journal d'Audit Opérationnel (Audit Trail) : qui, quand, pourquoi, ancien état, nouvel état
    """CREATE TABLE IF NOT EXISTS operational_audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        action TEXT NOT NULL,
        actor TEXT NOT NULL,
        previous_state TEXT,
        new_state TEXT,
        reason TEXT,
        note TEXT,
        timestamp DATETIME NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_opaudit_ent ON operational_audit_log(entity_type, entity_id, timestamp)",

    # 8. Règles de suppression déterministes (fenêtres de maintenance, exceptions acceptées, etc.)
    """CREATE TABLE IF NOT EXISTS alert_suppression_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        scope_type TEXT NOT NULL,
        scope_value TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_by TEXT NOT NULL,
        starts_at DATETIME NOT NULL,
        expires_at DATETIME,
        active INTEGER DEFAULT 1,
        metadata_json TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_asupp_scope ON alert_suppression_rules(scope_type, scope_value, active)",
    "ALTER TABLE alert_suppression_rules ADD COLUMN metadata_json TEXT",

    # 9. Enrichissement corrélation (confirmed | candidate | rejected, confidence, reason, root_cause)
    "ALTER TABLE operational_incidents ADD COLUMN correlation_state TEXT DEFAULT 'candidate'",
    "ALTER TABLE operational_incidents ADD COLUMN correlation_confidence REAL DEFAULT 0.5",
    "ALTER TABLE operational_incidents ADD COLUMN correlation_reason TEXT",
    "ALTER TABLE operational_incidents ADD COLUMN root_cause TEXT",
    "ALTER TABLE operational_incidents ADD COLUMN root_cause_state TEXT DEFAULT 'unproven'",
    "ALTER TABLE alert_incident_correlations ADD COLUMN correlation_state TEXT DEFAULT 'candidate'",
    "ALTER TABLE alert_incident_correlations ADD COLUMN correlation_confidence REAL DEFAULT 0.5",
    "ALTER TABLE alert_incident_correlations ADD COLUMN correlation_reason TEXT",
    "ALTER TABLE operational_alerts ADD COLUMN verification_source TEXT",

    # 10. Observations synthétiques déterministes (isolation stricte de la preuve collectée)
    """CREATE TABLE IF NOT EXISTS operational_synthetic_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scenario_id TEXT NOT NULL,
        site TEXT NOT NULL,
        hostname TEXT,
        device_role TEXT,
        observation_type TEXT NOT NULL,
        target TEXT NOT NULL,
        previous_state TEXT,
        current_state TEXT NOT NULL,
        severity TEXT DEFAULT 'MEDIUM',
        evidence_state TEXT DEFAULT 'confirmed',
        evidence_freshness TEXT DEFAULT 'fresh',
        source TEXT NOT NULL DEFAULT 'synthetic_test',
        synthetic INTEGER NOT NULL DEFAULT 1,
        evidence_json TEXT,
        observed_at DATETIME NOT NULL,
        UNIQUE(site, hostname, observation_type, target)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_opsynth_site ON operational_synthetic_observations(site)",

    # 11. RC2 Phase 1 — état de notification porté par le modèle canonique (remplace alerts.notified_*)
    "ALTER TABLE operational_alerts ADD COLUMN notified_mail INTEGER DEFAULT 0",
    "ALTER TABLE operational_alerts ADD COLUMN notified_teams INTEGER DEFAULT 0",

    # 12. RC2 Phase 1 — exécutions du cycle d'évaluation (visibilité des échecs, idempotence, redémarrage sûr)
    """CREATE TABLE IF NOT EXISTS operational_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        trigger TEXT NOT NULL,
        started_at DATETIME NOT NULL,
        finished_at DATETIME,
        status TEXT NOT NULL,
        sites_total INTEGER DEFAULT 0,
        sites_ok INTEGER DEFAULT 0,
        sites_failed INTEGER DEFAULT 0,
        legacy_ingested INTEGER DEFAULT 0,
        duration_ms REAL,
        errors_json TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_oprun_started ON operational_runs(started_at)",
    # dernier résultat d'évaluation par site (lu par les GET : aucune évaluation n'est requise à la lecture)
    """CREATE TABLE IF NOT EXISTS operational_site_snapshots (
        site TEXT PRIMARY KEY,
        evaluated_at DATETIME NOT NULL,
        payload_json TEXT NOT NULL
    )""",
    # bail applicatif : un seul évaluateur à la fois, récupérable après crash (expiration)
    """CREATE TABLE IF NOT EXISTS operational_locks (
        name TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        expires_at DATETIME NOT NULL
    )""",

    # 13. RC2 convergence aval — tickets (cycle de vie LOCAL, livraison séparée) : schéma MIGRÉ, non plus créé à la volée.
    #     Le canal GLPI est un collecteur de courriel : aucune référence externe n'existe tant qu'aucun retour réel n'est branché.
    """CREATE TABLE IF NOT EXISTS operational_tickets (
        id TEXT PRIMARY KEY,
        incident_id TEXT,
        alert_id TEXT,
        ticket_type TEXT NOT NULL,
        site TEXT NOT NULL,
        target TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        recipient_email TEXT NOT NULL,
        subject TEXT NOT NULL,
        body_preview TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN',
        created_by TEXT NOT NULL,
        created_at DATETIME NOT NULL,
        FOREIGN KEY (incident_id) REFERENCES operational_incidents(id) ON DELETE SET NULL,
        FOREIGN KEY (alert_id) REFERENCES operational_alerts(id) ON DELETE SET NULL
    )""",
    "ALTER TABLE operational_tickets ADD COLUMN provider TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN provider_source TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN body TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN delivery_state TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN delivery_mode TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN send_attempts INTEGER DEFAULT 0",
    "ALTER TABLE operational_tickets ADD COLUMN last_attempt_at DATETIME",
    "ALTER TABLE operational_tickets ADD COLUMN sent_at DATETIME",
    "ALTER TABLE operational_tickets ADD COLUMN failure_reason TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN dedup_key TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN source TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN external_reference TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN external_status TEXT",
    "ALTER TABLE operational_tickets ADD COLUMN followup_sent_at DATETIME",
    "ALTER TABLE operational_tickets ADD COLUMN updated_at DATETIME",
    "ALTER TABLE operational_tickets ADD COLUMN resolved_at DATETIME",
    "ALTER TABLE operational_tickets ADD COLUMN closed_at DATETIME",
    # Anciennes lignes (livraison stockée dans `status`) : migration idempotente vers delivery_state / cycle de vie
    """UPDATE operational_tickets SET
           delivery_state = CASE WHEN status = 'SENT_MOCK' THEN 'SENT' ELSE status END,
           delivery_mode = CASE WHEN status = 'SENT_MOCK' THEN 'mock' ELSE 'smtp' END,
           status = 'OPEN',
           updated_at = COALESCE(updated_at, created_at)
       WHERE delivery_state IS NULL""",
    "CREATE INDEX IF NOT EXISTS idx_optick_inc ON operational_tickets(incident_id)",
    "CREATE INDEX IF NOT EXISTS idx_optick_alt ON operational_tickets(alert_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_optick_dedup ON operational_tickets(dedup_key) WHERE dedup_key IS NOT NULL",

    # 14. Notifications : politiques + journal d'audit migrés (événement + fournisseur dans la clé de dédoublonnage)
    """CREATE TABLE IF NOT EXISTS notification_policies (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        scope_type TEXT NOT NULL,
        scope_value TEXT NOT NULL,
        min_severity TEXT NOT NULL,
        channels_json TEXT NOT NULL,
        dedup_window_minutes INTEGER DEFAULT 30,
        allow_quiet_hours_override INTEGER DEFAULT 0,
        active INTEGER DEFAULT 1
    )""",
    "ALTER TABLE notification_policies ADD COLUMN events_json TEXT",
    "ALTER TABLE notification_policies ADD COLUMN provider TEXT",
    "ALTER TABLE notification_policies ADD COLUMN site TEXT",
    """CREATE TABLE IF NOT EXISTS notification_audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        notification_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        channel TEXT NOT NULL,
        recipient TEXT NOT NULL,
        subject TEXT NOT NULL,
        status TEXT NOT NULL,
        error_message TEXT,
        sent_at DATETIME NOT NULL
    )""",
    "ALTER TABLE notification_audit_log ADD COLUMN event_type TEXT",
    "ALTER TABLE notification_audit_log ADD COLUMN event_id TEXT",
    "CREATE INDEX IF NOT EXISTS idx_notif_audit_entity ON notification_audit_log(entity_id, sent_at)",
]

from naica.events.schema import EVENT_ARCHITECTURE_MIGRATIONS as _EVENT_MIGRATIONS
OPERATIONAL_MIGRATIONS = OPERATIONAL_MIGRATIONS + list(_EVENT_MIGRATIONS)


def apply_migrations(conn) -> None:
    """Applique les migrations opérationnelles de façon idempotente."""
    for stmt in OPERATIONAL_MIGRATIONS:
        try:
            conn.execute(stmt)
            conn.commit()
        except Exception:
            pass


