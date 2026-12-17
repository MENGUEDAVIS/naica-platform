"""
Migrations ADDITIVES d'Infrastructure Assurance v4 (CREATE TABLE IF NOT EXISTS / ADD COLUMN uniquement).
Aucune table existante n'est réécrite, aucune donnée supprimée. Appliquées par db._run_migrations.
"""

MIGRATIONS = [
    # --- configurations : séparer le CONTENU (contrainte UNIQUE héritée) de l'OBSERVATION ----------------
    # `configs` garde UNIQUE(device_id, checksum). Config A -> B -> A produit une vraie nouvelle version :
    # sa colonne `checksum` reçoit un suffixe de révision ("<sha>~r1") pour respecter la contrainte héritée,
    # et `content_checksum` porte le hachage réel du contenu (COALESCE(content_checksum, checksum) partout).
    "ALTER TABLE configs ADD COLUMN content_checksum TEXT",
    """CREATE TABLE IF NOT EXISTS config_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL,
        config_id INTEGER NOT NULL,
        content_checksum TEXT NOT NULL,
        observed_at DATETIME NOT NULL,
        kind TEXT NOT NULL            -- new | unchanged | reverted
    )""",
    "CREATE INDEX IF NOT EXISTS idx_cfgobs_dev ON config_observations(device_id, observed_at)",

    # --- identité d'actif : dernier instantané normalisé par équipement ---------------------------------
    """CREATE TABLE IF NOT EXISTS asset_identity (
        device_id INTEGER PRIMARY KEY,
        hostname TEXT,
        observed_at DATETIME,
        updated_at DATETIME,
        identity_state TEXT,
        identity_confidence REAL,
        exact_pid TEXT,
        pid_state TEXT,
        os_family TEXT,
        version_raw TEXT,
        data TEXT
    )""",

    # --- conflits de preuve : une nouvelle observation qui contredit l'ancienne ne l'écrase pas en silence ---
    """CREATE TABLE IF NOT EXISTS evidence_conflicts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        subject TEXT NOT NULL,            -- hostname / site / vlan:… / link:…
        field TEXT NOT NULL,              -- site | role | model | pid | vlan | gateway | link | wan_provider | fhrp_role | …
        previous TEXT,                    -- JSON {value,state,source,observed_at}
        new TEXT,
        detected_at DATETIME NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',   -- open | acknowledged | resolved
        resolved_at DATETIME,
        note TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_evconf_subject ON evidence_conflicts(subject, field, status)",

    # --- fournisseurs : cache stale-while-revalidate -----------------------------------------------------
    """CREATE TABLE IF NOT EXISTS assurance_cache (
        provider TEXT NOT NULL,
        key TEXT NOT NULL,
        payload TEXT,
        retrieved_at DATETIME,
        ttl_s INTEGER,
        status TEXT,                      -- ok | stale | error
        error TEXT,
        etag TEXT,
        last_attempt_at DATETIME,
        PRIMARY KEY (provider, key)
    )""",
    # Entrées de cycle de vie importées (export portail/contrat) : provenance par entrée
    """CREATE TABLE IF NOT EXISTS lifecycle_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope_kind TEXT NOT NULL,         -- product | release
        key TEXT NOT NULL,                -- PID exact, ou "<os_family> <train>"
        dates TEXT NOT NULL,              -- JSON {milestone: "YYYY-MM-DD"|null}
        source_label TEXT NOT NULL,
        source_url TEXT,
        retrieved_at DATETIME NOT NULL,
        confidence REAL,
        entered_by TEXT,
        imported_at DATETIME NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_lcentries_key ON lifecycle_entries(scope_kind, key)",

    # --- avis de sécurité (contexte conservé) + applicabilité par équipement -----------------------------
    """CREATE TABLE IF NOT EXISTS psirt_advisories (
        advisory_id TEXT PRIMARY KEY,
        os_family TEXT,
        payload TEXT,
        retrieved_at DATETIME
    )""",
    """CREATE TABLE IF NOT EXISTS advisory_applicability (
        device_id INTEGER NOT NULL,
        advisory_id TEXT NOT NULL,
        state TEXT NOT NULL,              -- confirmed | possible | not_applicable | unknown
        confidence REAL,
        reasons TEXT,
        conditions TEXT,
        installed_version TEXT,
        vendor_says_release_affected INTEGER,
        assessed_at DATETIME,
        PRIMARY KEY (device_id, advisory_id)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_advapp_state ON advisory_applicability(device_id, state)",
    "ALTER TABLE cve_findings ADD COLUMN applicability TEXT",
    "ALTER TABLE cve_findings ADD COLUMN advisory_id TEXT",

    # --- lacunes de connaissance (≠ alertes) ---------------------------------------------------------------
    """CREATE TABLE IF NOT EXISTS knowledge_gaps (
        gap_key TEXT PRIMARY KEY,         -- code|site|scope|subject
        code TEXT NOT NULL,
        site TEXT,
        scope TEXT,
        subject TEXT,
        layer INTEGER,
        message TEXT,
        impact TEXT,
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        resolved_at DATETIME
    )""",
    "CREATE INDEX IF NOT EXISTS idx_kgaps_site ON knowledge_gaps(site, resolved_at)",

    # --- découverte lecture seule : sessions + journal des commandes ----------------------------------------
    """CREATE TABLE IF NOT EXISTS discovery_sessions (
        id TEXT PRIMARY KEY,
        created_at DATETIME NOT NULL,
        started_at DATETIME,
        finished_at DATETIME,
        mode TEXT NOT NULL,               -- dry_inventory | read_only
        scope TEXT,                       -- JSON
        options TEXT,
        status TEXT NOT NULL,             -- queued | running | stopping | stopped | done | failed
        requested_by TEXT,
        progress TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS discovery_commands (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        hostname TEXT NOT NULL,
        layer INTEGER,
        command TEXT NOT NULL,
        variant_index INTEGER DEFAULT 0,
        started_at DATETIME NOT NULL,
        duration_ms INTEGER,
        status TEXT NOT NULL,             -- ok | empty | unsupported | timeout | auth_failed | error | skipped
        output_bytes INTEGER,
        error TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_disccmd_sess ON discovery_commands(session_id, hostname)",
    """CREATE TABLE IF NOT EXISTS discovery_device_reports (
        session_id TEXT NOT NULL,
        hostname TEXT NOT NULL,
        report TEXT,
        updated_at DATETIME,
        PRIMARY KEY (session_id, hostname)
    )""",
]
