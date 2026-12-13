-- Finalisation premium : journal d'audit des ACTIONS, gestion minimale des incidents, details mesures des verdicts.
-- Aucune donnee existante n'est supprimee ni modifiee, hormis l'extraction du code de raison deja present dans `events.reason`.

-- 1. Details des verdicts : etape du controle, latence MESUREE par le guard, code de raison stable (core/explain.py).
--    Les lignes anciennes restent a NULL (valeur inconnue, jamais inventee).
ALTER TABLE events ADD COLUMN stage VARCHAR(20);
ALTER TABLE events ADD COLUMN latency_ms DOUBLE PRECISION;
ALTER TABLE events ADD COLUMN reason_code VARCHAR(60);
ALTER TABLE events ADD CONSTRAINT ck_events_latency CHECK (latency_ms IS NULL OR latency_ms >= 0);
-- Le detecteur de phishing produit desormais un verdict persiste (categorie dediee, distincte de l'injection indirecte).
ALTER TABLE events DROP CONSTRAINT ck_events_attack_type;
ALTER TABLE events ADD CONSTRAINT ck_events_attack_type
    CHECK (attack_type IN ('direct_injection', 'indirect_injection', 'data_leak', 'tool_abuse', 'phishing', 'none'));
UPDATE events SET reason_code = substring(reason FROM '\[([A-Z0-9_]{2,60})\]') WHERE reason ~ '\[[A-Z0-9_]{2,60}\]';
CREATE INDEX idx_events_correlation ON events (correlation_id);
CREATE INDEX idx_events_attack_type ON events (attack_type, occurred_at DESC);

-- 2. Journal d'audit des actions (qui a fait quoi, sur quelle ressource, avec quel resultat). EN AJOUT SEUL : un declencheur
--    refuse toute modification ou suppression, y compris depuis l'application. `details` est un JSON deja MASQUE.
CREATE TABLE audit_log (
    id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    actor_id       UUID,                                  -- pas de cle etrangere : une suppression de compte ne modifie jamais la trace
    actor          VARCHAR(100) NOT NULL,
    actor_role     VARCHAR(20),
    action         VARCHAR(40)  NOT NULL,
    resource_type  VARCHAR(30),
    resource_id    VARCHAR(128),
    outcome        VARCHAR(10)  NOT NULL,
    decision       VARCHAR(10),
    module         VARCHAR(10),
    correlation_id VARCHAR(128),
    details        TEXT,
    CONSTRAINT ck_audit_outcome CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED')),
    CONSTRAINT ck_audit_decision CHECK (decision IS NULL OR decision IN ('ALLOW', 'SANITIZE', 'CONFIRM', 'BLOCK'))
);
CREATE INDEX idx_audit_log_occurred ON audit_log (occurred_at DESC, id);
CREATE INDEX idx_audit_log_actor ON audit_log (actor, occurred_at DESC);
CREATE INDEX idx_audit_log_resource ON audit_log (resource_type, resource_id);
CREATE INDEX idx_audit_log_action ON audit_log (action);

CREATE FUNCTION audit_log_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log est en ajout seul';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

-- 3. Incidents : une DETECTION n'est pas un incident. Un incident est ouvert explicitement par un analyste a partir d'un
--    evenement ; son cycle de vie (OPEN -> INVESTIGATING -> RESOLVED -> CLOSED) et ses notes sont conserves.
CREATE TABLE incidents (
    id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    title           VARCHAR(200) NOT NULL,
    severity        VARCHAR(10)  NOT NULL,
    status          VARCHAR(15)  NOT NULL DEFAULT 'OPEN',
    category        VARCHAR(30)  NOT NULL,
    source_event_id UUID         REFERENCES events (id) ON DELETE SET NULL,
    correlation_id  VARCHAR(128),
    created_by      UUID         REFERENCES users (id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    closed_at       TIMESTAMPTZ,
    CONSTRAINT ck_incidents_severity CHECK (severity IN ('low', 'medium', 'high')),
    CONSTRAINT ck_incidents_status CHECK (status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'CLOSED'))
);
CREATE UNIQUE INDEX uq_incidents_source_event ON incidents (source_event_id) WHERE source_event_id IS NOT NULL;
CREATE INDEX idx_incidents_status ON incidents (status, created_at DESC);

CREATE TABLE incident_notes (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID         NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    author_id   UUID         REFERENCES users (id) ON DELETE SET NULL,
    kind        VARCHAR(10)  NOT NULL,
    from_status VARCHAR(15),
    to_status   VARCHAR(15),
    body        VARCHAR(2000),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT ck_incident_notes_kind CHECK (kind IN ('NOTE', 'STATUS'))
);
CREATE INDEX idx_incident_notes_incident ON incident_notes (incident_id, created_at);
