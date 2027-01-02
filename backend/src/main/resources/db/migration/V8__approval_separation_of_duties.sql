-- Separation des taches : le demandeur n'approuve jamais sa propre demande.
-- 1. Garde en base, en plus du controle applicatif. NOT VALID : s'applique a toute nouvelle ecriture, sans rejeter ni modifier les
--    anciennes lignes (des auto-approbations ont pu etre enregistrees avant cette regle).
ALTER TABLE approvals ADD CONSTRAINT ck_approvals_independent_approver
    CHECK (status <> 'APPROVED' OR requested_by IS NULL OR decided_by IS NULL OR requested_by <> decided_by) NOT VALID;

-- 2. Auteurs des modifications d'une demande en attente : qui a ecrit le contenu ne peut pas l'approuver. Empreintes, jamais le contenu.
CREATE TABLE approval_revisions (
    id            BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    approval_id   UUID        NOT NULL REFERENCES approvals (id) ON DELETE CASCADE,
    revised_by    UUID        REFERENCES users (id) ON DELETE SET NULL,
    previous_hash VARCHAR(64) NOT NULL,
    next_hash     VARCHAR(64) NOT NULL,
    revised_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_approval_revisions_approval ON approval_revisions (approval_id, revised_by);
