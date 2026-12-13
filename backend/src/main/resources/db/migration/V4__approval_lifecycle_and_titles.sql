-- Finalisation : cycle de vie complet d'une approbation et titres de conversation.
-- 1. Lien d'une approbation avec son demandeur, sa conversation et le tour (brouillon) d'origine : le Workspace du demandeur lit
--    l'etat REEL de sa demande, et un brouillon n'a jamais deux demandes en attente (idempotence, double clic).
-- 2. Statut d'EXECUTION distinct de la decision humaine : APPROVED ne signifie pas « envoye ». EXECUTED, FAILED ou BLOCKED
--    sont enregistres a partir du resultat reel de l'outil.
-- 3. CANCELLED : le brouillon a ete modifie apres la demande ; l'approbation ne vaut plus pour ce contenu.
ALTER TABLE approvals ADD COLUMN requested_by UUID REFERENCES users (id) ON DELETE SET NULL;
ALTER TABLE approvals ADD COLUMN conversation_id UUID REFERENCES workspace_conversations (id) ON DELETE SET NULL;
ALTER TABLE approvals ADD COLUMN run_id UUID REFERENCES workspace_runs (id) ON DELETE SET NULL;
ALTER TABLE approvals ADD COLUMN execution_status VARCHAR(12) NOT NULL DEFAULT 'NOT_STARTED';
ALTER TABLE approvals ADD COLUMN execution_detail VARCHAR(300);
ALTER TABLE approvals ADD COLUMN executed_at TIMESTAMPTZ;
ALTER TABLE approvals ADD CONSTRAINT ck_approvals_execution_status
    CHECK (execution_status IN ('NOT_STARTED', 'EXECUTING', 'EXECUTED', 'FAILED', 'BLOCKED'));
ALTER TABLE approvals DROP CONSTRAINT ck_approvals_status;
ALTER TABLE approvals ADD CONSTRAINT ck_approvals_status CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED'));
CREATE UNIQUE INDEX uq_approvals_run_pending ON approvals (run_id) WHERE run_id IS NOT NULL AND status = 'PENDING';
CREATE INDEX idx_approvals_requester ON approvals (requested_by, created_at DESC);

-- Origine du titre : default (aucun), auto (deduit du premier message), ai (genere par le LLM), manual (renomme).
-- Un titre renomme n'est jamais ecrase. Les titres existants non par defaut sont consideres comme manuels (prudence).
ALTER TABLE workspace_conversations ADD COLUMN title_source VARCHAR(10) NOT NULL DEFAULT 'default';
ALTER TABLE workspace_conversations ADD CONSTRAINT ck_conversation_title_source CHECK (title_source IN ('default', 'auto', 'ai', 'manual'));
UPDATE workspace_conversations SET title_source = 'manual' WHERE title <> 'New conversation';
