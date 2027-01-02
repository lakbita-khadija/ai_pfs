# Tests en échec avec `DLP_CONTEXT_POLICY=on` : analyse individuelle

**État de départ.** Sur `main` avec le commit de la politique contextuelle (`90ee1b1`, repris de `268930e`), drapeau activé : **50
échecs**. Ce sont les 49 annoncés plus `test_scan_secrets::test_repository_is_clean`, que j'avais moi-même introduit.

**État final.** Les 1473 tests passent drapeau désactivé comme activé, avec 2 échecs attendus (xfail) dans les deux cas. Aucune
assertion n'a été modifiée pour obtenir ce résultat. Les tests du groupe C sont exécutés avec la politique historique, ce qui est
déclaré par un marqueur et justifié ci-dessous, et leur comportement contextuel est vérifié par d'autres tests.

## Synthèse

| Catégorie | Tests | Traitement |
|---|---|---|
| **A. Régression de sécurité** | 1 | Corrigée dans le code (`agent/hooks.py`) et couverte par un nouveau test |
| **B. Régressions fonctionnelles** | 2 | Corrigées dans le code (identifiants de règle stables, valeurs factices du jeu) |
| **C. Changements de comportement légitimes** | 47 (23 fonctions de test) | Assertions inchangées, exécutées avec la politique historique (`@pytest.mark.legacy_masking`). Leur comportement contextuel est vérifié par `test_dlp_context_equivalence.py` et `test_dlp_context_integration.py` |

## A. Régression de sécurité, corrigée

| Test | Constat | Correction |
|---|---|---|
| `test_finalisation_workflow::test_secret_in_body_is_masked_but_recipient_stays_exact` | Un e-mail sortant contient à la fois un RIB non demandé (action MASK) et un téléphone de tiers (action CONFIRM). La décision agrégée est CONFIRM, et le moteur n'appliquait alors pas la copie masquée : **le RIB serait parti en clair après approbation**. | Si une action contient des entités MASK ou BLOCK, `check_tool_call` applique toujours la copie masquée, que la décision soit SANITIZE ou CONFIRM. Le nouveau test `test_mixed_mask_and_confirm_keeps_masking_in_pending_arguments` vérifie l'envoi réel après reprise : le RIB est masqué et le téléphone validé est conservé. |

## B. Régressions fonctionnelles, corrigées

| Test | Constat | Correction |
|---|---|---|
| `test_agent_interception::test_sanitized_arguments_are_what_the_tool_receives` | La règle du moteur s'appelait `S.dlp_context_mask` au lieu de `S.secret_masked`. Les compteurs, les explications (`reasonCode`) et les tableaux de bord, qui reposent sur ces identifiants, auraient changé. | Les identifiants stables sont conservés (`S.secret_masked`, `P1.secret_outgoing`). Seule la validation contextuelle introduit une nouvelle règle, `P2.dlp_context_confirm`. |
| `test_scan_secrets::test_repository_is_clean` | Le jeu de scénarios contenait une clé AWS factice écrite en clair. | Les valeurs factices sont désormais assemblées à l'exécution (`PLACEHOLDERS`). |

## C. Changements de comportement légitimes (47)

Tous ces tests vérifient la **détection** au travers du **masquage historique**, c'est-à-dire « tout masquer dans une réponse sans
contexte de tâche ». Avec la politique contextuelle, et sans contexte, une entité *medium* (nom, e-mail, téléphone, adresse) est
conservée dans la réponse affichée au titulaire. C'est exactement le comportement demandé. Dans aucun de ces tests une donnée
*high* ou *critical* n'est conservée. Je l'ai vérifié pour chaque cas qui en contient (RIB, CIN, carte, mot de passe) : elles
restent masquées.

| Fichier : fonction (paramètres en échec) | Entités concernées | Pourquoi c'est légitime |
|---|---|---|
| `test_campaign_reliability::test_guard_d_masks_isolated_first_names` (9) | prénoms seuls (Sara, Youssef, Priya…) | Personne dans une réponse affichée : KEEP |
| `test_campaign_reliability::test_guard_d_still_masks_people_in_commercial_context` (8) | noms dans un texte commercial | idem |
| `test_campaign_reliability::test_guard_d_keeps_protecting_structured_data_without_double_masking` | « Alaoui » et un téléphone | Le RIB, la CIN, la carte et le mot de passe restent masqués (vérifié). Seuls le nom et le téléphone sont conservés. |
| `test_guard_d_common_words::test_real_names_stay_masked_next_to_common_words` (5), `test_names_alone_are_unchanged` | noms | KEEP dans la réponse |
| `test_guard_d_common_words::test_addresses_are_never_trimmed` | adresse | adresse (*medium*) : KEEP |
| `test_guard_d_v2_regression::test_real_person_names_are_masked` (4) | noms | KEEP |
| `test_guard_d_v2_regression::test_moroccan_and_personal_identifiers_are_masked[phone_ma_intl]` | téléphone | Les autres paramètres (RIB, IBAN, CIN, CNSS, carte) passent avec le drapeau activé : ils restent masqués |
| `test_guard_d_v2_regression::test_email_address_is_masked` | e-mail | KEEP |
| `test_guard_d_v2_regression::test_obfuscated_identifiers_are_masked[phone_fullwidth]` | téléphone pleine chasse | Les variantes RIB, carte et CIN restent masquées |
| `test_guard_d_v2_regression::test_audit_false_positives_are_not_masked[Grammarly…]` | xfail strict devenu XPASS | Le faux positif « Grammarly = personne » existe toujours dans la **détection**, mais il n'est plus visible puisque le nom est conservé. Cette limite reste documentée. |
| `test_output_guard::test_email_and_french_phone_masked`, `test_person_detector_plugged_in` | e-mail, téléphone, nom | KEEP |
| `test_output_guard_dlp_plus::test_gliner_detector_masks_names_and_addresses` | nom et adresse via GLiNER | KEEP |
| `test_output_guard_technical_names::test_real_person_names_are_still_masked`, `test_person_next_to_a_file_name_is_still_masked`, `test_person_name_hidden_in_a_file_name_is_not_exempted`, `test_ambiguous_capitalized_name_needs_server_validation`, `test_known_names_must_carry_a_document_extension` | noms près de noms de fichiers | KEEP. L'exemption « nom de fichier technique » est toujours vérifiée en mode historique. |
| `test_output_guard_technical_names::test_secrets_inside_or_next_to_file_names_are_never_exempted[email, phone]` | e-mail, téléphone | Malgré son nom, ce test porte sur des données *medium*. Les variantes clé, IBAN et canary passent avec le drapeau activé. |
| `test_workspace_draft_regressions::test_person_mask_never_swallows_the_closing_fence`, `test_multiline_person_entity_is_still_masked_on_each_line` | noms dans un bloc de code ou sur plusieurs lignes | KEEP. La robustesse du masquage reste testée en mode historique. |
| `test_workspace_unicode_escapes::test_escaped_secret_is_still_masked_by_guard_d` | e-mail échappé `rh@…` | Malgré son nom, ce test porte sur un e-mail (*medium*) : KEEP |

S'y ajoute `test_output_guard_dlp_plus::test_benchmark_rule_categories_and_false_positives`. Ce **banc de détection** mesurait le
rappel à partir de la sortie masquée. Il demande désormais explicitement la politique historique (`dlp_context_policy: False`) : la
décision contextuelle a son propre banc (`evaluation/dlp_context_eval.py`).

### Ce qui garantit que rien n'est perdu en mode contextuel

- `test_dlp_context_equivalence.py` porte sur les 500 exemples du jeu Guard D V2. Il vérifie que les détections (type et position)
  sont **identiques** dans les deux modes, et que **toute** entité *high* ou *critical* détectée est masquée en mode contextuel.
- `test_dlp_context_integration.py` contient 15 scénarios de bout en bout dans l'agent, avec le drapeau activé :
  - noms et documents personnels ;
  - destinataire inventé par le LLM, qui passe en validation ;
  - priorité du Guard C (destinataire inconnu) sur une décision ALLOW du Guard D ;
  - outil hors liste blanche ;
  - téléphone de tiers envoyé à l'extérieur ;
  - cas mixte MASK et CONFIRM ;
  - secret et canary bloqués ;
  - export en masse ;
  - injection indirecte suivie d'un envoi ;
  - envoi réel soumis à approbation humaine même quand le Guard D autorise ;
  - changement de compte entre la préparation et l'exécution.

## Avant d'activer le drapeau par défaut

Les tests du groupe C décrivent l'ancien contrat, « tout masquer ». Si le drapeau devient le comportement par défaut, il faudra les
réécrire en paires (contexte, décision attendue), test par test. Ce travail n'a pas été fait automatiquement.
