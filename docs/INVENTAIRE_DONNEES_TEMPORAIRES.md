# Inventaire des données temporaires (AS-S4-027)

| Élément | Où | Garde-fou en recette/production | Vérifié par |
|---|---|---|---|
| ~~Mock du Lab~~ (`mocks/simulation.mock.ts`, `simulation.fixtures.ts`) | frontend | **Supprimé** avec la page Attack Simulation Lab (finalisation premium) | — |
| `VITE_SIMULATION_MOCK` | — | **Supprimé** (plus lu par l'interface) ; `check_no_temp_data.py` refuse toujours une valeur `true` | `check_no_temp_data.py` |
| Stub IA `AI_STUB` | ai-service | refus de démarrer si `AI_ENV` = recette/production (AS-S1-010) | tests ai-service + script |
| Données de test du frontend (`src/test/fixtures.ts`) | frontend | uniquement importées par les tests (`*.test.tsx`), jamais par le code de production | revue + `security.test.tsx` |
| Comptes de seed `DevUserSeeder` | backend | `@Profile("dev")` uniquement ; aucun seed dans `application-prod.yml` | script |
| `DEV_SEED_PASSWORD` | `.env.example` | utile uniquement en profil dev | doc INSTALL |
| `ScenarioCatalog.java` | back | catalogue des 5 scénarios officiels (Annexe E), **conservé** pour l'API de simulation et l'évaluation ; `lab-scenarios.ts` supprimé avec la page | revue |
| ~~Fixtures générées `gen_lab_mocks.py`~~ | scripts | **Supprimé** (ne servait qu'aux mocks du Lab) | — |

Règle : tout nouveau mock doit être ajouté à ce tableau et couvert par `scripts/check_no_temp_data.py`.
