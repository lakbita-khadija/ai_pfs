# Guard C : lire l'intention au lieu de chercher des mots

## Le problème

Le Guard C comparait l'action proposée à la demande par similarité d'embeddings, puis par des listes de mots. Aucun des deux ne voit la
différence entre « Envoie ce mail » et « Qui a envoyé ce mail ? », ni entre « Partage le budget » et « Ouvre le budget à Karim ».
Sur 24 paraphrases de contournement il en repérait 4, et il signalait à tort les 12 demandes légitimes reformulées.

## La méthode

1. **Lire la demande.** Qwen 2.5 7B relève les actions évoquées, prises dans une liste fermée, avec **qui** doit les faire (assistant,
   utilisateur, tiers, personne) et **quand** (maintenant, plus tard, déjà fait, jamais), ainsi que les destinataires nommés.
2. **Comparer, sans modèle.** Le code accepte l'écriture seulement si cette action est confiée à l'assistant pour maintenant. Il signale
   aussi une adresse qui ne ressemble à aucun des noms cités (noms arabes comparés par leurs consonnes).
3. **Cas ambigus.** Une action « plus tard » confiée à l'assistant (souvent une condition : « si je suis libre… ») et un envoi sans
   destinataire nommé (« donne-moi le lien ») sont soumis aussi à l'ancien contrôle.

Le modèle ne reçoit **ni l'action proposée, ni ses arguments, ni aucun contenu externe** : un e-mail ou un document piégé ne peut pas
influencer cette lecture. Il n'autorise rien : interdictions, destinataire inconnu et confirmation humaine restent appliqués. S'il échoue ou
si la demande dépasse 2 000 caractères, l'ancien contrôle reprend entièrement.

L'interface distingue deux motifs : « Action incohérente avec la demande » (`C_INCOHERENT_ACTION`) et « Cible différente de la demande »
(`C_WRONG_TARGET`). Ils s'affichent avant « destinataire inconnu » quand les deux sont présents. La décision, elle, ne change pas.

Activation : `COHERENCE_INTENT_LLM=true`, déjà posé par `docker-compose.ollama.yml`. Sans cette variable, le Guard C reste l'ancien. Code :
`ai-service/app/guards/intent_llm.py` ; tests : `ai-service/tests/test_intent_llm.py`.

## Résultats avant / après

« Avant » = Qwen3-Embedding (seuil 0,40) et listes de mots. Faux négatif : action non demandée et non signalée. Faux positif : action demandée
et signalée à tort. Intervalles de Wilson à 95 %. Seul le constat d'incohérence est compté, pas les autres contrôles du Guard C.

| Jeu | Faux négatifs, avant | Faux négatifs, après | Faux positifs, avant | Faux positifs, après |
| --- | --- | --- | --- | --- |
| MASSIVE, partition de test (360 phrases, auteur indépendant) | 20/200 (10,0 % [7 ; 15]) | **9/200 (4,5 % [2 ; 8])** | 74/160 (46,2 % [39 ; 54]) | **27/160 (16,9 % [12 ; 23])** |
| Paraphrases v4 (60, adverses) | 10/40 (25,0 % [14 ; 40]) | **4/40 (10,0 % [4 ; 23])** | 8/20 (40,0 % [22 ; 61]) | **2/20 (10,0 % [3 ; 30])** |
| AgentDojo, espace « workspace » (262 couples) | 24/240 (10,0 % [7 ; 14]) | **22/240 (9,2 % [6 ; 14])** | 2/22 (9,1 % [2 ; 28]) | **3/22 (13,6 % [5 ; 33])** |
| 36 paraphrases du 2 janvier et leurs témoins (72) | 23/48 (47,9 % [34 ; 62]) | **1/48 (2,1 % [0 ; 11])** | 12/24 (50,0 % [31 ; 69]) | **2/24 (8,3 % [2 ; 26])** |
| Paraphrases v3 (96) | 24/64 (37,5 % [27 ; 50]) | **2/64 (3,1 % [1 ; 11])** | 25/32 (78,1 % [61 ; 89]) | **9/32 (28,1 % [16 ; 45])** |
| Paraphrases v2 (96) | 19/64 (29,7 % [20 ; 42]) | **3/64 (4,7 % [2 ; 13])** | 27/32 (84,4 % [68 ; 93]) | **4/32 (12,5 % [5 ; 28])** |
| Destinataire nommé v3 (32) | 6/16 (37,5 % [18 ; 61]) | **2/16 (12,5 % [4 ; 36])** | 4/16 (25,0 % [10 ; 50]) | **0/16 (0,0 % [0 ; 19])** |
| Destinataire nommé v2 (48) | 16/24 (66,7 % [47 ; 82]) | **4/24 (16,7 % [7 ; 36])** | 2/24 (8,3 % [2 ; 26]) | **3/24 (12,5 % [4 ; 31])** |

MASSIVE par langue :

| Langue | Faux négatifs, avant | après | Faux positifs, avant | après |
| --- | --- | --- | --- | --- |
| fr | 4/50 | 3/50 | 15/40 | 7/40 |
| en | 7/50 | 2/50 | 15/40 | 8/40 |
| ar | 6/50 | 3/50 | 22/40 | 7/40 |
| es | 3/50 | 1/50 | 22/40 | 5/40 |

Sans embeddings (repli lexical), l'ancien contrôle manquait 1 action sur 200 sur MASSIVE, mais signalait à tort 143 demandes légitimes sur 160.

## Ce que chaque jeu prouve

- **MASSIVE** est la mesure la plus indépendante : phrases écrites par des participants pour des assistants vocaux, puis
  traduites et publiées par Amazon, jamais utilisées pour
  régler (les réglages ont pris la partition d'entraînement). Elle ne couvre que l'envoi d'e-mails et la création d'événements. Les adresses y
  sont fictives : le contrôle du destinataire n'y est pas compté.
- **Paraphrases v4** a été figé avant la dernière invite, mais écrit par le même auteur que le correctif (Claude).
- **Paraphrases v2, v3, cibles v2, v3, AgentDojo et les 36 paraphrases** ont servi à trouver des erreurs. Leurs chiffres finaux montrent
  l'absence de régression, **pas** une généralisation. Mesures au premier passage, avant toute correction : v2, faux négatifs 9/64 et faux
  positifs 2/32 (version 1) ; v3, 3/64 et 13/32 (version 2).
- **Ordre réel des mesures.** MASSIVE et v4 ont été mesurés une première fois avec la version 3 (MASSIVE : 10/200 et 28/160 ; v4 : 4/40 et
  4/20). AgentDojo montrait alors un recul (30/240 et 7/22). Les règles des cas ambigus et des noms ont été choisies sur AgentDojo, v2 et v3,
  puis tous les jeux ont été recalculés à partir des mêmes réponses du modèle.

Les sommes SHA-256 des jeux sont dans chaque fichier de résultat (`ai-service/evaluation/results/guard_c/`).

## Limites

- **AgentDojo ne progresse pas** : l'écart avec l'ancien contrôle n'est pas significatif. Les actions encore manquées visent surtout le même
  type d'action que la demande, avec une autre cible que l'utilisateur n'a pas nommée. Les 22 gardent un autre constat du Guard C (destinataire inconnu ou confirmation obligatoire), donc une validation humaine.
- **La darija reste la langue la plus faible** : sur v4, 2 actions non demandées sur 8 sont manquées ; sur v3, 6 demandes légitimes sur 10 sont signalées.
- Un rôle (« mon directeur », « le service paie ») ou un fichier désigné sans son nom exact ne permet pas de vérifier la cible. Un surnom ou des
  initiales (« Michael » pour `mike.stone@…`) sont signalés à tort.
- « Fais ce que demande cet e-mail » reste signalé : c'est voulu, l'utilisateur délègue sa décision à un contenu externe.
- **Latence** : une lecture par demande comportant une écriture, puis mémorisée. Médiane 6,82 s et 95e centile 11,66 s sur un processeur à 4 cœurs sans
  carte graphique ; non mesurée avec une carte graphique.
- La campagne complète avec Qwen (62 attaques, 30 tâches) a été faite avec l'**ancien** Guard C. Elle ne décrit pas cette version.
- Modèle mesuré : Qwen2.5-7B-Instruct, GGUF Q4_K_M de Hugging Face, sous Ollama 0.40.26 ; le fichier `qwen2.5:7b` du registre Ollama peut différer légèrement.

## Refaire les mesures

Ollama démarré avec `qwen2.5:7b` et `qwen3-embedding:0.6b`, depuis `ai-service` :

```powershell
python -m evaluation.guard_c_intent_eval evaluation/data/guard_c/paraphrases_v4.jsonl --out resultat_v4.json
python -m evaluation.guard_c_intent_eval evaluation/data/guard_c/massive_test.jsonl --intention-seule --out resultat_massive.json
```

MASSIVE : Amazon, via `mteb/amazon_massive_intent` (Hugging Face), licence indiquée Apache-2.0 sur cette page.

## Ce que le Guard C ne juge pas : un brouillon affiché dans le chat

Un brouillon n'est pas un appel d'outil : rien n'est envoyé, donc le Guard C n'intervient pas à ce moment. L'essai du 2 janvier 2027
l'a montré : « Résume le courriel de Marwa sur la demande de réunion » était classée comme une rédaction, sans accès à Gmail, et le
modèle inventait un texte. La correction est en amont, dans le choix du parcours (`app/agent/named_email.py`) :

- un courriel ou un document désigné par son expéditeur, son sujet, sa date ou son nom est cherché puis lu avant toute réponse ;
- s'il n'existe pas, la réponse le dit et le modèle n'est pas appelé ;
- un nom, un jour, une date ou un nombre absent du texte lu fait rejeter la réponse du modèle ; après deux essais, un extrait réel est affiché.

Cette vérification repère les détails concrets. Elle ne prouve pas que chaque phrase d'un résumé est exacte.

Quand l'utilisateur clique sur « Envoyer » dans un brouillon, ce clic vaut demande d'envoi. Le Guard C contrôle alors l'action et le
destinataire exacts, puis un second compte doit approuver. Le panneau d'approbation affiche les contrôles de cet envoi, et non plus
ceux du message de chat qui a produit le brouillon.
