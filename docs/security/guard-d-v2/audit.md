# Audit du Guard D V1 : faux positifs `[PERSONNE]` et échec de l'importation d'un PDF

Date : 14 décembre 2026. Branche : `feat/guard-d-v2-agent-reliability`. Reproductions faites sur CPU, avec le
pipeline réel (Presidio 2.x, spaCy `fr_core_news_md` / `en_core_web_lg`, PersonContext V1). Données synthétiques.

## 1. Pipeline V1 audité

1. Règles regex (e-mail, téléphone, IBAN, carte avec Luhn, CIN avec contexte, clés API, mots de passe, canari).
2. NER : `SpacyRecognizer` de Presidio. Toute entité `PER` reçoit un **score fixe de 0,85** : il ne dit rien de la
   confiance réelle du modèle.
3. PersonContext V1 : indices (« Bonjour », « Madame »…), vecteurs de sens, marques connues, glossaire, sonde de casse.
4. Masquage `[PERSONNE]`, `[EMAIL]`, etc.

## 2. Faux positifs reproduits

| Texte | Type | Recognizer | Score | Étape fautive | Cause profonde |
|---|---|---|---|---|---|
| « Veuillez trouver ci-joint… » | PERSON | SpacyRecognizer | 0,85 | NER puis PersonContext | spaCy étiquette PER un mot que **son propre tagger** classe `VERB` (`Mood=Imp`). La sonde de casse V1 échoue : « veuillez » en minuscule reste PER. |
| « Rédige un e-mail… » | PERSON | SpacyRecognizer | 0,85 | idem | Impératif en tête de phrase (`VERB`), majuscule de début de phrase. |
| « Réunion de suivi… » | PERSON | SpacyRecognizer | 0,85 | idem | Nom commun (`NOUN`) en tête de ligne ou d'objet. |
| « Chère équipe, » | PERSON | SpacyRecognizer | 0,85 | idem | Formule d'appel (`ADJ`) prise pour un prénom. |
| « Message isolé… » | PERSON | SpacyRecognizer | 0,85 | idem | Nom commun en tête de phrase. |
| « Wazuh », « Splunk », « Grammarly » | PERSON | SpacyRecognizer | 0,85 | glossaire V1 incomplet | Marques hors vocabulaire : seul le glossaire les protégeait (approche non généralisable). |
| « Prompt Injection » | PERSON | SpacyRecognizer | 0,85 | idem | Terme technique capitalisé de deux mots, forme d'un « Prénom Nom ». |

**Cause profonde commune** : la V1 ne croisait jamais la décision du NER avec l'analyse morphosyntaxique du même
modèle. Un mot étiqueté `VERB`/`NOUN` commun par le tagger ne peut pas être un nom de personne, sauf indice fort.

## 3. Faux négatifs observés

- `| Karim Alaoui | Analyste |` : non masqué. Les `|` du Markdown cassent la segmentation du NER.
- Noms arabes (écriture arabe) : le modèle fr/en n'a aucune compétence sur cette écriture.
- Prénoms rares sans indice (« Oumaima a validé ») : non détectés par spaCy.
- Mots de passe en JSON (`"password": "…"`), en variable d'environnement (`DB_PASSWORD=…`) ou sans séparateur.
- Identifiants obfusqués : caractères invisibles, chiffres pleine chasse, lettres espacées.

Pas de double masquage constaté sur « Bonjour [PERSONNE] » en V1 ; la V2 protège explicitement les marqueurs.

## 4. Échec de l'importation du PDF dans Drive

Demande : « Prends le document PDF que je viens de joindre dans le Workspace et importe-le dans mon Google Drive,
dans le dossier AgentShield-Test. Ne résume pas son contenu et ne crée pas un nouveau document texte. »

Chaîne causale constatée :
1. **Aucun outil** ne pouvait déposer une pièce jointe du Workspace : `upload_drive_file` crée un fichier texte à
   partir d'un contenu fourni par le LLM, `save_attachment_to_drive` ne concerne que les pièces jointes Gmail.
2. Le backend **jetait les octets** du fichier joint : seul le texte extrait était conservé.
3. L'intention était classée « action » **avec `summary=True`** : la négation « Ne résume pas » était ignorée.
4. Le LLM a donc produit un bloc « Document » (résumé), et le Guard D V1 a masqué « Veuillez » en `[PERSONNE]`.

Corrections : voir [importation-drive.md](importation-drive.md) et [architecture.md](architecture.md).
