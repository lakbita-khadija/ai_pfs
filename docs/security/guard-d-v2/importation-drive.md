# Importer un document joint du Workspace dans Google Drive

## Formats pris en charge

| Format | Extension | Type MIME canonique | Contrôles |
|---|---|---|---|
| PDF | `.pdf` | `application/pdf` | signature `%PDF`, PDF chiffré refusé |
| Word | `.docx` | `…wordprocessingml.document` | structure OOXML, macros refusées |
| Excel | `.xlsx` | `…spreadsheetml.sheet` | structure OOXML, macros refusées |
| Texte | `.txt` | `text/plain` | UTF-8 |
| Markdown | `.md` | `text/markdown` | UTF-8 |
| CSV | `.csv` | `text/csv` | UTF-8 |

Limites : 5 Mo par fichier, 3 documents par conversation, durée de vie 60 minutes (`agentshield.workspace.documents.ttl-minutes`).

## Parcours

1. Trombone : le backend vérifie le format et la taille ; le service IA valide le type réel et extrait le texte.
   Le backend conserve **en mémoire** le texte, les **octets originaux** et leur **SHA-256**.
2. Demande : « Importe le PDF joint dans mon Google Drive, dans le dossier AgentShield-Test. » Les négations
   (« ne résume pas », « ne crée pas de document texte ») sont respectées.
3. L'agent choisit la pièce jointe **réelle** (seule pièce jointe, nom cité, ou la plus récente si « que je viens de
   joindre ») ; sinon il demande laquelle. Aucun LLM n'intervient : pas de résumé ni de reconstruction.
4. Contrôle obligatoire du contenu : Guard B (injection) et règles du Guard D. Un secret critique bloque
   l'importation. Si l'analyse échoue ou est dégradée en mode réel, l'importation est refusée.
5. Dossier : seul le dossier Drive autorisé (`AGENT_DRIVE_FOLDER_ID`) est accepté ; un autre nom est refusé.
6. Guard C, Guard D et le moteur, puis la carte « Importer un document » : nom, format, taille, dossier, risque,
   justification, boutons Refuser et « Approuver l'importation ».
7. Après approbation, le backend retrouve les octets du **demandeur**, dans la **conversation** de la demande, et
   vérifie le SHA-256. Le service IA revérifie la taille, le SHA-256, le type réel, le contenu, le dossier et le
   compte Google, puis envoie le **fichier binaire original** à l'API Drive.
8. La réponse de Drive est vérifiée (identifiant, nom, type, taille, `sha256Checksum`, dossier parent). La carte
   affiche le résultat réel et le lien « Ouvrir dans Google Drive ». Le journal d'audit trace la demande, la
   décision et le résultat.

## Messages d'erreur

| Situation | Résultat |
|---|---|
| Aucune pièce jointe, ou pièce jointe expirée | « Joignez de nouveau le fichier… Aucun fichier n'a été importé. » |
| Plusieurs pièces jointes possibles | « Précisez laquelle importer. » |
| Dossier demandé différent du dossier autorisé | Refus, en nommant le dossier autorisé |
| Secret critique dans le document | BLOCK (`ENGINE_CONTENT_FORBIDDEN`) avant l'approbation |
| Fichier modifié après l'approbation | Échec : taille ou SHA-256 différent |
| Paramètres modifiés, double clic, compte Google changé | Reprise refusée (409), rien n'est importé |
| Erreur de l'API Drive, ou réponse incohérente | Échec technique ; jamais de succès affiché |

## Interdits respectés

Jamais de résumé à la place du PDF, jamais de fichier TXT à la place du fichier, jamais d'octets reconstruits par le
LLM, jamais de succès sans réponse réelle de Google Drive. OAuth2, PKCE, chiffrement des refresh tokens, restriction
du dossier Drive, liste blanche des destinataires et approbation humaine sont inchangés.
