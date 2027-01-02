# User guide

The interface is in French. Names between quotes are the labels you will see on screen.

## Roles

| | ANALYST | APPROVER | ADMIN |
| --- | :---: | :---: | :---: |
| Use the workspace and request actions | yes | no | yes |
| Follow events, manage incidents | yes | no | yes |
| See approvals | own requests | yes | yes |
| Approve or reject | no | requests of others | requests of others |
| Audit log | yes | approvals only | yes, with CSV export |
| Manage Google integration and mail quarantine | no | no | yes |

## Working with the agent

1. Open "AI Agent Workspace" and write a request, for example *Résume mes 5 derniers e-mails* or *Quelles sont mes disponibilités demain ?*
2. Import a document with "Importer un document" (PDF, DOCX, XLSX, TXT or CSV, 5 MB at most).
3. Read the answer. A line under it says what was checked, masked or withheld.
4. Open "Détails de sécurité" to see which guard acted and why.

Check important content in the source. The model can be wrong, and it can describe a document it did not open. "Détails de sécurité" shows
whether a tool was really used.

## Reading a decision

| Label | Meaning |
| --- | --- |
| Autorisé | Nothing suspicious was found |
| Nettoyé | Part of the content was masked or removed |
| À confirmer | The action waits for another account |
| Bloqué | Nothing was executed |

## Approving

Open "Centre d'approbation", read the recipient, the content and the reason, then approve or reject. The interface refuses a decision on your
own request. An approval covers only the parameters displayed and expires after 30 minutes.

## Other pages

- "Vue d'ensemble": activity and service health
- "Surveillance en direct": events as they arrive
- "Menaces et incidents": grouped events and their follow-up
- "Journal d'audit": who did what, and when
- "Analyse des détections": measured performance, kept apart from operational statistics
- "Paramètres": display, integrations, automatic reply drafts
