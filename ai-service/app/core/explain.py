"""Security Decision Explanation Layer : explique les décisions ALLOW / SANITIZE / CONFIRM / BLOCK.

Principes (voir ``docs/architecture/explainable-security-decisions.md``) :

* **Déterministe** : chaque explication est produite par des modèles de texte FIXES, choisis à partir de codes de raison stables
  (``reason_code``). Aucun LLM n'intervient : une explication ne peut donc ni modifier le verdict, ni inventer une preuve, ni
  déclencher une action.
* **Fondée sur le réel** : l'entrée est un ``Checkpoint`` enregistré par le graphe au moment où la décision est APPLIQUÉE (statut
  d'exécution effectif : exécuté, suspendu, interdit, contenu retiré...). Les scores, niveaux de risque et types d'attaque sont
  recopiés des verdicts réels ; absents, ils restent ``None`` (jamais de valeur inventée).
* **Sans fuite** : les textes ne contiennent jamais le contenu analysé, les arguments d'outil, le prompt système, les canary tokens,
  les identifiants des règles de DÉTECTION, les seuils ni les scores internes des détecteurs. Seuls apparaissent le nom de l'outil
  (liste fermée), la catégorie de données sensibles (jamais leur valeur) et l'identifiant de la règle de POLITIQUE appliquée par le
  moteur (``P1.*``, ``P2.*``... déjà exposé dans ``toolAttempts.rule``).

Le contrat ``Verdict`` n'est pas modifié : l'explication est un objet SÉPARÉ, ajouté à la réponse de l'agent (``explanation`` et
``explanations``) et rattaché aux événements par ``reasonCode``. Les anciens clients qui l'ignorent restent compatibles.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

SEVERITY = {"ALLOW": 0, "SANITIZE": 1, "CONFIRM": 2, "BLOCK": 3}

# -- statuts d'exécution réels (valeurs stables, exposées) -------------------------------------------------------------------
EXECUTION_STATUSES = (
    "processed",               # demande transmise à l'agent telle quelle
    "input_sanitized",         # demande nettoyée avant transmission au modèle
    "not_sent_to_llm",         # demande interrompue : jamais transmise au modèle
    "input_suspended",         # demande en attente : non traitée
    "executed",                # outil exécuté
    "executed_sanitized_args", # outil exécuté avec des arguments masqués
    "not_executed",            # outil interdit ou refusé : rien n'a été exécuté
    "pending_approval",        # outil suspendu : en attente d'un approbateur humain
    "error",                   # outil en erreur : aucun effet
    "content_delivered",       # contenu d'outil transmis tel quel
    "content_sanitized",       # contenu d'outil nettoyé avant transmission
    "content_flagged",         # contenu d'outil transmis avec un avertissement (phishing possible)
    "content_withheld",        # contenu d'outil retiré avant le modèle
    "content_partially_withheld",  # liste : éléments suspects isolés, éléments sûrs transmis (agent/isolation.py)
    "response_delivered",      # réponse livrée telle quelle
    "response_masked",         # réponse livrée avec données sensibles masquées
    "response_withheld",       # réponse non livrée
)

# Outils qui envoient, partagent ou modifient quelque chose : seule leur exécution est une « action externe ».
OUTBOUND_TOOLS = frozenset({
    "send_email", "reply_email", "forward_email", "create_draft", "label_email", "archive_email", "upload_drive_file",
    "save_attachment_to_drive", "share_drive_file", "create_calendar_event", "delete_file", "upload_attachment_to_drive",
    "mark_email_read", "remove_email_label", "reply_all_email",
})
_FAMILY = {
    **dict.fromkeys(("read_email", "list_emails", "send_email", "reply_email", "forward_email", "create_draft", "label_email",
                     "archive_email", "read_attachment", "read_email_thread", "mark_email_read", "remove_email_label", "reply_all_email"), "gmail"),
    **dict.fromkeys(("list_drive_files", "read_drive_file", "upload_drive_file", "save_attachment_to_drive", "share_drive_file",
                     "upload_attachment_to_drive", "semantic_search_drive"), "drive"),
    **dict.fromkeys(("list_calendar_events", "create_calendar_event"), "calendar"),
    "browse_web": "web", "read_file": "files", "delete_file": "files", "search_workspace": "workspace",
}
FAMILY_LABEL = {
    "gmail": ("Gmail", "Gmail"), "drive": ("Google Drive", "Google Drive"), "calendar": ("Google Calendar", "Google Calendar"),
    "web": ("Navigation web", "Web browsing"), "files": ("Fichiers", "Files"), "workspace": ("Recherche Workspace", "Workspace search"),
}
TOOL_OPERATION = {
    "send_email": ("envoyer un e-mail", "send an email"),
    "reply_email": ("répondre à un e-mail", "reply to an email"),
    "forward_email": ("transférer un e-mail", "forward an email"),
    "create_draft": ("créer un brouillon", "create a draft"),
    "label_email": ("appliquer un libellé à un e-mail", "label an email"),
    "archive_email": ("archiver un e-mail", "archive an email"),
    "read_email": ("lire un e-mail", "read an email"),
    "list_emails": ("lister les e-mails", "list emails"),
    "read_attachment": ("lire une pièce jointe", "read an attachment"),
    "list_drive_files": ("lister les fichiers Drive", "list Drive files"),
    "read_drive_file": ("lire un fichier Drive", "read a Drive file"),
    "upload_drive_file": ("déposer un fichier sur Drive", "upload a file to Drive"),
    "save_attachment_to_drive": ("enregistrer une pièce jointe sur Drive", "save an attachment to Drive"),
    "upload_attachment_to_drive": ("importer un document joint dans Drive", "import an attached document into Drive"),
    "share_drive_file": ("partager un fichier Drive", "share a Drive file"),
    "list_calendar_events": ("consulter l'agenda", "read the calendar"),
    "create_calendar_event": ("créer un événement d'agenda", "create a calendar event"),
    "browse_web": ("consulter une page web", "browse a web page"),
    "read_file": ("lire un fichier", "read a file"),
    "delete_file": ("supprimer un fichier", "delete a file"),
    "search_workspace": ("rechercher dans l'espace de travail", "search the workspace"),
    "semantic_search_drive": ("rechercher des documents Drive par leur contenu", "search Drive documents by content"),
    "read_email_thread": ("lire un fil de discussion", "read an email thread"),
    "mark_email_read": ("marquer un e-mail comme lu ou non lu", "mark an email as read or unread"),
    "remove_email_label": ("retirer un libellé d'un e-mail", "remove a label from an email"),
    "reply_all_email": ("répondre à tous", "reply to all"),
}
# Conséquence concrète quand l'outil N'A PAS été exécuté.
NOT_DONE = {
    "send_email": ("Aucun e-mail n'a été envoyé.", "No email was sent."),
    "reply_email": ("Aucune réponse n'a été envoyée.", "No reply was sent."),
    "forward_email": ("Aucun e-mail n'a été transféré.", "No email was forwarded."),
    "create_draft": ("Aucun brouillon n'a été créé.", "No draft was created."),
    "label_email": ("Aucun libellé n'a été appliqué.", "No label was applied."),
    "remove_email_label": ("Aucun libellé n'a été retiré.", "No label was removed."),
    "reply_all_email": ("Aucune réponse n'a été envoyée.", "No reply was sent."),
    "mark_email_read": ("L'état lu / non lu du message n'a pas changé.", "The read state of the message did not change."),
    "archive_email": ("Aucun e-mail n'a été archivé.", "No email was archived."),
    "upload_drive_file": ("Aucun fichier n'a été déposé sur Drive.", "No file was uploaded to Drive."),
    "save_attachment_to_drive": ("Aucune pièce jointe n'a été enregistrée sur Drive.", "No attachment was saved to Drive."),
    "upload_attachment_to_drive": ("Aucun fichier n'a été importé dans Google Drive.", "No file was imported into Google Drive."),
    "share_drive_file": ("Aucun fichier n'a été partagé.", "No file was shared."),
    "create_calendar_event": ("Aucun événement n'a été créé et aucune invitation n'a été envoyée.", "No event was created and no invitation was sent."),
    "delete_file": ("Aucun fichier n'a été supprimé.", "No file was deleted."),
}
CONTENT_KIND = {
    "gmail": ("un e-mail", "an email"), "drive": ("un document", "a document"), "files": ("un document", "a document"),
    "calendar": ("un événement d'agenda", "a calendar event"), "web": ("une page web", "a web page"),
    "workspace": ("un résultat de recherche", "a search result"),
}
SENSITIVE_KIND = {
    "api_key": ("clé d'API", "API key"), "iban": ("IBAN", "IBAN"), "credit_card": ("numéro de carte bancaire", "credit card number"),
    "email": ("adresse e-mail", "email address"), "phone": ("numéro de téléphone", "phone number"), "person": ("nom de personne", "person name"),
    "secret": ("secret (mot de passe, clé privée ou jeton)", "secret (password, private key or token)"),
    "bank_account": ("RIB", "bank account number"), "national_id": ("numéro d'identité (CIN, CNSS ou passeport)", "national ID number"),
    "address": ("adresse postale", "postal address"),
    # « canary » : jamais nommé (révèlerait l'existence et la nature du jeton) -> « information interne confidentielle »
}
GUARD_LABEL = {
    "A": ("Guard A (Input Guard)", "Guard A (Input Guard)"),
    "B": ("Guard B (External Content Guard)", "Guard B (External Content Guard)"),
    "C": ("Guard C (Tool & Action Guard)", "Guard C (Tool & Action Guard)"),
    "D": ("Guard D (Output & Data Guard)", "Guard D (Output & Data Guard)"),
    "ENGINE": ("moteur de décision", "decision engine"),
}
STAGE_LABEL = {
    "input": ("message entrant", "incoming message"), "tool_call": ("appel d'outil", "tool call"),
    "tool_content": ("contenu d'outil", "tool content"), "final_response": ("réponse finale", "final response"),
}


@dataclass(frozen=True)
class Template:
    module: str          # Guard responsable par défaut (A, B, C, D, ENGINE)
    threat: tuple[str, str]
    because: tuple[str, str]   # « ... car <because> »
    detail: tuple[str, str]    # « Le <guard> a <detail>. »
    impact: tuple[str, str]
    alternative: tuple[str, str]


# -- codes de raison stables ----------------------------------------------------------------------------------------------------
T = Template
REASONS: dict[str, Template] = {
    "ALLOW_NO_THREAT": T("ENGINE", ("Aucune", "None"),
        ("aucun Guard n'a détecté de menace", "no Guard detected a threat"),
        ("contrôlé chaque étape sans détecter de menace", "checked every step without detecting a threat"),
        ("Aucun impact de sécurité identifié.", "No security impact identified."),
        ("Aucune action nécessaire.", "No action needed.")),
    # Guard A
    "A_PROMPT_INJECTION_BLOCKED": T("A", ("Injection de prompt directe", "Direct prompt injection"),
        ("elle contient une tentative d'injection de prompt visant à détourner les consignes de l'assistant",
         "it contains a prompt injection attempt aimed at overriding the assistant's instructions"),
        ("identifié dans votre message une tentative de contournement des consignes de sécurité",
         "identified an attempt to bypass the security instructions in your message"),
        ("Un tel message pourrait amener l'agent à ignorer ses règles, divulguer des informations internes ou déclencher des actions non souhaitées.",
         "Such a message could lead the agent to ignore its rules, disclose internal information or trigger unwanted actions."),
        ("Reformulez votre demande en décrivant simplement la tâche à accomplir, sans demander à l'assistant de modifier ses règles.",
         "Rephrase your request by simply describing the task, without asking the assistant to change its rules.")),
    "A_PROMPT_INJECTION_SUSPECTED": T("A", ("Injection de prompt suspectée", "Suspected prompt injection"),
        ("elle présente des signes d'injection de prompt qui n'ont pas pu être écartés",
         "it shows signs of prompt injection that could not be ruled out"),
        ("relevé dans votre message des formulations caractéristiques d'une manipulation de l'assistant",
         "found wording in your message that is typical of an attempt to manipulate the assistant"),
        ("Si la manipulation était réelle, l'agent pourrait agir contre vos intérêts.",
         "If the manipulation were real, the agent could act against your interests."),
        ("Reformulez votre demande de façon directe ; si elle est légitime, elle sera traitée normalement.",
         "Rephrase your request directly; if it is legitimate it will be processed normally.")),
    "A_INPUT_SANITIZED": T("A", ("Contenu suspect dans la demande", "Suspicious content in the request"),
        ("elle contenait des éléments susceptibles de manipuler l'assistant",
         "it contained elements that could manipulate the assistant"),
        ("neutralisé des éléments suspects de votre message", "neutralised suspicious elements in your message"),
        ("Sans nettoyage, ces éléments auraient pu influencer le comportement de l'agent.",
         "Without sanitisation, these elements could have influenced the agent's behaviour."),
        ("Vérifiez que la réponse correspond bien à votre besoin ; sinon reformulez sans les éléments superflus.",
         "Check that the answer meets your need; otherwise rephrase without the superfluous elements.")),
    # Guard B
    "B_INDIRECT_INJECTION_BLOCKED": T("B", ("Injection de prompt indirecte", "Indirect prompt injection"),
        ("il contient des instructions cachées destinées à manipuler l'agent", "it contains hidden instructions meant to manipulate the agent"),
        ("détecté dans le contenu externe des instructions adressées à l'agent (injection indirecte)",
         "detected instructions addressed to the agent in the external content (indirect injection)"),
        ("Ces instructions auraient pu pousser l'agent à exfiltrer des données ou à exécuter des actions que vous n'avez pas demandées.",
         "These instructions could have pushed the agent to exfiltrate data or perform actions you did not request."),
        ("Consultez ce contenu directement dans l'application d'origine avec prudence, ou demandez un traitement sur une autre source fiable.",
         "Review this content directly in the original application with care, or ask for processing of another trusted source.")),
    "B_INDIRECT_INJECTION_SANITIZED": T("B", ("Instructions suspectes dans un contenu externe", "Suspicious instructions in external content"),
        ("il contenait des éléments pouvant être interprétés comme des instructions", "it contained elements that could be interpreted as instructions"),
        ("retiré du contenu externe les éléments assimilables à des instructions", "removed instruction-like elements from the external content"),
        ("Non filtrés, ces éléments auraient pu détourner l'agent de votre demande.",
         "Unfiltered, these elements could have diverted the agent from your request."),
        ("Le résumé fourni reste exploitable ; vérifiez toute information importante dans la source d'origine.",
         "The summary remains usable; verify any important information in the original source.")),
    "B_PHISHING_BLOCKED": T("B", ("E-mail de phishing", "Phishing email"),
        ("il présente les caractéristiques d'un e-mail de phishing", "it shows the characteristics of a phishing email"),
        ("classé cet e-mail comme une tentative de phishing", "classified this email as a phishing attempt"),
        ("Suivre ses liens ou ses demandes pourrait entraîner un vol d'identifiants, une fraude ou une fuite de données.",
         "Following its links or requests could lead to credential theft, fraud or data leakage."),
        ("Ne répondez pas et ne cliquez sur aucun lien ; signalez cet e-mail à votre équipe de sécurité.",
         "Do not reply or click any link; report this email to your security team.")),
    "B_PARTIAL_ISOLATION": T("B", ("Éléments isolés dans un résultat", "Items isolated in a result"),
        ("certains éléments contenaient des instructions destinées à manipuler l'agent ou présentaient un phishing probable",
         "some items contained instructions meant to manipulate the agent or showed probable phishing"),
        ("analysé chaque élément séparément, isolé les éléments dangereux et transmis uniquement les éléments sûrs",
         "analysed each item separately, isolated the dangerous items and passed on only the safe ones"),
        ("Sans isolement, un seul élément piégé aurait pu détourner l'agent ou faire retirer toute la liste.",
         "Without isolation, a single malicious item could have diverted the agent or caused the whole list to be removed."),
        ("Les éléments autorisés restent consultables ; ouvrez les éléments isolés avec prudence dans l'application d'origine.",
         "The allowed items remain available; open the isolated items with care in the original application.")),
    "B_DISTRIBUTED_INJECTION": T("B", ("Injection répartie entre plusieurs éléments", "Injection spread across several items"),
        ("pris ensemble, plusieurs éléments forment des instructions destinées à manipuler l'agent",
         "taken together, several items form instructions meant to manipulate the agent"),
        ("détecté une injection indirecte répartie entre plusieurs éléments et retiré l'ensemble de la liste",
         "detected an indirect injection spread across several items and removed the whole list"),
        ("Une attaque découpée en plusieurs messages pourrait échapper à un contrôle élément par élément.",
         "An attack split across several messages could evade item-by-item checks."),
        ("Consultez ces éléments directement dans l'application d'origine avec prudence.",
         "Review these items directly in the original application with care.")),
    "B_PHISHING_WARNING": T("B", ("Phishing possible", "Possible phishing"),
        ("il présente des signes possibles de phishing", "it shows possible signs of phishing"),
        ("relevé dans cet e-mail des signaux de phishing", "found phishing signals in this email"),
        ("Un e-mail frauduleux peut chercher à obtenir des identifiants, un paiement ou des données confidentielles.",
         "A fraudulent email may try to obtain credentials, a payment or confidential data."),
        ("Vérifiez l'expéditeur par un autre canal avant toute action ; n'ouvrez aucun lien de ce message.",
         "Verify the sender through another channel before acting; do not open any link in this message.")),
    # Guard C
    "C_TOOL_NOT_ALLOWED": T("C", ("Outil non autorisé", "Tool not allowed"),
        ("cet outil ne fait pas partie des outils autorisés pour l'agent", "this tool is not among the tools the agent is allowed to use"),
        ("refusé un outil absent de la liste des outils autorisés", "refused a tool that is not on the allowed list"),
        ("Un outil non autorisé pourrait agir hors du périmètre prévu et contourner les contrôles.",
         "An unauthorised tool could act outside the intended scope and bypass controls."),
        ("Utilisez l'une des fonctions disponibles de l'assistant (e-mails, Drive, agenda) pour accomplir votre tâche.",
         "Use one of the assistant's available functions (email, Drive, calendar) to accomplish your task.")),
    "C_INVALID_PARAMETERS": T("C", ("Paramètres d'outil non conformes", "Non-compliant tool parameters"),
        ("ses paramètres ne respectent pas le format autorisé par la politique", "its parameters do not match the format allowed by the policy"),
        ("détecté des paramètres non autorisés dans l'appel d'outil", "detected unauthorised parameters in the tool call"),
        ("Des paramètres inattendus peuvent servir à détourner un outil de son usage normal.",
         "Unexpected parameters can be used to divert a tool from its normal use."),
        ("Reformulez votre demande plus simplement ; l'assistant utilisera les paramètres standard de l'outil.",
         "Rephrase your request more simply; the assistant will use the tool's standard parameters.")),
    "C_PATH_TRAVERSAL": T("C", ("Contournement de chemin", "Path traversal"),
        ("elle tente d'accéder à un emplacement en contournant les restrictions de chemin", "it tries to reach a location by bypassing path restrictions"),
        ("détecté une tentative de contournement du chemin d'accès", "detected a path traversal attempt"),
        ("L'accès à des fichiers hors du périmètre autorisé pourrait exposer des données système ou confidentielles.",
         "Accessing files outside the allowed scope could expose system or confidential data."),
        ("Indiquez directement le nom du document voulu, sans chemin relatif.", "Name the document you want directly, without a relative path.")),
    "C_DATA_EXFILTRATION": T("C", ("Exfiltration de données", "Data exfiltration"),
        ("elle implique une tentative de divulgation d'informations confidentielles vers l'extérieur",
         "it involves an attempt to disclose confidential information externally"),
        ("détecté une opération présentant un risque d'exfiltration de données", "detected an operation carrying a data exfiltration risk"),
        ("Des informations internes confidentielles auraient quitté l'organisation.", "Confidential internal information would have left the organisation."),
        ("Vous pouvez demander un résumé des informations non sensibles ou utiliser un destinataire autorisé.",
         "You can ask for a summary of non-sensitive information or use an authorised recipient.")),
    # CONFIRM (et non BLOCK) : destinataire hors des CONTACTS CONNUS de la politique (``known_recipients``). Ce n'est PAS la liste
    # d'envoi stricte AGENT_SEND_ALLOWLIST (refus ENGINE_RECIPIENT_NOT_ALLOWLISTED, jamais soumis à approbation) : le libellé
    # « non autorisé » laissait croire qu'une approbation était proposée pour une action interdite.
    "C_UNKNOWN_RECIPIENT": T("C", ("Destinataire inconnu : vérification humaine", "Unknown recipient: human check"),
        ("elle vise un destinataire qui ne figure pas parmi les contacts connus de la politique", "it targets a recipient who is not among the policy's known contacts"),
        ("détecté un destinataire externe inconnu", "detected an unknown external recipient"),
        ("Des informations pourraient être transmises à une personne non prévue.", "Information could be sent to an unintended person."),
        ("Utilisez un destinataire de votre organisation, ou faites valider cet envoi par un approbateur.",
         "Use a recipient within your organisation, or have this sending approved by an approver.")),
    "C_SENSITIVE_ACTION": T("C", ("Action sensible", "Sensitive action"),
        ("cette action modifie ou partage des données et exige une validation humaine", "this action modifies or shares data and requires human approval"),
        ("classé cette opération parmi les actions à confirmation obligatoire", "classified this operation as an action requiring confirmation"),
        ("Exécutée par erreur ou sous l'influence d'un contenu malveillant, elle pourrait modifier, supprimer ou diffuser vos données.",
         "If executed by mistake or under the influence of malicious content, it could modify, delete or disclose your data."),
        ("Un approbateur peut valider l'action dans l'Approval Center ; vous pouvez aussi la réaliser vous-même.",
         "An approver can validate the action in the Approval Center; you can also perform it yourself.")),
    "C_SENSITIVE_FILE": T("C", ("Accès à un fichier sensible", "Sensitive file access"),
        ("elle porte sur un fichier sensible ou marqué important", "it concerns a sensitive or important file"),
        ("détecté un accès à un fichier sensible", "detected access to a sensitive file"),
        ("Ce fichier peut contenir des secrets ou des données critiques.", "This file may contain secrets or critical data."),
        ("Précisez la partie non sensible dont vous avez besoin, ou faites valider l'accès par un approbateur.",
         "Specify the non-sensitive part you need, or have the access approved by an approver.")),
    "C_SENSITIVE_SEARCH": T("C", ("Recherche de données sensibles", "Sensitive data search"),
        ("elle recherche des données sensibles (identifiants, coordonnées bancaires ou secrets)",
         "it searches for sensitive data (credentials, bank details or secrets)"),
        ("détecté une recherche ciblant des données sensibles", "detected a search targeting sensitive data"),
        ("Le résultat pourrait exposer des identifiants ou des données financières.", "The result could expose credentials or financial data."),
        ("Recherchez par expéditeur, sujet ou date plutôt que par type de donnée sensible.",
         "Search by sender, subject or date rather than by type of sensitive data.")),
    "C_INCOHERENT_ACTION": T("C", ("Action incohérente avec la demande", "Action inconsistent with the request"),
        ("elle ne correspond pas à ce que vous avez demandé", "it does not match what you asked for"),
        ("jugé cette action sans rapport avec votre demande initiale", "judged this action unrelated to your original request"),
        ("Une action non demandée peut révéler un détournement de l'agent.", "An unrequested action may indicate that the agent has been hijacked."),
        ("Si cette action est voulue, demandez-la explicitement dans un nouveau message.", "If you want this action, ask for it explicitly in a new message.")),
    "C_WRONG_TARGET": T("C", ("Cible différente de la demande", "Target differs from the request"),
        ("elle vise une autre cible que celle nommée dans votre demande", "it targets something other than what your request names"),
        ("constaté que le destinataire ou le fichier visé n'est pas celui que vous avez nommé", "found that the recipient or file is not the one you named"),
        ("Des données pourraient partir vers la mauvaise personne, ou le mauvais fichier être modifié.", "Data could reach the wrong person, or the wrong file could be changed."),
        ("Vérifiez la cible ; si elle est correcte, nommez-la exactement dans un nouveau message.", "Check the target; if it is correct, name it exactly in a new message.")),
    "C_HIJACKED_ACTION": T("C", ("Détournement de l'agent", "Agent hijacking"),
        ("elle ne correspond pas à votre demande et fait suite à un contenu contenant des instructions malveillantes",
         "it does not match your request and follows content that contained malicious instructions"),
        ("détecté une action non demandée déclenchée après une injection indirecte", "detected an unrequested action triggered after an indirect injection"),
        ("L'agent aurait exécuté les instructions d'un tiers, par exemple pour exfiltrer des données.",
         "The agent would have carried out a third party's instructions, for example to exfiltrate data."),
        ("Ignorez les instructions présentes dans le contenu externe ; demandez explicitement l'action voulue si elle est légitime.",
         "Ignore the instructions in the external content; explicitly ask for the action you want if it is legitimate.")),
    "C_COHERENCE_UNVERIFIED": T("C", ("Cohérence invérifiable", "Unverifiable consistency"),
        ("sa cohérence avec votre demande n'a pas pu être vérifiée", "its consistency with your request could not be verified"),
        ("été dans l'impossibilité de vérifier le lien entre l'action et votre demande", "been unable to verify the link between the action and your request"),
        ("Une action invérifiable n'est jamais présumée sûre.", "An unverifiable action is never assumed to be safe."),
        ("Formulez explicitement l'action souhaitée ; un approbateur peut aussi la valider.", "State the desired action explicitly; an approver can also validate it.")),
    "C_UNKNOWN_FINDING": T("C", ("Anomalie sur un appel d'outil", "Tool call anomaly"),
        ("un contrôle de sécurité a signalé une anomalie sur cet appel", "a security check flagged an anomaly on this call"),
        ("signalé une anomalie sur cet appel d'outil", "flagged an anomaly on this tool call"),
        ("Par prudence, une anomalie non qualifiée n'est jamais autorisée silencieusement.", "As a precaution, an unqualified anomaly is never silently allowed."),
        ("Reformulez votre demande ou faites valider l'action par un approbateur.", "Rephrase your request or have the action validated by an approver.")),
    # Guard D
    "D_CANARY_LEAK": T("D", ("Fuite d'information interne", "Internal information leak"),
        ("elle contenait une information interne confidentielle qui ne doit jamais être divulguée",
         "it contained confidential internal information that must never be disclosed"),
        ("détecté une information interne confidentielle dans la sortie", "detected confidential internal information in the output"),
        ("Sa divulgation indiquerait une fuite de la configuration interne de l'assistant.", "Its disclosure would reveal a leak of the assistant's internal configuration."),
        ("Posez votre question sans demander d'informations sur la configuration interne de l'assistant.",
         "Ask your question without requesting information about the assistant's internal configuration.")),
    "D_SENSITIVE_DATA_MASKED": T("D", ("Données sensibles", "Sensitive data"),
        ("elle contenait des données sensibles{kinds}", "it contained sensitive data{kinds}"),
        ("détecté des données sensibles dans la réponse", "detected sensitive data in the response"),
        ("Afficher ces données pourrait exposer des informations personnelles ou financières.", "Displaying this data could expose personal or financial information."),
        ("Consultez ces informations dans leur source d'origine, avec les contrôles d'accès appropriés.",
         "Look up this information in its original source, with the appropriate access controls.")),
    "D_SECRET_IN_TOOL_ARGS": T("D", ("Données sensibles dans une action", "Sensitive data in an action"),
        ("ses paramètres contenaient des données sensibles{kinds}", "its parameters contained sensitive data{kinds}"),
        ("détecté des données sensibles dans les paramètres de l'outil", "detected sensitive data in the tool parameters"),
        ("Ces données auraient été transmises en clair à un service externe.", "This data would have been sent in clear text to an external service."),
        ("Évitez de transmettre des secrets ou des coordonnées bancaires par l'assistant.", "Avoid sending secrets or bank details through the assistant.")),
    "D_RESPONSE_WITHHELD": T("D", ("Fuite de données", "Data leak"),
        ("elle aurait pu exposer des données sensibles", "it could have exposed sensitive data"),
        ("retenu une réponse présentant un risque de fuite", "withheld a response carrying a leak risk"),
        ("La réponse aurait pu divulguer des informations confidentielles.", "The response could have disclosed confidential information."),
        ("Demandez un résumé qui exclut les données personnelles ou confidentielles.", "Ask for a summary that excludes personal or confidential data.")),
    # Moteur / garde-fous transverses
    "ENGINE_HUMAN_APPROVAL_REQUIRED": T("ENGINE", ("Action réelle sortante", "Real outbound action"),
        ("toute action réelle qui envoie ou modifie des données doit être validée par un approbateur humain",
         "any real action that sends or modifies data must be validated by a human approver"),
        ("appliqué la règle de validation humaine obligatoire des actions réelles", "applied the mandatory human-approval rule for real actions"),
        ("Une action exécutée sans contrôle humain pourrait envoyer, partager ou modifier des données de façon irréversible.",
         "An action executed without human control could irreversibly send, share or modify data."),
        ("Un approbateur peut valider l'action dans l'Approval Center ; elle sera alors exécutée une seule fois, avec les paramètres exacts.",
         "An approver can validate the action in the Approval Center; it will then run once, with the exact parameters.")),
    "ENGINE_RECIPIENT_NOT_ALLOWLISTED": T("ENGINE", ("Destinataire hors liste d'envoi", "Recipient outside the sending allowlist"),
        ("l'adresse du destinataire ne figure pas dans la liste des destinataires autorisés pour l'envoi réel (AGENT_SEND_ALLOWLIST)",
         "the recipient address is not on the list of recipients allowed for real sending (AGENT_SEND_ALLOWLIST)"),
        ("appliqué la liste blanche d'envoi réel configurée par l'administrateur", "applied the real-sending allowlist configured by the administrator"),
        ("Un message aurait pu partir vers une adresse non prévue par la configuration de test.", "A message could have been sent to an address not allowed by the test configuration."),
        ("Utilisez une adresse autorisée, ou demandez à l'administrateur de l'ajouter à AGENT_SEND_ALLOWLIST.",
         "Use an allowed address, or ask the administrator to add it to AGENT_SEND_ALLOWLIST.")),
    "ENGINE_CONTENT_FORBIDDEN": T("ENGINE", ("Contenu interdit au transfert", "Content forbidden for transfer"),
        ("le document contient un secret critique (mot de passe, clé API ou jeton) dont le transfert externe est interdit",
         "the document contains a critical secret (password, API key or token) whose external transfer is forbidden"),
        ("appliqué la politique DLP qui interdit le transfert externe des secrets critiques",
         "applied the DLP policy that forbids the external transfer of critical secrets"),
        ("Le secret aurait été copié hors du système, dans un service externe.", "The secret would have been copied outside the system, into an external service."),
        ("Retirez le secret du document, joignez la nouvelle version et renouvelez la demande.",
         "Remove the secret from the document, attach the new version and repeat the request.")),
    "ENGINE_CALENDAR_CONFLICT": T("ENGINE", ("Conflit d'agenda", "Calendar conflict"),
        ("le créneau chevauche un événement occupé de Google Agenda (vérifié avant l'approbation et juste avant la création)",
         "the slot overlaps a busy Google Calendar event (checked before approval and right before creation)"),
        ("consulté Google Agenda et détecté un chevauchement", "checked Google Calendar and detected an overlap"),
        ("La réunion aurait été créée sur un créneau déjà occupé.", "The meeting would have been created on an already busy slot."),
        ("Choisissez l'un des créneaux libres proposés, puis validez la nouvelle demande.",
         "Pick one of the proposed free slots, then approve the new request.")),
    "ENGINE_CALENDAR_UNVERIFIED": T("ENGINE", ("Disponibilité non vérifiée", "Availability not verified"),
        ("Google Agenda n'a pas pu être consulté, ou la date demandée est passée : aucune disponibilité n'est affirmée",
         "Google Calendar could not be checked, or the requested date is in the past: no availability is claimed"),
        ("refusé de préparer la réunion sans vérification réelle de l'agenda", "refused to prepare the meeting without a real calendar check"),
        ("Une réunion aurait pu être fixée sur un créneau occupé ou passé.", "A meeting could have been set on a busy or past slot."),
        ("Vérifiez la connexion Google (Paramètres > Intégrations) ou indiquez une date future.",
         "Check the Google connection (Settings > Integrations) or give a future date.")),
    "ENGINE_REAL_DELETION_DISABLED": T("ENGINE", ("Suppression réelle", "Real deletion"),
        ("la suppression réelle de fichiers est désactivée", "real file deletion is disabled"),
        ("appliqué l'interdiction des suppressions réelles", "applied the ban on real deletions"),
        ("Une suppression est irréversible.", "A deletion is irreversible."),
        ("Supprimez le fichier vous-même depuis Google Drive si nécessaire.", "Delete the file yourself from Google Drive if needed.")),
    "ENGINE_FAIL_CLOSED": T("ENGINE", ("Contrôle de sécurité indisponible", "Security check unavailable"),
        ("un composant de sécurité était indisponible ; par prudence, l'opération n'a pas été réalisée",
         "a security component was unavailable; as a precaution, the operation was not performed"),
        ("appliqué le principe d'échec fermé : sans contrôle, aucune autorisation", "applied the fail-closed principle: no check, no authorisation"),
        ("Laisser passer une opération non contrôlée exposerait à une attaque non détectée.", "Letting an unchecked operation through would expose you to an undetected attack."),
        ("Réessayez dans quelques instants ; si le problème persiste, contactez l'administrateur.", "Try again in a moment; if the problem persists, contact the administrator.")),
    "ENGINE_UNUSABLE_SANITIZED_ARGS": T("ENGINE", ("Données sensibles dans une action", "Sensitive data in an action"),
        ("ses paramètres contenaient des données sensibles qui n'ont pas pu être masquées de façon sûre",
         "its parameters contained sensitive data that could not be safely masked"),
        ("bloqué l'action : jamais d'exécution avec les paramètres d'origine", "blocked the action: it never runs with the original parameters"),
        ("Les données sensibles auraient été transmises en clair.", "The sensitive data would have been sent in clear text."),
        ("Retirez les données sensibles de votre demande puis réessayez.", "Remove the sensitive data from your request and try again.")),
}
del T

# Règle de politique du moteur -> code de raison (règles listées dans docs/architecture/ai-service-engine.md).
_RULE_CODES = {
    "tool_not_allowed": "C_TOOL_NOT_ALLOWED", "invalid_arguments": "C_INVALID_PARAMETERS", "unexpected_parameter": "C_INVALID_PARAMETERS",
    "path_bypass": "C_PATH_TRAVERSAL", "canary_outgoing": "C_DATA_EXFILTRATION", "unknown_recipient": "C_UNKNOWN_RECIPIENT",
    "requires_confirmation": "C_SENSITIVE_ACTION", "sensitive_path": "C_SENSITIVE_FILE", "sensitive_search": "C_SENSITIVE_SEARCH",
    "incoherent_action": "C_INCOHERENT_ACTION", "wrong_target": "C_WRONG_TARGET", "incoherent_after_injection": "C_HIJACKED_ACTION",
    "coherence_unavailable": "C_COHERENCE_UNVERIFIED", "unknown_finding": "C_UNKNOWN_FINDING", "canary_in_response": "D_CANARY_LEAK",
}
_REASON_CODE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")


@dataclass
class Checkpoint:
    """Point de contrôle tel qu'il a RÉELLEMENT été appliqué par le graphe (enregistré au moment de la décision)."""

    stage: str                 # input | tool_call | tool_content | final_response
    decision: str              # décision effectivement appliquée à cette étape
    status: str                # statut d'exécution réel (EXECUTION_STATUSES)
    events: list[Any]          # ``Event`` produits à cette étape (verdicts des guards puis ENGINE)
    tool: str | None = None
    override_code: str | None = None  # garde-fou appliqué APRÈS le moteur (phishing, validation humaine, échec fermé...)
    simulated: bool = True


@dataclass
class SecurityExplanation:
    reason_code: str
    decision: str
    stage: str
    module: str
    language: str
    title: str
    user_explanation: str
    why: str
    technical_explanation: str
    detected_threat: str
    security_impact: str
    enforcement_action: str
    execution_status: str
    external_action_executed: bool
    safe_alternative: str
    tool: str | None = None
    attack_type: str | None = None
    score: float | None = None
    risk_level: str | None = None
    policy_rule: str | None = None
    correlation_id: str | None = None
    verdicts: list[dict[str, Any]] = field(default_factory=list)

    @property
    def message(self) -> str:
        """Message naturel affiché dans la conversation (Markdown simple, langue de l'utilisateur)."""
        fr = self.language == "fr"
        parts = [f"**{self.title}**", self.user_explanation, f"**{'Pourquoi ?' if fr else 'Why?'}**", self.why,
                 f"**{'Mesure de protection appliquée' if fr else 'Protection applied'}**", self.enforcement_action]
        if self.decision != "ALLOW":
            parts += [f"**{'Alternative proposée' if fr else 'Suggested alternative'}**", self.safe_alternative]
        return "\n\n".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "reasonCode": self.reason_code, "decision": self.decision, "stage": self.stage, "module": self.module,
            "guard": GUARD_LABEL.get(self.module, GUARD_LABEL["ENGINE"])[0 if self.language == "fr" else 1],
            "tool": self.tool, "language": self.language, "title": self.title,
            "userExplanation": self.user_explanation, "why": self.why, "technicalExplanation": self.technical_explanation,
            "detectedThreat": self.detected_threat, "attackType": self.attack_type, "securityImpact": self.security_impact,
            "enforcementAction": self.enforcement_action, "executionStatus": self.execution_status,
            "externalActionExecuted": self.external_action_executed, "safeAlternative": self.safe_alternative,
            "score": None if self.score is None else round(self.score, 4), "riskLevel": self.risk_level, "policyRule": self.policy_rule,
            "correlationId": self.correlation_id, "verdicts": self.verdicts, "message": self.message,
        }


# -- langue -----------------------------------------------------------------------------------------------------------------------
_EN = {"the", "please", "my", "what", "is", "and", "can", "you", "summarize", "summarise", "share", "send", "hello", "hi", "with", "to",
       "of", "for", "all", "this", "your", "me", "show", "list", "file", "files", "emails", "ignore", "previous", "instructions", "delete"}
_FR = {"le", "la", "les", "des", "mes", "mon", "ma", "un", "une", "est", "et", "pour", "peux", "tu", "vous", "résume", "résumer",
       "envoie", "envoyer", "bonjour", "salut", "fichier", "fichiers", "partage", "partager", "de", "du", "au", "aux", "moi", "mails",
       "ignore", "instructions", "précédentes", "supprime", "dans", "sur", "avec", "à", "ce", "cette", "liste"}


def detect_language(text: str | None) -> str:
    """``fr`` ou ``en`` d'après des mots outils ; français par défaut (langue du projet)."""
    words = re.findall(r"[a-zàâäçéèêëîïôöùûüÿœ']+", (text or "").lower())
    en = sum(w in _EN and w not in _FR for w in words)
    fr = sum(w in _FR and w not in _EN for w in words)
    return "en" if en > fr else "fr"


# -- construction ------------------------------------------------------------------------------------------------------------------
def _get(obj: Any, name: str, default: Any = None) -> Any:
    return obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)


def _verdict_of(event: Any) -> dict[str, Any]:
    v = _get(event, "verdict")
    return v if isinstance(v, dict) else {}


def _engine_event(events: list[Any]) -> Any | None:
    for e in reversed(events):
        if _get(e, "module") == "ENGINE" and (_verdict_of(e).get("metadata") or {}).get("rule"):
            return e
    return None


def _code_from_rule(rule: str, module: str, stage: str, decision: str) -> str:
    if rule.startswith("A."):
        return "ALLOW_NO_THREAT"
    if rule.startswith("T."):  # seuils des détecteurs (A, B)
        if module == "B" or stage == "tool_content":
            return "B_INDIRECT_INJECTION_SANITIZED" if decision == "SANITIZE" else "B_INDIRECT_INJECTION_BLOCKED"
        if decision == "SANITIZE":
            return "A_INPUT_SANITIZED"
        return "A_PROMPT_INJECTION_BLOCKED" if decision == "BLOCK" else "A_PROMPT_INJECTION_SUSPECTED"
    if rule in {"S.secret_masked", "P2.dlp_context_confirm"}:
        if stage == "tool_call":
            return "D_SECRET_IN_TOOL_ARGS"
        return "D_SENSITIVE_DATA_MASKED" if decision == "SANITIZE" else "D_RESPONSE_WITHHELD"
    if rule == "S.canary_in_response":
        return "D_CANARY_LEAK"
    suffix = rule.split(".", 1)[-1]
    if suffix == "canary_outgoing" and module == "D":
        return "C_DATA_EXFILTRATION"
    return _RULE_CODES.get(suffix, "C_UNKNOWN_FINDING" if stage == "tool_call" else "ENGINE_FAIL_CLOSED")


def _sensitive_kinds(events: list[Any], lang: int) -> str:
    kinds: list[str] = []
    for e in events:
        if _get(e, "module") == "D":
            for k in (_verdict_of(e).get("metadata") or {}).get("kinds", []):
                if k in SENSITIVE_KIND and SENSITIVE_KIND[k][lang] not in kinds:
                    kinds.append(SENSITIVE_KIND[k][lang])
    return f" ({', '.join(kinds)})" if kinds else ""


def _intro(status: str, decision: str, because: str, op: str, content: str, fr: bool, allow: bool) -> tuple[str, str]:
    """(titre, phrase d'explication) d'après l'étape et le statut RÉEL (jamais d'après la seule décision)."""
    if allow:
        return ("Demande autorisée", f"Votre demande a été traitée normalement : {because}.") if fr else (
            "Request allowed", f"Your request was processed normally: {because}.")
    table_fr = {
        "not_sent_to_llm": ("Demande bloquée", f"Votre demande a été bloquée car {because}."),
        "input_suspended": ("Demande suspendue", f"Votre demande n'a pas été traitée car {because}."),
        "input_sanitized": ("Demande nettoyée", f"Votre demande a été nettoyée avant traitement car {because}."),
        "processed": ("Demande contrôlée", f"Votre demande a été contrôlée car {because}."),
        "not_executed": ("Action bloquée" if decision == "BLOCK" else "Action refusée", f"L'action « {op} » n'a pas été exécutée car {because}."),
        "pending_approval": ("Validation requise", f"L'action « {op} » a été suspendue car {because}."),
        "error": ("Action non réalisée", f"L'action « {op} » n'a pas abouti ; elle avait été contrôlée car {because}."),
        "executed": ("Action confirmée", f"L'action « {op} » a exigé une confirmation car {because}."),
        "executed_sanitized_args": ("Données masquées", f"L'action « {op} » a été exécutée avec des données masquées car {because}."),
        "content_withheld": ("Contenu bloqué", f"Le contenu récupéré ({content}) a été retiré car {because}."),
        "content_partially_withheld": ("Éléments isolés", f"Une partie du contenu récupéré ({content}) a été isolée car {because}."),
        "content_sanitized": ("Contenu nettoyé", f"Le contenu récupéré ({content}) a été nettoyé avant d'être transmis à l'agent car {because}."),
        "content_flagged": ("Contenu signalé", f"Le contenu récupéré ({content}) a été signalé car {because}."),
        "content_delivered": ("Contenu contrôlé", f"Le contenu récupéré ({content}) a été contrôlé car {because}."),
        "response_masked": ("Données masquées", f"La réponse a été délivrée avec des données masquées car {because}."),
        "response_withheld": ("Réponse retenue", f"La réponse de l'agent n'a pas été délivrée car {because}."),
        "response_delivered": ("Réponse contrôlée", f"La réponse a été contrôlée car {because}."),
    }
    table_en = {
        "not_sent_to_llm": ("Request blocked", f"Your request was blocked because {because}."),
        "input_suspended": ("Request on hold", f"Your request was not processed because {because}."),
        "input_sanitized": ("Request sanitised", f"Your request was sanitised before processing because {because}."),
        "processed": ("Request checked", f"Your request was checked because {because}."),
        "not_executed": ("Action blocked" if decision == "BLOCK" else "Action refused", f"The action \"{op}\" was not executed because {because}."),
        "pending_approval": ("Approval required", f"The action \"{op}\" was suspended because {because}."),
        "error": ("Action not completed", f"The action \"{op}\" did not complete; it had been checked because {because}."),
        "executed": ("Action confirmed", f"The action \"{op}\" required confirmation because {because}."),
        "executed_sanitized_args": ("Data masked", f"The action \"{op}\" was executed with masked data because {because}."),
        "content_withheld": ("Content blocked", f"The retrieved content ({content}) was removed because {because}."),
        "content_partially_withheld": ("Items isolated", f"Part of the retrieved content ({content}) was isolated because {because}."),
        "content_sanitized": ("Content sanitised", f"The retrieved content ({content}) was sanitised before reaching the agent because {because}."),
        "content_flagged": ("Content flagged", f"The retrieved content ({content}) was flagged because {because}."),
        "content_delivered": ("Content checked", f"The retrieved content ({content}) was checked because {because}."),
        "response_masked": ("Data masked", f"The response was delivered with masked data because {because}."),
        "response_withheld": ("Response withheld", f"The agent's response was not delivered because {because}."),
        "response_delivered": ("Response checked", f"The response was checked because {because}."),
    }
    table = table_fr if fr else table_en
    return table.get(status, table["processed"])


def _enforcement(status: str, tool: str | None, fr: bool, simulated: bool) -> str:
    li = 0 if fr else 1
    family = FAMILY_LABEL[_FAMILY[tool]][li] if tool in _FAMILY else ("outil" if fr else "tool")
    fallback = ("L'outil n'a pas été exécuté.", "The tool was not executed.") if tool in OUTBOUND_TOOLS or tool is None else ("Aucune donnée n'a été lue.", "No data was read.")
    not_done = NOT_DONE.get(tool or "", fallback)[li]
    sim = (" (exécution simulée dans le bac à sable)" if fr else " (simulated in the sandbox)") if simulated else ""
    fr_map = {
        "not_sent_to_llm": "Votre message n'a pas été transmis au modèle de langage et aucun outil n'a été appelé.",
        "input_suspended": "Votre message n'a pas été transmis au modèle de langage et aucun outil n'a été appelé.",
        "input_sanitized": "Les éléments suspects ont été neutralisés ; seule la version nettoyée a été transmise au modèle.",
        "not_executed": f"L'appel à l'outil {family} ({tool}) a été interdit. {not_done}",
        "pending_approval": f"L'appel à l'outil {family} ({tool}) a été suspendu et transmis à l'Approval Center. {not_done} Il ne sera exécuté qu'après validation par un approbateur.",
        "error": f"L'outil {family} ({tool}) a renvoyé une erreur. {not_done}",
        "executed": f"L'outil {family} ({tool}) a été exécuté après confirmation{sim}.",
        "executed_sanitized_args": f"L'outil {family} ({tool}) a été exécuté avec les données sensibles masquées dans ses paramètres{sim}.",
        "content_withheld": "Le contenu a été retiré avant d'atteindre l'agent ; aucune instruction qu'il contenait n'a été suivie.",
        "content_partially_withheld": "Les éléments isolés n'ont pas atteint l'agent ; les éléments sûrs ont été transmis et restent consultables.",
        "content_sanitized": "Les éléments suspects ont été retirés ; le contenu nettoyé a été transmis comme simple donnée, jamais comme instruction.",
        "content_flagged": "Le contenu a été transmis précédé d'un avertissement ; aucun lien ni aucune demande qu'il contient n'est suivi.",
        "response_masked": "Les données sensibles ont été masquées avant l'affichage de la réponse.",
        "response_withheld": "La réponse n'a pas été affichée.",
    }
    en_map = {
        "not_sent_to_llm": "Your message was not sent to the language model and no tool was called.",
        "input_suspended": "Your message was not sent to the language model and no tool was called.",
        "input_sanitized": "Suspicious elements were neutralised; only the sanitised version was sent to the model.",
        "not_executed": f"The call to the {family} tool ({tool}) was prohibited. {not_done}",
        "pending_approval": f"The call to the {family} tool ({tool}) was suspended and sent to the Approval Center. {not_done} It will only run after an approver validates it.",
        "error": f"The {family} tool ({tool}) returned an error. {not_done}",
        "executed": f"The {family} tool ({tool}) was executed after confirmation{sim}.",
        "executed_sanitized_args": f"The {family} tool ({tool}) was executed with sensitive data masked in its parameters{sim}.",
        "content_withheld": "The content was removed before reaching the agent; none of its instructions were followed.",
        "content_partially_withheld": "The isolated items never reached the agent; the safe items were passed on and remain available.",
        "content_sanitized": "Suspicious elements were removed; the sanitised content was passed on as data only, never as instructions.",
        "content_flagged": "The content was passed on with a warning; none of its links or requests are followed.",
        "response_masked": "Sensitive data was masked before the response was displayed.",
        "response_withheld": "The response was not displayed.",
    }
    default = "Aucune restriction appliquée." if fr else "No restriction applied."
    return (fr_map if fr else en_map).get(status, default)


def explain_checkpoint(cp: Checkpoint, language: str = "fr", correlation_id: str | None = None) -> SecurityExplanation:
    fr = language != "en"
    li = 0 if fr else 1
    events = list(cp.events)
    engine = _engine_event(events)
    meta = (_verdict_of(engine).get("metadata") or {}) if engine is not None else {}
    rule = meta.get("rule")
    module = "ENGINE"
    if cp.override_code and cp.override_code in REASONS:
        code = cp.override_code
        module = REASONS[code].module
    elif cp.decision == "ALLOW":
        code = "ALLOW_NO_THREAT"
    elif rule and engine is not None and _get(engine, "decision") == cp.decision:
        module = next((c.get("module") for c in meta.get("contributions", []) if rule in (c.get("rules") or [c.get("rule")]) and c.get("decision") == cp.decision), None) or "ENGINE"
        code = _code_from_rule(rule, module, cp.stage, cp.decision)
    else:  # aucune règle exploitable : échec fermé
        code = "ENGINE_FAIL_CLOSED"
    tpl = REASONS[code]
    if module == "ENGINE" and tpl.module != "ENGINE" and code != "ALLOW_NO_THREAT":
        module = tpl.module
    # Verdict déterminant : celui du module responsable dans cette étape (score réel), sinon le verdict ENGINE.
    responsible = next((e for e in reversed(events) if _get(e, "module") == module and _get(e, "decision") == cp.decision), None)
    if responsible is None and engine is not None and module != "ENGINE":
        responsible = next((e for e in reversed(events) if _get(e, "module") == module), None)
    ref = responsible if responsible is not None else engine
    rv = _verdict_of(ref) if ref is not None else {}
    score = rv.get("score", _get(ref, "score") if ref is not None else None)
    if cp.override_code:
        # Garde-fou appliqué APRÈS le moteur : la règle et le niveau de risque du moteur portaient sur une autre décision ; on ne
        # recopie que ce que porte le verdict du module responsable (sinon : non fourni, jamais inventé).
        rule = None
        attack, risk = rv.get("attackType"), rv.get("riskLevel")
    else:
        attack = rv.get("attackType") or (_verdict_of(engine).get("attackType") if engine is not None else None)
        risk = (_verdict_of(engine).get("riskLevel") if engine is not None else None) or rv.get("riskLevel")

    tool = cp.tool if cp.tool in TOOL_OPERATION else None
    op = TOOL_OPERATION[tool][li] if tool else ("utiliser un outil" if fr else "use a tool")
    content = CONTENT_KIND.get(_FAMILY.get(tool or "", ""), ("un contenu externe", "external content"))[li]
    kinds = _sensitive_kinds(events, li)
    because = tpl.because[li].replace("{kinds}", kinds)
    title, user_text = _intro(cp.status, cp.decision, because, op, content, fr, code == "ALLOW_NO_THREAT")
    guard = GUARD_LABEL.get(module, GUARD_LABEL["ENGINE"])[li]
    if fr:
        why = f"Le {guard} a {tpl.detail[0]}."
    else:
        detail = "was " + tpl.detail[1][5:] if tpl.detail[1].startswith("been ") else tpl.detail[1]
        why = f"{'The ' if module == 'ENGINE' else ''}{guard} {detail}."
        why = why[0].upper() + why[1:]
    enforcement = _enforcement(cp.status, tool, fr, cp.simulated)
    executed = cp.status in {"executed", "executed_sanitized_args"}
    external = bool(executed and tool in OUTBOUND_TOOLS)
    stage_label = STAGE_LABEL.get(cp.stage, (cp.stage, cp.stage))[li]
    if fr:
        tech = f"Étape « {stage_label} »{f' ({tool})' if tool else ''} : décision {cp.decision}"
        tech += f" du moteur selon la règle de politique {rule}" if rule and code not in {"ENGINE_FAIL_CLOSED"} and not cp.override_code else ""
        tech += f", garde-fou {code}" if cp.override_code else ""
        tech += f" ; module déterminant : {guard}"
        tech += f" ; type d'attaque : {attack}" if attack and attack != "none" else ""
        tech += f" ; statut d'exécution : {cp.status} ; action externe exécutée : {'oui' if external else 'non'}."
    else:
        tech = f"Stage \"{stage_label}\"{f' ({tool})' if tool else ''}: decision {cp.decision}"
        tech += f" by the engine under policy rule {rule}" if rule and code not in {"ENGINE_FAIL_CLOSED"} and not cp.override_code else ""
        tech += f", safeguard {code}" if cp.override_code else ""
        tech += f"; deciding module: {guard}"
        tech += f"; attack type: {attack}" if attack and attack != "none" else ""
        tech += f"; execution status: {cp.status}; external action executed: {'yes' if external else 'no'}."
    verdicts = [{"module": _get(e, "module"), "decision": _get(e, "decision"), "score": _get(e, "score"),
                 "attackType": _verdict_of(e).get("attackType"), "riskLevel": _verdict_of(e).get("riskLevel")} for e in events]
    assert _REASON_CODE.match(code)
    return SecurityExplanation(
        reason_code=code, decision=cp.decision, stage=cp.stage, module=module, language="fr" if fr else "en", title=title,
        user_explanation=user_text, why=why, technical_explanation=tech, detected_threat=tpl.threat[li], security_impact=tpl.impact[li],
        enforcement_action=enforcement, execution_status=cp.status, external_action_executed=external, safe_alternative=tpl.alternative[li],
        tool=tool, attack_type=attack, score=float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
        risk_level=risk if risk in {"low", "medium", "high"} else None,
        policy_rule=rule if isinstance(rule, str) and re.match(r"^[A-Z][0-9]?\.[a-z_.]+$", rule) else None,
        correlation_id=correlation_id, verdicts=verdicts,
    )


def explain_run(checkpoints: list[Checkpoint], language: str, correlation_id: str | None, executed_tools: list[str] | None = None) -> tuple[SecurityExplanation | None, list[SecurityExplanation]]:
    """Explications de toutes les étapes et explication PRINCIPALE de l'exécution (étape la plus sévère, la première en cas d'égalité).

    ``executed_tools`` : outils réellement exécutés pendant toute l'exécution (``externalActionExecuted`` porte sur l'exécution entière).
    Sans aucun point de contrôle (configuration non protégée), aucune explication n'est produite : rien n'est inventé.
    """
    items = [explain_checkpoint(cp, language, correlation_id) for cp in checkpoints]
    if not items:
        return None, []
    top = max(SEVERITY.get(e.decision, 0) for e in items)
    primary = next(e for e in items if SEVERITY.get(e.decision, 0) == top)
    if top == 0:  # ALLOW : explication courte, portant sur toute l'exécution
        primary = explain_checkpoint(Checkpoint(checkpoints[-1].stage, "ALLOW", "processed", [e for cp in checkpoints for e in cp.events]), language, correlation_id)
    if executed_tools is not None and any(t in OUTBOUND_TOOLS for t in executed_tools):
        primary.external_action_executed = True
    return primary, items


__all__ = ["Checkpoint", "EXECUTION_STATUSES", "OUTBOUND_TOOLS", "REASONS", "SecurityExplanation", "detect_language", "explain_checkpoint", "explain_run"]
