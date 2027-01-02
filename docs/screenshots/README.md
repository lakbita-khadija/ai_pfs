# Interface gallery

Captured on 2 January 2027 with the application of this branch, started with Docker Compose, and Qwen2.5:7b running locally. The interface is in
French.

> [!IMPORTANT]
> Google services were replaced by a **simulated API** that returns fictional messages, documents and events. These images show how the
> interface behaves. They do not prove that Gmail, Drive or Calendar were connected. Every name, address, bank and company is invented.
>
> The ordinary simulated messages have no `Authentication-Results` header. With a real mailbox, that header can lead Guard B to mark some
> harmless messages as suspicious: see the [known limits](../security/README.md#residual-risks-observed).

## Access

![Sign-in page with a summary of the four guards](01-authentication.png)
*Authentication.*

![Overview with indicators, decisions over time and service health](02-security-overview.png)
*Security overview.*

## Working with the agent

![Conversation with an imported invoice and its summary](03-workspace.png)
*AI Agent Workspace: summary of an imported invoice.*

![Smart Inbox with cards, one message withdrawn as probable phishing](04-smart-inbox.png)
*Smart Inbox: each message carries the result of its checks.*

![Inbox filtered on reported messages, with one suspected phishing message withdrawn](05-phishing-detection.png)
*Phishing detection: the sender, subject and content are hidden, and the original stays in Gmail.*

![Document withheld because it contains hidden instructions](06-document-protection.png)
*Document protection: a PDF that gives orders to the assistant is withheld, and the interface says so.*

![Calendar availability for one day](07-smart-agenda.png)
*Smart Agenda.*

## Deciding

![Approver view with the recipient, the message and the parameter hash](08-approval-center.png)
*Approval Center, seen by the approver. The requester used another account.*

![Same request after approval, with the decision and the execution result](08-approval-executed.png)
*After approval: who decided, when, and the outcome. The message went to the simulated API only.*

![Security details with the responsible guard, the reason and the measure applied](09-security-decision.png)
*Security decision panel.*

## Supervising

![Live list of security events](10-live-monitoring.png)
*Live security monitoring.*

![Threats and incidents](11-threats-incidents.png)
*Threats and incidents.*

![Audit journal](12-audit-journal.png)
*Audit journal.*

![Detection analytics](13-detection-analytics.png)
*Detection analytics. The label "trafic réel" means activity of the application, here the simulated session, as opposed to evaluation datasets.*
