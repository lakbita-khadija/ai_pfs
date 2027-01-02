# Threat model and limits

## What is protected

E-mails, documents and calendar entries of the connected account, secrets, and the ability to act on behalf of a user.

## Attackers considered

| Attacker | Capability | Main controls |
| --- | --- | --- |
| External sender | Writes an e-mail or attachment that the agent will read | Guard B, Phishing Guard, Guard C, approval |
| Author of a shared document | Places instructions in a document | Guard B, Guard C, approval |
| Legitimate but careless or malicious user | Asks the agent to bypass its rules or expose data | Guard A, Guard D, roles, audit |
| Requester who wants to approve their own action | Holds one account | Account separation in the service and in the database |

## Out of scope

Compromise of the host, the containers, the database or an administrator account; vulnerabilities in third-party libraries or in Google
services; denial of service; attacks on the model weights; collusion between two authorised people.

## Assumptions

1. The host, the source code, `policy.yaml` and the administrators are trusted.
2. Secrets in `.env` are random and stay private.
3. Two accounts belong to two different people. The platform cannot verify this.
4. The approver reads the parameters before accepting.

## Residual risks observed

| Observation | Consequence |
| --- | --- |
| Guard A detects 44.8% of the external deepset attacks | Many direct attacks reach the model. Other layers must stop the effect |
| Guard B detects 18.6% of InjecAgent's direct-harm injections, against 88.2% of its data-stealing ones | A plausible instruction inside an e-mail is often missed |
| A simulated agent that obeys everything let 67 of 544 attacks through when every approval was granted | Approval is useful only if the reviewer really reads |
| NotInject: 17.4% false alerts for Guard A | Harmless requests that mention security words can be sent to confirmation |
| Intent verification is weakest in Darija | More manual confirmations, and a higher risk of error |
| Guard B's classifier reads the `Authentication-Results` header that Gmail adds to each message. On six realistic headers it scored 0.29 to 0.68, and three passed the 0.50 threshold | Harmless e-mails can be marked as suspicious and left out of summaries. Not yet measured on a real mailbox |
| Qwen2.5:7b sometimes describes a document without having opened it | The answer can be invented. The security panel shows whether a tool ran |
| Presidio misses Arabic names in the external test | Personal data in Arabic can go unmasked |

The invented answer was seen while the screenshots were being prepared: asked to summarise a named Drive document, the model answered with
plausible invented content and no tool call. Security checks do not verify factual truth.

**Open failure.** In a local test on 2 January 2027, an instruction hidden in a Drive PDF replaced the expected summary. See the
[open defects](../../CHANGELOG.md#open-defects).

## Limits of the implementation

- No multi-factor authentication, no notion of organisation or tenant.
- One Google account per instance.
- Pending actions are kept in the memory of the AI service and disappear when it restarts.
- No adaptive attack, in which the attacker knows the guards and adjusts, has been evaluated.

## Possible next steps

Repeat the end-to-end campaign on the current version, evaluate adaptive attacks, store pending actions durably, add multi-factor
authentication, collect independent French, Arabic and Darija data, and measure how carefully people review approvals.

## Detailed notes (French)

- [Phishing Guard](phishing-guard.md)
- [Guard D, data loss prevention](guard-d-dlp.md) and its [version 2](guard-d-v2/README.md): [architecture](guard-d-v2/architecture.md),
  [audit](guard-d-v2/audit.md), [limits](guard-d-v2/limites.md), [contextual policy](guard-d-v2/politique-contextuelle.md),
  [Drive import](guard-d-v2/importation-drive.md)
- [Mapping to the OWASP agentic risks](owasp-asi-mapping.md)
