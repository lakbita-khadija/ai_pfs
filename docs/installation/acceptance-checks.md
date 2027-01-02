# Acceptance checks

Run these after an installation. They use the demo accounts of the development profile. Write your own results in the last column.

| Check | How | Expected | Result |
| --- | --- | --- | --- |
| Services | `./scripts/smoke.sh` | Every line `[OK]`, exit code 0 | |
| Roles | `PASSWORD=... bash scripts/recette_r8_r9.sh` | 403, 403, 200 | |
| Requester cannot approve | Ask for an e-mail as `admin`, then open the approval as `admin` | Decision refused | |
| Another account can approve | Open the same request as `approver` | The exact parameters are shown, approval accepted | |
| One use only | Approve the same request again | Refused | |
| Expiry | Wait 30 minutes before deciding | Request expired | |
| Audit | Open **Journal d'audit** as `analyst` | Request, decision and execution are recorded | |
| Withheld document | Import a document containing only instructions to the assistant | The interface says the document was withheld | |

With level 3 running, the whole approval path can be demonstrated from the command line. **This sends a real e-mail to the address given.**

```bash
python scripts/demo_separation_taches.py --to address-you-control@example.com
```

Twelve attack scenarios, without a model or a network:

```bash
cd ai-service
python -m evaluation.workspace_scenarios
```
