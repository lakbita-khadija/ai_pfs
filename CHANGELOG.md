# Changelog

Dates are those of the commits. No version has been published yet.

## Unreleased, proposed as 1.0.0

### Added

- Independent human approval: the requester can never approve their own action. Dedicated space for approvers
- Intent verification in Guard C, with the user's request read by the local model and compared by deterministic code
- Dedicated classifier for indirect injection in Guard B
- Phishing Guard V4, a hybrid of transformer, linear SVM and technical signals
- Smart Inbox, Gmail protection, PDF attachment reading, secure Drive documents, Smart Agenda with conflict detection
- Explicit message when a document is fully withheld
- Explanation of each security decision, redesigned interface
- Frozen evidence of the experiments and documentation in English

### Changed

- Guards A, B, C and D corrected after the supervisor's review, with measurements before and after
- Documentation reorganised by subject, internal work notes removed
- Environment template rewritten, Ollama reachable from containers on Linux

### Fixed

- The Smart Inbox no longer disappears when the name detector masks one of the application's own field names
- A named e-mail or document is read before it is summarised, or reported as not found
- Flagged messages show the sender's address and a specific reason, and the summary counts messages instead of checks

### Open defects

Seen during local tests on 2 January 2027 with real mail and documents, and not yet fixed on this branch:

- An instruction hidden in a Drive PDF changed the agent's answer (indirect injection not detected)
- "Read this file and give me…" returns a list of files when the name ends in `.docx` or `.xlsx`. Regression introduced by `4ae6373`
- A request to read a document and send its summary is blocked with a generic reason
- Some harmless messages may still be flagged because Guard B also reads the `Authentication-Results` header added by Gmail. See the
  [measurement](docs/evaluation/reports/signalement-emails.md)

### Known limits

- The end-to-end campaign with Qwen2.5:7b was run on commit `188928b`, before intent verification and independent approval
- See the [threat model](docs/security/README.md) for the others
