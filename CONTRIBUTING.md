# Contributing

## Workflow

1. Create a branch from `main`. Changes reach `main` only through a reviewed pull request.
2. Keep one subject per pull request.
3. Describe what changed, why, and how it was checked.

Branches: `feature/...`, `fix/...`, `docs/...`, `test/...`, `chore/...`.

Commits follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): message`, for example
`fix(guard-c): accept a recipient named in the request`.

## Checks to run

| Part | Commands |
| --- | --- |
| AI service | `ruff check .`, `pytest`, `python -m evaluation.run_regression` |
| Frontend | `npm run lint`, `npx tsc -b`, `npm test`, `npm run build` |
| Backend | `mvn verify`, with Docker running |
| Contracts | `python scripts/check_openapi.py` |
| Secrets | `python scripts/scan_secrets.py` |
| Documentation | `python scripts/check_docs_links.py` |

The continuous integration runs on pull requests and on `main`. Never disable a test or a security control to obtain a green result.

## Rules specific to this project

- A guard returns a verdict. It never decides. Decisions belong to the engine and to `policy.yaml`.
- A change to the API or to the `Verdict` schema must update `docs/contract` and be reviewed by people from both sides of the contract.
- A change to a threshold, a model or a rule must come with a measurement, its dataset and its limits.
- Do not add a figure that was not measured, and name the commit on which it was obtained.
- Use fictional data: `example.com`, `.test` and `.example` domains. Never commit a real e-mail, token or capture of a personal account.
- Check the licence of a dataset before adding it.
- State the use of an AI assistant in the commit or the pull request.
