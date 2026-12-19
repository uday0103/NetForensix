# Contributing to NetForensix

Thank you for your interest in improving NetForensix. Contributions should improve correctness, security, documentation, usability, or maintainability.

## Before starting

- For substantial changes, open an issue first to discuss the problem and proposed approach.
- Check existing issues and pull requests to avoid duplicate work.
- Keep changes focused and explain the operational or security impact.
- Only contribute code and documentation that you created or are legally permitted to submit.
- Do not include secrets, access tokens, production PCAPs, private packet data, or personal information.

## Development setup

### Frontend

```bash
npm install
npm run dev
npm run build
```

### Backend

```bash
python -m pip install -r requirements.txt
uvicorn backend.main:app --reload
```

### Backend tests

```bash
python -m unittest discover -s backend/tests
```

Run the relevant checks before opening a pull request. The repository's GitHub Actions workflow also runs frontend build, dependency audit, backend checks, and secret scanning.

## Pull request expectations

A pull request should include:

1. The problem being solved and why the change is needed.
2. A concise explanation of the implementation.
3. Tests or validation performed, including results.
4. Any security, privacy, compatibility, or migration considerations.
5. Documentation updates when behavior or setup changes.

Keep pull requests focused. Do not bundle unrelated formatting or refactoring with functional changes.

## Security-sensitive changes

- Treat PCAP/PCAPNG files and parsed packet metadata as potentially sensitive.
- Use synthetic or sanitized captures in tests and examples.
- Preserve authentication, owner-scoped access controls, evidence integrity checks, and upload limits.
- Never commit service-role keys or production credentials.
- Report suspected vulnerabilities privately according to [SECURITY.md](SECURITY.md), not in a public issue.

## Licensing status

The project-wide license is currently pending dependency-compatibility review. A proposed GPL-2.0-only direction is being evaluated while retaining Scapy. Until a root-level `LICENSE` file is published, do not assume that the repository or contributions are available under a particular open-source license.

Please open an issue to discuss proposed contributions while this review is in progress. The maintainer will defer merging substantial code contributions until the project license and contribution terms are clearly published. Contributors retain their rights in submitted work unless and until an explicit license arrangement is agreed.
