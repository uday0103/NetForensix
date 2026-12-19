# Security Policy

## Supported versions

Security fixes are currently provided for the latest version on the default branch. There are no separately maintained release branches at this time.

## Reporting a vulnerability

Please do not report exploitable vulnerabilities in a public issue, discussion, or pull request.

Use GitHub's **Report a vulnerability** feature in the repository's Security tab when private vulnerability reporting is available. If that feature is unavailable, contact the maintainer using security contact information published on the maintainer's GitHub profile.

When reporting, include:

- A concise description of the issue and its potential impact.
- Affected commit, version, endpoint, or component.
- Reproduction steps or a minimal proof of concept that does not expose real user data.
- Any suggested mitigation, if known.

Do not attach production PCAP files, credentials, access tokens, or personal data. Use synthetic or sanitized examples.

## Response expectations

The maintainer will acknowledge reports as reasonably practicable, investigate their validity and impact, and coordinate a fix or mitigation where appropriate. No fixed response or remediation SLA is currently offered. Please allow time for investigation before public disclosure.

## Scope and safe testing

Only test systems and data that you own or are explicitly authorized to assess. Do not access, modify, or exfiltrate other users' evidence or data. Avoid actions that degrade service availability or expose sensitive information.

## Security limitations

NetForensix analyzes untrusted network capture files. Findings are heuristic investigation leads, not proof of compromise. Treat uploaded captures and parsed metadata as sensitive evidence and validate findings before operational use.
