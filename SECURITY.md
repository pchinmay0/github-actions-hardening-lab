# Security Policy

## Supported Versions

This repository is an educational DevSecOps security lab. Security fixes and workflow hardening updates are applied to the `main` branch.

| Version / Branch | Supported          |
| ---------------- | ------------------ |
| `main`           | :white_check_mark: |
| Older commits    | :x:                |

## Deliberately Vulnerable Baseline

Please note that [`.github/workflows/insecure-ci.yml`](.github/workflows/insecure-ci.yml) is **intentionally vulnerable** for demonstration and static-analysis benchmarking with `zizmor` and OpenSSF Scorecard. Do not report findings that exist solely inside `insecure-ci.yml` as unintended vulnerabilities.

## Reporting a Vulnerability

If you discover an unintended security issue in the application code (`app/`), hardened workflows (`hardened-ci.yml`, `security-audit.yml`), or repository configuration:

1. **Do not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** ("Security" tab → "Advisories" → "Report a vulnerability") if enabled on the repository, or contact the maintainer directly via the email listed on their GitHub profile.
3. Include:
   - A clear description of the vulnerability and affected file(s)
   - Steps to reproduce or a minimal proof of concept
   - Suggested remediation, if available

## Response Timeline

- **Initial acknowledgment:** Within 48 hours
- **Triage and severity assessment:** Within 5 business days
- **Fix and disclosure:** Coordinated with the reporter once a patch is verified
