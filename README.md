# GitHub Actions Hardening Lab (`zizmor` + OpenSSF Scorecard)

A hands-on, **Before vs. After** DevSecOps security lab demonstrating how to audit, exploit-analyze, and remediate insecure GitHub Actions CI/CD pipelines using [**zizmor**](https://docs.zizmor.sh/) and [**OpenSSF Scorecard**](https://securityscorecards.dev/)—designed to run entirely on **GitHub Free Tier** without paid cloud infrastructure.

---

## Architecture & Lab Layout

```text
github-actions-hardening-lab/
├── .github/
│   ├── workflows/
│   │   ├── insecure-ci.yml          # Deliberately vulnerable baseline for audit
│   │   ├── hardened-ci.yml          # Fully remediated, least-privilege workflow
│   │   ├── security-audit.yml       # Automated zizmor + OpenSSF Scorecard pipeline
│   │   ├── repo-scanner.yml         # Self-service external repo zizmor + Scorecard scanner
│   │   └── pages.yml                # Hardened GitHub Pages deployment for docs/
│   ├── ISSUE_TEMPLATE/
│   │   └── audit-request.yml        # Structured Issue Form for audit requests
│   └── dependabot.yml               # Automated SHA-pinned GitHub Actions & pip updates
├── app/
│   ├── app.py                       # SHA-256 artifact manifest CLI utility
│   └── test_app.py                  # Pytest unit test suite
├── docs/
│   ├── index.html                   # Self-Service Audit Portal UI (GitHub Pages)
│   ├── styles.css                   # Dark-mode security dashboard styling
│   ├── app.js                       # Client-side normalization, Issues API & demo mode
│   └── remediation-guide.md         # Deep-dive exploit analysis & remediation guide
├── requirements.txt                 # Minimal CI/test dependencies (pytest, ruff)
├── SECURITY.md                      # Vulnerability disclosure policy (Scorecard check)
└── README.md                        # Portfolio overview & Before/After diffs
```

### How the Pipeline Works

```mermaid
flowchart LR
    A["insecure-ci.yml<br/>(Vulnerable Baseline)"] -->|Scanned by| Z["zizmor Static Audit"]
    B["hardened-ci.yml<br/>(Least-Privilege CI)"] -->|Enforced Zero-Findings| Z
    B -->|Builds & Verifies| C["app/app.py + pytest + ruff"]
    D["Repository & Workflows"] -->|Evaluated by| S["OpenSSF Scorecard"]
    Z -->|SARIF / CI Gate| E["GitHub Actions / Code Scanning"]
    S -->|SARIF Artifact| E
```

---

## Before vs. After: Security Comparison

| Security Control | `insecure-ci.yml` (Before) | `hardened-ci.yml` (After) | Tool Detection |
|---|---|---|---|
| **Trigger Safety** | `pull_request_target` + PR head checkout | `pull_request` + `push` (main) | `zizmor: dangerous-triggers`, Scorecard: `Dangerous-Workflow` |
| **Script Injection** | `${{ github.event.pull_request.title }}` in `run:` | Passed via `env:` and quoted `"$PR_TITLE"` | `zizmor: template-injection`, Scorecard: `Dangerous-Workflow` |
| **Token Permissions** | `permissions: write-all` | Top-level `permissions: {}` + job `contents: read` | `zizmor: excessive-permissions`, Scorecard: `Token-Permissions` |
| **Action Pinning** | Mutable `@v4` / `@v5` tags | Full 40-char commit SHAs + Dependabot | `zizmor: unpinned-uses`, Scorecard: `Pinned-Dependencies` |
| **Git Credentials** | `persist-credentials: true` (default) | `persist-credentials: false` | `zizmor` credential audit |
| **Runner Timeout** | Default (360 minutes) | `timeout-minutes: 10` | CI hardening best practice |

### Key Before / After Diffs

```diff
- on:
-   pull_request_target:
-     branches: [main]
- permissions: write-all
+ on:
+   push:
+     branches: [main]
+   pull_request:
+     branches: [main]
+ permissions: {}

  jobs:
    build:
      runs-on: ubuntu-latest
+     timeout-minutes: 10
+     permissions:
+       contents: read
      steps:
-       - uses: actions/checkout@v4
-         with:
-           ref: ${{ github.event.pull_request.head.sha }}
+       - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
+         with:
+           persist-credentials: false

-       - run: echo "Building PR: ${{ github.event.pull_request.title }}"
+       - env:
+           PR_TITLE: ${{ github.event.pull_request.title }}
+         run: printf 'Building PR: %s\n' "$PR_TITLE"
```

---

## Running the Lab Locally

### 1. Run the Python Application & Tests
```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

ruff check .
python -m pytest -v
```

You can also test the SHA-256 artifact manifest CLI directly:
```bash
python -m app.app generate --base-dir . --output manifest.json app/app.py app/test_app.py
python -m app.app verify --base-dir . manifest.json
```

### 2. Audit Workflows Locally with `zizmor`
```bash
# Install zizmor (macOS/Linux/Windows via pipx, cargo, or brew)
pip install zizmor

# Inspect all vulnerabilities in the baseline workflow
zizmor .github/workflows/insecure-ci.yml

# Verify zero findings on the hardened & audit workflows
zizmor .github/workflows/hardened-ci.yml .github/workflows/security-audit.yml .github/workflows/repo-scanner.yml .github/workflows/pages.yml
```

### 3. Run the Self-Service Audit Portal Locally
```bash
python -m http.server 8000 --directory docs
```
Open `http://localhost:8000` in your browser. Click **Preview Demo Report** immediately or click **Configure Host** in the top bar to point the UI at your own GitHub repository.

---

## Self-Service Audit Portal (GitHub Pages + Actions + Issues API)

External users can audit any public GitHub repository (`owner/repo` or full `https://github.com/owner/repo` URL) directly from the static web portal in `docs/` without any paid backend:

```mermaid
flowchart LR
    U["Visitor in Web Portal<br/>(docs/index.html)"] -->|"1. Opens pre-filled Issue"| I["GitHub Issue<br/>[Audit Request] owner/repo"]
    I -->|"2. Triggers"| W["repo-scanner.yml<br/>(zizmor + Scorecard API)"]
    W -->|"3. Uploads artifacts &<br/>posts AUDIT_JSON comment"| I
    U -->|"4. Polls public Issues API"| I
```

### Enabling GitHub Pages
1. Push this repository to GitHub on the `main` branch.
2. Go to **Settings → Pages**.
3. Under **Build and deployment → Source**, select **GitHub Actions**.
4. [`.github/workflows/pages.yml`](.github/workflows/pages.yml) will automatically deploy `docs/` whenever changes are pushed to `main`.

---

## GitHub Free Tier Compatibility

Every workflow in this repository is designed to run on **GitHub Free Tier**:
- **Public repositories:** Both `zizmor` and `OpenSSF Scorecard` run on standard `ubuntu-latest` runners, upload workflow artifacts, and publish SARIF results to GitHub Code Scanning for free.
- **Private repositories:** `hardened-ci.yml` and `security-audit.yml` still execute `zizmor` gates and upload Scorecard `results.sarif` as a downloadable workflow artifact (`continue-on-error: true` prevents `upload-sarif` from failing when GitHub Advanced Security is not enabled).

---

## Further Reading

- [Detailed Remediation Guide](docs/remediation-guide.md) — Exploit payloads, `zizmor` rule mappings, and OpenSSF Scorecard check breakdowns.
- [Security Policy](SECURITY.md) — Vulnerability disclosure process.
