(() => {
  "use strict";

  const REPO_PATTERN = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/;
  const STORAGE_KEY_HOST = "auditgate_host_repo";
  const POLL_INTERVAL_MS = 10000;

  const RULE_KNOWLEDGE_BASE = {
    "dangerous-triggers": {
      explanation:
        "Workflow uses a privileged trigger such as `pull_request_target` or `issue_comment` while checking out untrusted fork code. Attackers can execute arbitrary code with access to repository secrets and write tokens.",
      remediation:
        "Switch to `pull_request` for building/testing untrusted PRs, or never check out `github.event.pull_request.head.sha` inside a privileged trigger."
    },
    "template-injection": {
      explanation:
        "Untrusted GitHub event context (such as PR title, branch name, or comment body) is interpolated directly inside a `run:` script via `${{ ... }}`, enabling arbitrary shell command injection.",
      remediation:
        "Bind `${{ ... }}` expressions to `env:` variables and reference them in bash using double quotes (`\"$VAR\"`)."
    },
    "excessive-permissions": {
      explanation:
        "Workflow or job grants overly broad `GITHUB_TOKEN` permissions (such as `write-all` or implicit default write scopes), expanding the blast radius if any step is compromised.",
      remediation:
        "Set `permissions: {}` at the workflow top level and grant only the minimum required scopes (e.g. `contents: read`) per job."
    },
    "unpinned-uses": {
      explanation:
        "A third-party action is referenced by a mutable branch or tag (e.g. `@v4`) instead of an immutable 40-character commit SHA.",
      remediation:
        "Pin the action to its full 40-character commit SHA with a version comment (`# v4.2.2`) and automate updates via `.github/dependabot.yml`."
    },
    "artipacker": {
      explanation:
        "Credentials or artifacts are persisted or exposed on disk during workflow execution (for example, `actions/checkout` leaving `GITHUB_TOKEN` in `.git/config`).",
      remediation:
        "Set `persist-credentials: false` on `actions/checkout` unless a subsequent step must push git commits."
    }
  };

  const DEMO_REPORT = {
    repo: "acme-corp/vulnerable-pipeline (Demo)",
    scanned_at: new Date().toISOString(),
    run_id: "demo-1042",
    run_url: "https://github.com",
    grade: "F",
    is_demo: true,
    scorecard: {
      score: 4.2,
      date: "2026-12-01",
      checks: [
        { name: "Dangerous-Workflow", score: 0, reason: "pull_request_target + untrusted checkout detected" },
        { name: "Token-Permissions", score: 0, reason: "Workflow uses permissions: write-all" },
        { name: "Pinned-Dependencies", score: 2, reason: "Actions pinned to mutable @v4/@v5 tags" },
        { name: "Security-Policy", score: 10, reason: "SECURITY.md found" },
        { name: "Dependency-Update-Tool", score: 10, reason: "Dependabot configured" },
        { name: "Code-Review", score: 8, reason: "Pull requests reviewed before merge" }
      ]
    },
    summary: {
      total: 5,
      high: 2,
      medium: 2,
      low: 1,
      informational: 0
    },
    findings: [
      {
        rule: "dangerous-triggers",
        severity: "High",
        file: ".github/workflows/insecure-ci.yml",
        line: 16,
        description: "pull_request_target trigger combined with untrusted PR head checkout."
      },
      {
        rule: "template-injection",
        severity: "High",
        file: ".github/workflows/insecure-ci.yml",
        line: 42,
        description: "Direct interpolation of github.event.pull_request.title in run step."
      },
      {
        rule: "excessive-permissions",
        severity: "Medium",
        file: ".github/workflows/insecure-ci.yml",
        line: 23,
        description: "Workflow requests permissions: write-all."
      },
      {
        rule: "unpinned-uses",
        severity: "Medium",
        file: ".github/workflows/insecure-ci.yml",
        line: 33,
        description: "actions/checkout@v4 is not pinned to a full commit SHA."
      },
      {
        rule: "artipacker",
        severity: "Low",
        file: ".github/workflows/insecure-ci.yml",
        line: 33,
        description: "actions/checkout persists GITHUB_TOKEN credentials in .git/config by default."
      }
    ]
  };

  let state = {
    hostOwner: "",
    hostRepo: "",
    currentReport: null,
    pollTimer: null,
    pollingRepo: null
  };

  const els = {
    hostDisplay: document.getElementById("host-display"),
    repoLink: document.getElementById("repo-link"),
    toggleSettingsBtn: document.getElementById("toggle-settings-btn"),
    settingsDrawer: document.getElementById("settings-drawer"),
    settingsForm: document.getElementById("settings-form"),
    hostOwnerInput: document.getElementById("host-owner-input"),
    hostRepoInput: document.getElementById("host-repo-input"),
    resetHostBtn: document.getElementById("reset-host-btn"),
    auditForm: document.getElementById("audit-form"),
    repoInput: document.getElementById("repo-input"),
    inputFeedback: document.getElementById("input-feedback"),
    demoBtn: document.getElementById("demo-btn"),
    pollingBanner: document.getElementById("polling-banner"),
    pollingRepoName: document.getElementById("polling-repo-name"),
    pollingStatusText: document.getElementById("polling-status-text"),
    pollNowBtn: document.getElementById("poll-now-btn"),
    stopPollBtn: document.getElementById("stop-poll-btn"),
    emptyState: document.getElementById("empty-state"),
    reportContent: document.getElementById("report-content"),
    reportSourceBadge: document.getElementById("report-source-badge"),
    reportTimestamp: document.getElementById("report-timestamp"),
    reportRepoTitle: document.getElementById("report-repo-title"),
    reportRunLink: document.getElementById("report-run-link"),
    reportGrade: document.getElementById("report-grade"),
    copyMdBtn: document.getElementById("copy-md-btn"),
    downloadJsonBtn: document.getElementById("download-json-btn"),
    metricTotal: document.getElementById("metric-total"),
    metricHigh: document.getElementById("metric-high"),
    metricMedLow: document.getElementById("metric-medlow"),
    metricScorecard: document.getElementById("metric-scorecard"),
    findingsCountPill: document.getElementById("findings-count-pill"),
    findingsList: document.getElementById("findings-list"),
    scorecardSection: document.getElementById("scorecard-section"),
    scorecardDate: document.getElementById("scorecard-date"),
    scorecardChecks: document.getElementById("scorecard-checks"),
    refreshFeedBtn: document.getElementById("refresh-feed-btn"),
    feedStatus: document.getElementById("feed-status"),
    recentAuditsList: document.getElementById("recent-audits-list")
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function normalizeRepoInput(raw) {
    let cleaned = String(raw || "").trim();
    if (!cleaned) return null;
    cleaned = cleaned.replace(/^https?:\/\/github\.com\//i, "");
    cleaned = cleaned.split("?")[0].split("#")[0].replace(/\.git$/i, "");
    const parts = cleaned.split("/").filter(Boolean);
    if (parts.length < 2) return null;
    const candidate = `${parts[0]}/${parts[1]}`;
    return REPO_PATTERN.test(candidate) ? candidate : null;
  }

  function detectHostFromLocation() {
    const hostname = window.location.hostname.toLowerCase();
    const pathParts = window.location.pathname.split("/").filter(Boolean);
    if (hostname.endsWith(".github.io")) {
      const owner = hostname.replace(/\.github\.io$/, "");
      const repo = pathParts[0] || `${owner}.github.io`;
      return { owner, repo };
    }
    return null;
  }

  function loadHostConfig() {
    const saved = localStorage.getItem(STORAGE_KEY_HOST);
    if (saved) {
      try {
        const parsed = JSON.parse(saved);
        if (parsed.owner && parsed.repo) {
          setHostConfig(parsed.owner, parsed.repo, false);
          return;
        }
      } catch (_) {
        // Ignore malformed localStorage
      }
    }
    const detected = detectHostFromLocation();
    if (detected) {
      setHostConfig(detected.owner, detected.repo, false);
    } else {
      setHostConfig("your-org", "auditgate-CICD", false);
    }
  }

  function setHostConfig(owner, repo, persist = true) {
    state.hostOwner = owner.trim();
    state.hostRepo = repo.trim();
    els.hostOwnerInput.value = state.hostOwner;
    els.hostRepoInput.value = state.hostRepo;
    els.hostDisplay.textContent = `${state.hostOwner}/${state.hostRepo}`;
    els.repoLink.href = `https://github.com/${encodeURIComponent(state.hostOwner)}/${encodeURIComponent(state.hostRepo)}`;
    if (persist) {
      localStorage.setItem(
        STORAGE_KEY_HOST,
        JSON.stringify({ owner: state.hostOwner, repo: state.hostRepo })
      );
    }
  }

  function severityBadgeClass(severity) {
    const sev = String(severity || "").toLowerCase();
    if (sev === "high" || sev === "critical") return "badge-high";
    if (sev === "medium") return "badge-medium";
    return "badge-low";
  }

  function gradeClass(grade) {
    const g = String(grade || "F").toLowerCase();
    if (g === "a") return "grade-a";
    if (g === "b") return "grade-b";
    if (g === "c" || g === "d") return "grade-c";
    return "grade-f";
  }

  function renderReport(report) {
    state.currentReport = report;
    els.emptyState.classList.add("hidden");
    els.reportContent.classList.remove("hidden");

    els.reportSourceBadge.textContent = report.is_demo ? "DEMO REPORT" : "LIVE SCAN";
    els.reportSourceBadge.className = `badge ${report.is_demo ? "badge-info" : "badge-pass"}`;
    els.reportTimestamp.textContent = report.scanned_at
      ? `Scanned ${new Date(report.scanned_at).toLocaleString()}`
      : "";
    els.reportRepoTitle.textContent = report.repo;
    els.reportRunLink.href = report.run_url || els.repoLink.href;

    const grade = report.grade || "C";
    els.reportGrade.textContent = grade;
    els.reportGrade.className = `grade-badge ${gradeClass(grade)}`;

    const summary = report.summary || { total: 0, high: 0, medium: 0, low: 0 };
    els.metricTotal.textContent = String(summary.total ?? 0);
    els.metricHigh.textContent = String(summary.high ?? 0);
    els.metricMedLow.textContent = String((summary.medium ?? 0) + (summary.low ?? 0));

    const scScore = report.scorecard?.score;
    els.metricScorecard.textContent =
      typeof scScore === "number" ? `${scScore.toFixed(1)} / 10` : "N/A";

    const findings = Array.isArray(report.findings) ? report.findings : [];
    els.findingsCountPill.textContent = String(findings.length);
    els.findingsList.innerHTML = "";

    if (findings.length === 0) {
      els.findingsList.innerHTML = `
        <div class="finding-item">
          <div class="finding-body">
            <span class="badge badge-pass">PASS</span>
            <p style="margin-top:0.5rem;">No <code>zizmor</code> workflow security findings detected.</p>
          </div>
        </div>
      `;
    } else {
      findings.forEach((item, idx) => {
        const kb = RULE_KNOWLEDGE_BASE[item.rule] || {};
        const explanation = kb.explanation || item.description || "Security finding reported by zizmor.";
        const remediation = kb.remediation || "Review the flagged workflow step and apply least-privilege & SHA-pinning controls.";
        const loc = item.line ? `${item.file}:${item.line}` : item.file || "unknown";

        const details = document.createElement("details");
        details.className = "finding-item";
        if (idx === 0) details.open = true;
        details.innerHTML = `
          <summary>
            <span class="finding-summary-left">
              <span class="badge ${severityBadgeClass(item.severity)}">${escapeHtml(item.severity)}</span>
              <span class="finding-rule">${escapeHtml(item.rule)}</span>
            </span>
            <span class="finding-location">${escapeHtml(loc)}</span>
          </summary>
          <div class="finding-body">
            <p>${escapeHtml(explanation)}</p>
            <div class="finding-remediation">
              <strong>Remediation:</strong> ${escapeHtml(remediation)}
            </div>
          </div>
        `;
        els.findingsList.appendChild(details);
      });
    }

    const checks = report.scorecard?.checks || [];
    if (checks.length > 0) {
      els.scorecardSection.classList.remove("hidden");
      els.scorecardDate.textContent = report.scorecard.date ? `Updated ${report.scorecard.date}` : "";
      els.scorecardChecks.innerHTML = checks
        .map((c) => {
          const score = typeof c.score === "number" ? `${c.score}/10` : "—";
          const cls = typeof c.score === "number" && c.score >= 7 ? "badge-pass" : c.score >= 4 ? "badge-medium" : "badge-high";
          return `
            <div class="scorecard-check-item" title="${escapeHtml(c.reason || "")}">
              <span>${escapeHtml(c.name)}</span>
              <span class="badge ${cls}">${escapeHtml(score)}</span>
            </div>
          `;
        })
        .join("");
    } else {
      els.scorecardSection.classList.add("hidden");
    }
  }

  function extractAuditJsonFromBody(body) {
    if (!body) return null;
    const match = body.match(/<!--\s*AUDIT_JSON_START\s*-->[\s\S]*?```json\s*([\s\S]*?)```[\s\S]*?<!--\s*AUDIT_JSON_END\s*-->/);
    if (!match || !match[1]) return null;
    try {
      return JSON.parse(match[1]);
    } catch (_) {
      return null;
    }
  }

  async function fetchRecentAudits() {
    if (!state.hostOwner || !state.hostRepo || state.hostOwner === "your-org") {
      els.feedStatus.textContent = "Configure your GitHub host repository above to load live community audits.";
      return;
    }

    els.feedStatus.textContent = "Fetching recent audit-request issues...";
    const apiBase = `https://api.github.com/repos/${encodeURIComponent(state.hostOwner)}/${encodeURIComponent(state.hostRepo)}`;

    try {
      const res = await fetch(`${apiBase}/issues?labels=audit-request&state=all&per_page=10`, {
        headers: { Accept: "application/vnd.github+json" }
      });

      if (res.status === 403 || res.status === 429) {
        els.feedStatus.textContent = "GitHub API rate limit reached (60 req/hr unauthenticated). Use Demo Report or try again later.";
        return;
      }
      if (!res.ok) {
        els.feedStatus.textContent = `Could not load issues from ${state.hostOwner}/${state.hostRepo} (HTTP ${res.status}).`;
        return;
      }

      const issues = await res.json();
      if (!Array.isArray(issues) || issues.length === 0) {
        els.feedStatus.textContent = "No community audits yet. Run the first scan above!";
        els.recentAuditsList.innerHTML = "";
        return;
      }

      els.recentAuditsList.innerHTML = "";
      let loadedCount = 0;

      for (const issue of issues) {
        const repoName = normalizeRepoInput(issue.title.replace(/^\[Audit Request\]\s*/i, "")) || issue.title;
        const li = document.createElement("li");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "recent-item-btn";
        btn.innerHTML = `
          <div>
            <span class="recent-repo">${escapeHtml(repoName)}</span>
            <span class="recent-meta">Issue #${escapeHtml(issue.number)} · ${escapeHtml(issue.comments)} comment(s)</span>
          </div>
          <span class="badge badge-info">View</span>
        `;
        btn.addEventListener("click", () => loadIssueAudit(issue, repoName));
        li.appendChild(btn);
        els.recentAuditsList.appendChild(li);
        loadedCount += 1;

        if (state.pollingRepo && repoName.toLowerCase() === state.pollingRepo.toLowerCase() && issue.comments > 0) {
          const parsed = await fetchCommentReport(issue.comments_url);
          if (parsed) {
            stopPolling();
            renderReport(parsed);
          }
        }
      }

      els.feedStatus.textContent = `Showing ${loadedCount} recent audit request(s).`;
    } catch (err) {
      els.feedStatus.textContent = `Network error fetching GitHub Issues: ${err.message}`;
    }
  }

  async function fetchCommentReport(commentsUrl) {
    try {
      const res = await fetch(commentsUrl, { headers: { Accept: "application/vnd.github+json" } });
      if (!res.ok) return null;
      const comments = await res.json();
      if (!Array.isArray(comments)) return null;
      for (let i = comments.length - 1; i >= 0; i--) {
        const parsed = extractAuditJsonFromBody(comments[i].body);
        if (parsed) return parsed;
      }
    } catch (_) {
      return null;
    }
    return null;
  }

  async function loadIssueAudit(issue, repoName) {
    const parsed = await fetchCommentReport(issue.comments_url);
    if (parsed) {
      renderReport(parsed);
    } else {
      els.feedStatus.textContent = `Audit for ${repoName} (Issue #${issue.number}) is still pending or has no JSON report yet.`;
    }
  }

  function startPolling(targetRepo) {
    stopPolling();
    state.pollingRepo = targetRepo;
    els.pollingRepoName.textContent = targetRepo;
    els.pollingBanner.classList.remove("hidden");
    state.pollTimer = window.setInterval(fetchRecentAudits, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (state.pollTimer) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    state.pollingRepo = null;
    els.pollingBanner.classList.add("hidden");
  }

  function buildMarkdownReport(report) {
    const lines = [
      `# Security Audit Report: \`${report.repo}\``,
      `- **Grade:** ${report.grade}`,
      `- **OpenSSF Scorecard:** ${typeof report.scorecard?.score === "number" ? `${report.scorecard.score.toFixed(1)} / 10` : "N/A"}`,
      `- **Findings:** ${report.summary.total} total (${report.summary.high} High, ${report.summary.medium} Medium, ${report.summary.low} Low)`,
      ""
    ];
    (report.findings || []).forEach((f) => {
      lines.push(`- **[${f.severity}] \`${f.rule}\`** (${f.file}${f.line ? `:${f.line}` : ""}): ${f.description}`);
    });
    return lines.join("\n");
  }

  // Event Listeners
  els.toggleSettingsBtn.addEventListener("click", () => {
    const isHidden = els.settingsDrawer.classList.toggle("hidden");
    els.toggleSettingsBtn.setAttribute("aria-expanded", String(!isHidden));
  });

  els.settingsForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const owner = els.hostOwnerInput.value.trim();
    const repo = els.hostRepoInput.value.trim();
    if (owner && repo) {
      setHostConfig(owner, repo, true);
      els.settingsDrawer.classList.add("hidden");
      fetchRecentAudits();
    }
  });

  els.resetHostBtn.addEventListener("click", () => {
    localStorage.removeItem(STORAGE_KEY_HOST);
    loadHostConfig();
    fetchRecentAudits();
  });

  els.repoInput.addEventListener("input", () => {
    const raw = els.repoInput.value.trim();
    if (!raw) {
      els.inputFeedback.textContent = "Enter a public repository such as pallets/flask or paste its full GitHub URL.";
      els.inputFeedback.className = "input-feedback";
      return;
    }
    const normalized = normalizeRepoInput(raw);
    if (normalized) {
      els.inputFeedback.innerHTML = `Valid target: <code>${escapeHtml(normalized)}</code>`;
      els.inputFeedback.className = "input-feedback valid";
    } else {
      els.inputFeedback.textContent = "Please enter a valid GitHub repository in owner/repo format or a https://github.com/owner/repo URL.";
      els.inputFeedback.className = "input-feedback invalid";
    }
  });

  els.auditForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const normalized = normalizeRepoInput(els.repoInput.value);
    if (!normalized) {
      els.inputFeedback.textContent = "Invalid repository format. Expected owner/repo or https://github.com/owner/repo.";
      els.inputFeedback.className = "input-feedback invalid";
      els.repoInput.focus();
      return;
    }

    const issueTitle = encodeURIComponent(`[Audit Request] ${normalized}`);
    const targetParam = encodeURIComponent(normalized);
    const issueUrl = `https://github.com/${encodeURIComponent(state.hostOwner)}/${encodeURIComponent(state.hostRepo)}/issues/new?template=audit-request.yml&title=${issueTitle}&target_repo=${targetParam}`;

    window.open(issueUrl, "_blank", "noopener,noreferrer");
    startPolling(normalized);
  });

  els.demoBtn.addEventListener("click", () => {
    stopPolling();
    renderReport(DEMO_REPORT);
  });

  els.pollNowBtn.addEventListener("click", fetchRecentAudits);
  els.stopPollBtn.addEventListener("click", stopPolling);
  els.refreshFeedBtn.addEventListener("click", fetchRecentAudits);

  els.copyMdBtn.addEventListener("click", async () => {
    if (!state.currentReport) return;
    try {
      await navigator.clipboard.writeText(buildMarkdownReport(state.currentReport));
      els.copyMdBtn.textContent = "Copied!";
      setTimeout(() => {
        els.copyMdBtn.textContent = "Copy Markdown Report";
      }, 1800);
    } catch (_) {
      els.copyMdBtn.textContent = "Clipboard Unavailable";
    }
  });

  els.downloadJsonBtn.addEventListener("click", () => {
    if (!state.currentReport) return;
    const blob = new Blob([JSON.stringify(state.currentReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${state.currentReport.repo.replace(/[^a-zA-Z0-9_.-]/g, "_")}-audit.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  // Init
  loadHostConfig();
  fetchRecentAudits();
})();
