"""
HTML Report Writer

Self-contained HTML report with inline CSS/JS for filtering, sorting, and inspecting findings.
"""

from __future__ import annotations

import html as html_lib
import json
from pathlib import Path

from vulcan.models import FindingBucket, PriorityTier, Report
from vulcan.util.logging import get_logger

logger = get_logger(__name__)

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VULCAN Security Analysis Report</title>
    <style>
        :root {
            --bg: #0b1020;
            --surface: #11182c;
            --surface-2: #172038;
            --border: #25314d;
            --text: #e6edf7;
            --muted: #93a4c3;
            --accent: #38bdf8;
            --p1: #ef4444;
            --p2: #f97316;
            --p3: #eab308;
            --p4: #22c55e;
            --safe: #10b981;
            --ambiguous: #a855f7;
            --danger: #f43f5e;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Inter, sans-serif;
            line-height: 1.55;
            color: var(--text);
            background: radial-gradient(circle at top right, #172554 0%, var(--bg) 45%);
            min-height: 100vh;
            padding: 24px;
        }
        .container { max-width: 1360px; margin: 0 auto; }
        .header {
            background: linear-gradient(135deg, #16223f 0%, #0f172a 100%);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 24px 28px;
            margin-bottom: 20px;
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            gap: 20px;
            flex-wrap: wrap;
        }
        .brand h1 { font-size: 1.65rem; font-weight: 700; letter-spacing: -0.02em; color: #fff; }
        .brand p { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
        .gate-pill {
            padding: 6px 14px;
            border-radius: 999px;
            font-size: 0.8rem;
            font-weight: 700;
            letter-spacing: 0.04em;
            text-transform: uppercase;
        }
        .gate-pass { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
        .gate-fail { background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
        .meta {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 12px;
            margin-bottom: 20px;
        }
        .meta-item {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 12px 14px;
        }
        .meta-label { font-size: 0.72rem; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
        .meta-value { color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; margin-top: 4px; word-break: break-all; }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
            gap: 12px;
            margin-bottom: 20px;
        }
        .stat-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-top: 3px solid var(--accent);
            border-radius: 10px;
            padding: 14px 16px;
        }
        .stat-value { font-size: 1.65rem; font-weight: 700; color: #fff; line-height: 1.2; }
        .stat-label { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-top: 4px; }
        .stat-card.p1 { border-top-color: var(--p1); }
        .stat-card.p1 .stat-value { color: #fca5a5; }
        .stat-card.p2 { border-top-color: var(--p2); }
        .stat-card.p2 .stat-value { color: #fdba74; }
        .stat-card.p3 { border-top-color: var(--p3); }
        .stat-card.p3 .stat-value { color: #fde047; }
        .stat-card.p4 { border-top-color: var(--p4); }
        .stat-card.p4 .stat-value { color: #86efac; }
        .stat-card.safe { border-top-color: var(--safe); }
        .stat-card.safe .stat-value { color: #6ee7b7; }
        .stat-card.ambiguous { border-top-color: var(--ambiguous); }
        .stat-card.ambiguous .stat-value { color: #d8b4fe; }
        .panel {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 18px 20px;
            margin-bottom: 20px;
        }
        .panel-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            flex-wrap: wrap;
            margin-bottom: 14px;
        }
        .panel-header h2 { font-size: 1.1rem; font-weight: 600; color: #fff; }
        .count-pill { font-size: 0.8rem; color: var(--muted); }
        .filters {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
            gap: 12px;
            align-items: end;
        }
        .filter-group { display: flex; flex-direction: column; gap: 5px; }
        .filter-group label { font-size: 0.72rem; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
        select, input {
            background: var(--surface-2);
            color: var(--text);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 8px 10px;
            font-size: 0.85rem;
            outline: none;
        }
        select:focus, input:focus { border-color: var(--accent); }
        .btn {
            background: var(--surface-2);
            color: var(--text);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 8px 12px;
            font-size: 0.82rem;
            font-weight: 600;
            cursor: pointer;
        }
        .btn:hover { border-color: var(--accent); color: #fff; }
        .findings-table { overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
        th, td { padding: 11px 12px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: middle; }
        th {
            background: var(--surface-2);
            font-size: 0.75rem;
            font-weight: 600;
            color: var(--muted);
            text-transform: uppercase;
            letter-spacing: 0.04em;
            position: sticky;
            top: 0;
        }
        tbody tr.finding-row:hover { background: rgba(56, 189, 248, 0.06); }
        .badge {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 999px;
            font-size: 0.72rem;
            font-weight: 600;
            white-space: nowrap;
        }
        .badge-p1 { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.4); }
        .badge-p2 { background: rgba(249, 115, 22, 0.18); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.4); }
        .badge-p3 { background: rgba(234, 179, 8, 0.18); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.4); }
        .badge-p4 { background: rgba(34, 197, 94, 0.18); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4); }
        .badge-danger { background: rgba(244, 63, 94, 0.18); color: #fda4af; }
        .badge-safe { background: rgba(16, 185, 129, 0.18); color: #6ee7b7; }
        .badge-ambiguous { background: rgba(168, 85, 247, 0.18); color: #d8b4fe; }
        .badge-not-analyzed { background: rgba(148, 163, 184, 0.18); color: #cbd5e1; }
        .badge-secret { background: rgba(239, 68, 68, 0.18); color: #fca5a5; }
        .badge-dependency { background: rgba(56, 189, 248, 0.16); color: #7dd3fc; }
        .badge-code { background: rgba(245, 158, 11, 0.18); color: #fcd34d; }
        .badge-other { background: rgba(148, 163, 184, 0.18); color: #cbd5e1; }
        .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; color: var(--muted); }
        .expander {
            background: var(--surface-2);
            color: var(--accent);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 4px 10px;
            font-size: 0.78rem;
            cursor: pointer;
        }
        .expander:hover { border-color: var(--accent); }
        tr.details { display: none; background: #0d1426; }
        tr.details.open { display: table-row; }
        .details-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 14px;
            padding: 12px 6px;
        }
        .detail-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 12px 14px;
        }
        .detail-card h4 { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--accent); margin-bottom: 8px; }
        .detail-row { display: flex; justify-content: space-between; gap: 10px; padding: 3px 0; font-size: 0.8rem; border-bottom: 1px dashed rgba(148, 163, 184, 0.12); }
        .detail-row:last-child { border-bottom: none; }
        .detail-label { color: var(--muted); flex-shrink: 0; }
        .detail-value { color: var(--text); text-align: right; word-break: break-word; }
        .prose { font-size: 0.82rem; color: var(--text); margin-top: 6px; white-space: pre-wrap; }
        .code-slice {
            background: #070b14;
            color: #cbd5e1;
            border: 1px solid var(--border);
            padding: 10px;
            border-radius: 6px;
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 0.74rem;
            overflow-x: auto;
            white-space: pre-wrap;
            margin-top: 8px;
        }
        .warnings {
            background: rgba(239, 68, 68, 0.1);
            border: 1px solid rgba(239, 68, 68, 0.35);
            padding: 14px 16px;
            border-radius: 10px;
            margin-bottom: 20px;
        }
        .warnings-title { font-weight: 700; color: #fca5a5; margin-bottom: 6px; font-size: 0.9rem; }
        .warning-item { color: #fecaca; font-size: 0.83rem; margin: 3px 0; }
        .footer { text-align: center; margin-top: 28px; color: var(--muted); font-size: 0.8rem; }
        @media (max-width: 768px) {
            body { padding: 12px; }
            th, td { padding: 8px; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="brand">
                <h1>VULCAN Security Analysis Report</h1>
                <p>Unified Trivy SCA + SonarCloud SAST + Joern CPG + LLM Triage</p>
            </div>
            <div class="gate-pill {{GATE_CLASS}}">{{GATE_LABEL}}</div>
        </div>

        {{WARNINGS}}

        <div class="meta">
            <div class="meta-item"><div class="meta-label">Version</div><div class="meta-value">{{VULCAN_VERSION}}</div></div>
            <div class="meta-item"><div class="meta-label">Timestamp</div><div class="meta-value">{{TIMESTAMP}}</div></div>
            <div class="meta-item"><div class="meta-label">Repository</div><div class="meta-value">{{REPO_PATH}}</div></div>
            <div class="meta-item"><div class="meta-label">Commit</div><div class="meta-value">{{COMMIT}}</div></div>
            <div class="meta-item"><div class="meta-label">Branch</div><div class="meta-value">{{BRANCH}}</div></div>
        </div>

        <div class="summary-grid">
            <div class="stat-card"><div class="stat-value">{{TOTAL_FINDINGS}}</div><div class="stat-label">Total Findings</div></div>
            <div class="stat-card p1"><div class="stat-value">{{P1_COUNT}}</div><div class="stat-label">P1 Critical</div></div>
            <div class="stat-card p2"><div class="stat-value">{{P2_COUNT}}</div><div class="stat-label">P2 High</div></div>
            <div class="stat-card p3"><div class="stat-value">{{P3_COUNT}}</div><div class="stat-label">P3 Medium</div></div>
            <div class="stat-card p4"><div class="stat-value">{{P4_COUNT}}</div><div class="stat-label">P4 Low</div></div>
            <div class="stat-card safe"><div class="stat-value">{{SAFE_COUNT}}</div><div class="stat-label">Conclusive Safe</div></div>
            <div class="stat-card ambiguous"><div class="stat-value">{{AMBIGUOUS_COUNT}}</div><div class="stat-label">Ambiguous</div></div>
            <div class="stat-card"><div class="stat-value">{{NOISE_REDUCTION}}%</div><div class="stat-label">Noise Reduction</div></div>
            <div class="stat-card"><div class="stat-value">{{LLM_CALLS}}</div><div class="stat-label">LLM Assessed</div></div>
            <div class="stat-card"><div class="stat-value">{{LLM_RATIO}}%</div><div class="stat-label">LLM Call Ratio</div></div>
        </div>

        <div class="panel">
            <div class="panel-header">
                <h2>Filters</h2>
                <button class="btn" type="button" onclick="resetFilters()">Reset Filters</button>
            </div>
            <div class="filters">
                <div class="filter-group">
                    <label>Tier</label>
                    <select id="tierFilter" onchange="applyFilters()">
                        <option value="">All Tiers</option>
                        <option value="P1">P1</option>
                        <option value="P2">P2</option>
                        <option value="P3">P3</option>
                        <option value="P4">P4</option>
                    </select>
                </div>
                <div class="filter-group">
                    <label>Source</label>
                    <select id="sourceFilter" onchange="applyFilters()">
                        <option value="">All Sources</option>
                        <option value="trivy">Trivy</option>
                        <option value="sonarcloud">SonarCloud</option>
                    </select>
                </div>
                <div class="filter-group">
                    <label>Bucket</label>
                    <select id="bucketFilter" onchange="applyFilters()">
                        <option value="">All Buckets</option>
                        <option value="conclusive_danger">Conclusive Danger</option>
                        <option value="ambiguous">Ambiguous</option>
                        <option value="conclusive_safe">Conclusive Safe</option>
                        <option value="not_analyzed">Not Analyzed</option>
                    </select>
                </div>
                <div class="filter-group">
                    <label>Category</label>
                    <select id="categoryFilter" onchange="applyFilters()">
                        <option value="">All Categories</option>
                        <option value="code">Code</option>
                        <option value="dependency">Dependency</option>
                        <option value="secret">Secret</option>
                        <option value="other">Other</option>
                    </select>
                </div>
                <div class="filter-group">
                    <label>Search</label>
                    <input type="text" id="searchFilter" placeholder="CVE, rule, file, title..." oninput="applyFilters()">
                </div>
            </div>
        </div>

        <div class="panel">
            <div class="panel-header">
                <h2>Findings</h2>
                <span class="count-pill" id="visibleCount">Showing {{TOTAL_FINDINGS}} of {{TOTAL_FINDINGS}}</span>
            </div>
            <div class="findings-table">
                <table id="findingsTable">
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>Tier</th>
                            <th>Title</th>
                            <th>Source</th>
                            <th>Category</th>
                            <th>Severity</th>
                            <th>Score</th>
                            <th>Bucket</th>
                            <th>Location</th>
                            <th>Details</th>
                        </tr>
                    </thead>
                    <tbody id="findingsBody"></tbody>
                </table>
            </div>
        </div>

        <div class="footer">Generated by VULCAN v{{VULCAN_VERSION}} &bull; {{TIMESTAMP}}</div>
    </div>

    <script>
        const findingsData = {{FINDINGS_JSON}};

        function escapeHtml(text) {
            if (text === null || text === undefined || text === '') return '-';
            return String(text)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#039;');
        }

        function bucketClass(b) {
            return {
                conclusive_danger: 'badge-danger',
                conclusive_safe: 'badge-safe',
                ambiguous: 'badge-ambiguous',
                not_analyzed: 'badge-not-analyzed'
            }[b] || 'badge-not-analyzed';
        }

        function renderTable() {
            const tbody = document.getElementById('findingsBody');
            tbody.innerHTML = '';

            findingsData.forEach((f, index) => {
                const tierBadge = f.tier
                    ? `<span class="badge badge-${f.tier.toLowerCase()}">${escapeHtml(f.tier)}</span>`
                    : '-';
                const catBadge = `<span class="badge badge-${escapeHtml(f.category)}">${escapeHtml(f.category)}</span>`;
                const bBadge = `<span class="badge ${bucketClass(f.bucket)}">${escapeHtml(f.bucket)}</span>`;
                const loc = f.file
                    ? `${escapeHtml(f.file)}${f.line_start ? ':' + f.line_start : ''}`
                    : (f.package ? `${escapeHtml(f.package.name)}@${escapeHtml(f.package.version)}` : '-');

                const row = document.createElement('tr');
                row.className = 'finding-row';
                row.dataset.index = String(index);
                row.innerHTML = `
                    <td>${index + 1}</td>
                    <td>${tierBadge}</td>
                    <td><strong>${escapeHtml(f.title)}</strong></td>
                    <td>${escapeHtml(f.source_tool)}</td>
                    <td>${catBadge}</td>
                    <td>${f.severity}/5 <span class="mono">(${escapeHtml(f.raw_severity)})</span></td>
                    <td><strong>${f.score !== null && f.score !== undefined ? Number(f.score).toFixed(1) : '-'}</strong></td>
                    <td>${bBadge}</td>
                    <td class="mono">${loc}</td>
                    <td><button class="expander" type="button" onclick="toggleDetails(this)">Inspect</button></td>
                `;

                const detailsRow = document.createElement('tr');
                detailsRow.className = 'details';
                detailsRow.innerHTML = `<td colspan="10">${renderDetails(f)}</td>`;

                tbody.appendChild(row);
                tbody.appendChild(detailsRow);
            });
        }

        function renderDetails(f) {
            const cves = (f.cve_ids && f.cve_ids.length) ? f.cve_ids.join(', ') : '-';
            const cwes = (f.cwe_ids && f.cwe_ids.length) ? f.cwe_ids.join(', ') : '-';
            const epss = (f.epss !== null && f.epss !== undefined) ? (Number(f.epss) * 100).toFixed(2) + '%' : '-';
            const pkg = f.package ? `${f.package.name}@${f.package.version}${f.package.fixed_version ? ' (fix: ' + f.package.fixed_version + ')' : ''}` : '-';
            const statuses = (f.analysis_status && f.analysis_status.length) ? f.analysis_status.join(', ') : '-';

            const reachHtml = f.reachability ? `
                <div class="detail-card">
                    <h4>Joern Reachability</h4>
                    <div class="detail-row"><span class="detail-label">Status</span><span class="detail-value">${escapeHtml(f.reachability.status)}</span></div>
                    <div class="detail-row"><span class="detail-label">Notes</span><span class="detail-value">${escapeHtml(f.reachability.notes)}</span></div>
                    ${f.reachability.call_path?.length ? `<div class="code-slice">${escapeHtml(f.reachability.call_path.join('\\n'))}</div>` : ''}
                </div>` : '';

            const taintHtml = f.taint ? `
                <div class="detail-card">
                    <h4>Joern Taint Analysis</h4>
                    <div class="detail-row"><span class="detail-label">Status</span><span class="detail-value">${escapeHtml(f.taint.status)}</span></div>
                    <div class="detail-row"><span class="detail-label">Source</span><span class="detail-value">${escapeHtml(f.taint.source)}</span></div>
                    <div class="detail-row"><span class="detail-label">Sink</span><span class="detail-value">${escapeHtml(f.taint.sink)}</span></div>
                    <div class="detail-row"><span class="detail-label">Sanitizers</span><span class="detail-value">${escapeHtml(f.taint.sanitizers_found?.join(', '))}</span></div>
                    ${f.taint.path?.length ? `<div class="code-slice">${escapeHtml(f.taint.path.map(p => p.file + ':' + p.line + ' ' + p.code).join('\\n'))}</div>` : ''}
                </div>` : '';

            const llmHtml = f.llm ? `
                <div class="detail-card">
                    <h4>LLM Triage</h4>
                    <div class="detail-row"><span class="detail-label">Verdict</span><span class="detail-value">${escapeHtml(f.llm.verdict)} (${f.llm.confidence}%)</span></div>
                    <div class="detail-row"><span class="detail-label">Exploitability / Impact</span><span class="detail-value">${escapeHtml(f.llm.exploitability)} / ${escapeHtml(f.llm.impact)}</span></div>
                    <div class="prose"><strong>Rationale:</strong> ${escapeHtml(f.llm.rationale)}</div>
                    ${f.llm.suggested_fix ? `<div class="prose"><strong>Suggested Fix:</strong> ${escapeHtml(f.llm.suggested_fix)}</div>` : ''}
                </div>` : '';

            return `
                <div class="details-grid">
                    <div class="detail-card">
                        <h4>Metadata</h4>
                        <div class="detail-row"><span class="detail-label">ID</span><span class="detail-value mono">${escapeHtml(f.id)}</span></div>
                        <div class="detail-row"><span class="detail-label">Rule</span><span class="detail-value mono">${escapeHtml(f.rule_id)}</span></div>
                        <div class="detail-row"><span class="detail-label">CVEs</span><span class="detail-value">${escapeHtml(cves)}</span></div>
                        <div class="detail-row"><span class="detail-label">CWEs</span><span class="detail-value">${escapeHtml(cwes)}</span></div>
                        <div class="detail-row"><span class="detail-label">Package</span><span class="detail-value">${escapeHtml(pkg)}</span></div>
                        <div class="detail-row"><span class="detail-label">EPSS</span><span class="detail-value">${epss}</span></div>
                        <div class="detail-row"><span class="detail-label">Confidence</span><span class="detail-value">${f.confidence !== null && f.confidence !== undefined ? f.confidence + '%' : '-'}</span></div>
                        <div class="detail-row"><span class="detail-label">Status</span><span class="detail-value mono">${escapeHtml(statuses)}</span></div>
                    </div>
                    ${reachHtml}
                    ${taintHtml}
                    ${llmHtml}
                </div>`;
        }

        function toggleDetails(button) {
            const detailsRow = button.closest('tr').nextElementSibling;
            const isOpen = detailsRow.classList.toggle('open');
            button.textContent = isOpen ? 'Hide' : 'Inspect';
        }

        function applyFilters() {
            const tierFilter = document.getElementById('tierFilter').value;
            const sourceFilter = document.getElementById('sourceFilter').value;
            const bucketFilter = document.getElementById('bucketFilter').value;
            const categoryFilter = document.getElementById('categoryFilter').value;
            const searchFilter = document.getElementById('searchFilter').value.toLowerCase();

            const rows = document.querySelectorAll('#findingsBody tr.finding-row');
            let visible = 0;

            rows.forEach((row) => {
                const finding = findingsData[Number(row.dataset.index)];
                if (!finding) return;

                let show = true;
                if (tierFilter && finding.tier !== tierFilter) show = false;
                if (sourceFilter && finding.source_tool !== sourceFilter) show = false;
                if (bucketFilter && finding.bucket !== bucketFilter) show = false;
                if (categoryFilter && finding.category !== categoryFilter) show = false;
                if (searchFilter) {
                    const haystack = [
                        finding.title,
                        finding.id,
                        finding.rule_id || '',
                        finding.file || '',
                        finding.category,
                        ...(finding.cve_ids || []),
                        finding.package ? finding.package.name : ''
                    ].join(' ').toLowerCase();
                    if (!haystack.includes(searchFilter)) show = false;
                }

                const detailsRow = row.nextElementSibling;
                if (show) {
                    row.style.display = '';
                    detailsRow.style.display = '';
                    visible += 1;
                } else {
                    row.style.display = 'none';
                    detailsRow.classList.remove('open');
                    detailsRow.style.display = 'none';
                    const btn = row.querySelector('.expander');
                    if (btn) btn.textContent = 'Inspect';
                }
            });

            document.getElementById('visibleCount').textContent = `Showing ${visible} of ${findingsData.length}`;
        }

        function resetFilters() {
            document.getElementById('tierFilter').value = '';
            document.getElementById('sourceFilter').value = '';
            document.getElementById('bucketFilter').value = '';
            document.getElementById('categoryFilter').value = '';
            document.getElementById('searchFilter').value = '';
            applyFilters();
        }

        document.addEventListener('DOMContentLoaded', renderTable);
    </script>
</body>
</html>"""


def write_html_report(report: Report, output_path: Path) -> None:
    """
    Write self-contained HTML report.

    Args:
        report: Report object to write
        output_path: Path to write HTML file
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)

    s = report.summary
    meta = report.meta

    tier_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    sorted_findings = sorted(
        report.findings,
        key=lambda f: (
            tier_order.get(f.tier.value, 4) if f.tier else 4,
            -f.score if f.score else 0,
        ),
    )

    findings_json = []
    for f in sorted_findings:
        findings_json.append({
            "id": f.id,
            "title": f.title,
            "source_tool": f.source_tool.value,
            "category": f.category.value,
            "severity": f.severity,
            "raw_severity": f.raw_severity,
            "score": f.score,
            "tier": f.tier.value if f.tier else None,
            "bucket": f.bucket.value,
            "file": f.file,
            "line_start": f.line_start,
            "line_end": f.line_end,
            "rule_id": f.rule_id,
            "cve_ids": f.cve_ids,
            "cwe_ids": f.cwe_ids,
            "epss": f.epss,
            "package": {
                "name": f.package.name,
                "version": f.package.version,
                "fixed_version": f.package.fixed_version,
            } if f.package else None,
            "confidence": f.confidence,
            "explanation": f.explanation,
            "fix_hint": f.fix_hint,
            "llm": {
                "verdict": f.llm.verdict.value,
                "confidence": f.llm.confidence,
                "exploitability": f.llm.exploitability.value,
                "impact": f.llm.impact.value,
                "rationale": f.llm.rationale,
                "suggested_fix": f.llm.suggested_fix,
            } if f.llm else None,
            "reachability": {
                "status": f.reachability.status.value,
                "call_path": f.reachability.call_path,
                "notes": f.reachability.notes,
            } if f.reachability else None,
            "taint": {
                "status": f.taint.status.value,
                "source": f.taint.source,
                "sink": f.taint.sink,
                "sanitizers_found": f.taint.sanitizers_found,
                "path": [{"file": p.file, "line": p.line, "code": p.code} for p in f.taint.path] if f.taint.path else [],
            } if f.taint else None,
            "analysis_status": f.analysis_status,
        })

    findings_json_str = json.dumps(findings_json).replace("</", "<\\/")

    warnings_html = ""
    if report.warnings:
        items = "".join(f'<div class="warning-item">{html_lib.escape(w)}</div>' for w in report.warnings)
        warnings_html = f'<div class="warnings"><div class="warnings-title">Warnings</div>{items}</div>'

    if report.gate:
        gate_class = "gate-pass" if report.gate.passed else "gate-fail"
        gate_label = f"Gate: {'PASSED' if report.gate.passed else 'FAILED'} ({report.gate.fail_on.value})"
    else:
        gate_class = "gate-pass"
        gate_label = "Scan Complete"

    html = HTML_TEMPLATE
    replacements = {
        "{{VULCAN_VERSION}}": html_lib.escape(meta.vulcan_version),
        "{{TIMESTAMP}}": html_lib.escape(meta.timestamp.isoformat()),
        "{{REPO_PATH}}": html_lib.escape(meta.repo_path or "-"),
        "{{COMMIT}}": html_lib.escape(meta.commit or "-"),
        "{{BRANCH}}": html_lib.escape(meta.branch or "-"),
        "{{GATE_CLASS}}": gate_class,
        "{{GATE_LABEL}}": html_lib.escape(gate_label),
        "{{TOTAL_FINDINGS}}": str(s.total_findings),
        "{{P1_COUNT}}": str(s.by_tier.get(PriorityTier.P1, 0)),
        "{{P2_COUNT}}": str(s.by_tier.get(PriorityTier.P2, 0)),
        "{{P3_COUNT}}": str(s.by_tier.get(PriorityTier.P3, 0)),
        "{{P4_COUNT}}": str(s.by_tier.get(PriorityTier.P4, 0)),
        "{{SAFE_COUNT}}": str(s.by_bucket.get(FindingBucket.CONCLUSIVE_SAFE, 0)),
        "{{AMBIGUOUS_COUNT}}": str(s.by_bucket.get(FindingBucket.AMBIGUOUS, 0)),
        "{{NOISE_REDUCTION}}": f"{s.noise_reduction_pct:.1f}",
        "{{LLM_CALLS}}": str(s.llm_calls),
        "{{LLM_RATIO}}": f"{s.llm_call_ratio:.1f}",
        "{{FINDINGS_JSON}}": findings_json_str,
        "{{WARNINGS}}": warnings_html,
    }
    for k, v in replacements.items():
        html = html.replace(k, v)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html, encoding="utf-8")
    logger.info(f"HTML report written: {output_path}")
