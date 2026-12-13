"""
HTML Report Writer

Self-contained HTML report with inline CSS/JS for filtering and sorting.
"""

from __future__ import annotations

from pathlib import Path

from vulcan.models import FindingBucket, PriorityTier, Report
from vulcan.util.logging import get_logger

logger = get_logger(__name__)

# Self-contained HTML template with inline CSS and vanilla JS
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VULCAN Security Analysis Report</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1a1a2e; background: #f8f9fa; padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); padding: 30px; }
        h1 { color: #1a1a2e; border-bottom: 2px solid #3b82f6; padding-bottom: 10px; margin-bottom: 20px; }
        h2 { color: #2563eb; margin-top: 30px; margin-bottom: 15px; }
        h3 { color: #374151; margin-top: 20px; margin-bottom: 10px; }
        .meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 30px; padding: 20px; background: #f1f5f9; border-radius: 8px; }
        .meta-item { }
        .meta-label { font-weight: 600; color: #64748b; font-size: 0.875rem; }
        .meta-value { color: #1e293b; font-family: monospace; }
        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin-bottom: 30px; }
        .stat-card { background: #fef3c7; border-radius: 8px; padding: 20px; text-align: center; border-left: 4px solid #f59e0b; }
        .stat-value { font-size: 2rem; font-weight: 700; color: #92400e; }
        .stat-label { font-size: 0.875rem; color: #b45309; text-transform: uppercase; }
        .stat-card.p1 { border-left-color: #ef4444; background: #fef2f2; }
        .stat-card.p1 .stat-value { color: #991b1b; }
        .stat-card.p1 .stat-label { color: #b91c1c; }
        .stat-card.p2 { border-left-color: #f97316; background: #fff7ed; }
        .stat-card.p2 .stat-value { color: #9a3412; }
        .stat-card.p2 .stat-label { color: #c2410c; }
        .stat-card.p3 { border-left-color: #eab308; background: #fefce8; }
        .stat-card.p3 .stat-value { color: #854d0e; }
        .stat-card.p3 .stat-label { color: #a16207; }
        .stat-card.p4 { border-left-color: #22c55e; background: #f0fdf4; }
        .stat-card.p4 .stat-value { color: #166534; }
        .stat-card.p4 .stat-label { color: #15803d; }
        .stat-card.safe { border-left-color: #3b82f6; background: #eff6ff; }
        .stat-card.safe .stat-value { color: #1e40af; }
        .stat-card.safe .stat-label { color: #1d4ed8; }
        .stat-card.ambiguous { border-left-color: #a855f7; background: #faf5ff; }
        .stat-card.ambiguous .stat-value { color: #6b21a8; }
        .stat-card.ambiguous .stat-label { color: #7c3aed; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; font-size: 0.875rem; }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #e2e8f0; }
        th { background: #f8fafc; font-weight: 600; color: #334155; position: sticky; top: 0; }
        tr:hover { background: #f8fafc; }
        .tier-p1 { background: #fef2f2; }
        .tier-p2 { background: #fff7ed; }
        .tier-p3 { background: #fefce8; }
        .tier-p4 { background: #f0fdf4; }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }
        .badge-p1 { background: #fef2f2; color: #991b1b; }
        .badge-p2 { background: #fff7ed; color: #9a3412; }
        .badge-p3 { background: #fefce8; color: #854d0e; }
        .badge-p4 { background: #f0fdf4; color: #166534; }
        .badge-danger { background: #fef2f2; color: #991b1b; }
        .badge-safe { background: #f0fdf4; color: #166534; }
        .badge-ambiguous { background: #faf5ff; color: #6b21a8; }
        .badge-not-analyzed { background: #f1f5f9; color: #475569; }
        .badge-secret { background: #fef2f2; color: #991b1b; }
        .badge-dependency { background: #fff7ed; color: #9a3412; }
        .badge-code { background: #fefce8; color: #854d0e; }
        .badge-other { background: #f1f5f9; color: #475569; }
        .filters { display: flex; gap: 15px; margin: 20px 0; flex-wrap: wrap; }
        .filter-group { display: flex; flex-direction: column; gap: 5px; }
        .filter-group label { font-size: 0.75rem; font-weight: 600; color: #64748b; text-transform: uppercase; }
        select, input { padding: 8px 12px; border: 1px solid #e2e8f0; border-radius: 6px; font-size: 0.875rem; }
        .findings-table { overflow-x: auto; }
        .expander { cursor: pointer; user-select: none; }
        .details { display: none; padding: 15px; background: #f8fafc; border-top: 1px solid #e2e8f0; }
        .details.open { display: block; }
        .detail-row { display: flex; gap: 15px; margin: 8px 0; }
        .detail-label { font-weight: 600; color: #475569; min-width: 150px; }
        .detail-value { color: #1e293b; font-family: monospace; word-break: break-all; }
        .code-slice { background: #1e293b; color: #e2e8f0; padding: 15px; border-radius: 6px; font-family: monospace; font-size: 0.75rem; overflow-x: auto; white-space: pre-wrap; }
        .evidence { background: #fef3c7; padding: 10px; border-radius: 6px; margin: 10px 0; }
        .evidence-title { font-weight: 600; color: #92400e; margin-bottom: 5px; }
        .warnings { background: #fef2f2; border: 1px solid #fecaca; padding: 15px; border-radius: 8px; margin: 20px 0; }
        .warnings-title { font-weight: 600; color: #991b1b; margin-bottom: 10px; }
        .warning-item { color: #991b1b; margin: 5px 0; }
        .footer { text-align: center; margin-top: 40px; padding-top: 20px; border-top: 1px solid #e2e8f0; color: #64748b; font-size: 0.875rem; }
        @media (max-width: 768px) {
            .container { padding: 15px; }
            .meta { grid-template-columns: 1fr; }
            .summary-grid { grid-template-columns: 1fr; }
            table { font-size: 0.75rem; }
            th, td { padding: 8px 10px; }
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>VULCAN Security Analysis Report</h1>
        
        <div class="meta">
            <div class="meta-item">
                <div class="meta-label">VULCAN Version</div>
                <div class="meta-value">{{VULCAN_VERSION}}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Timestamp</div>
                <div class="meta-value">{{TIMESTAMP}}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Repository</div>
                <div class="meta-value">{{REPO_PATH}}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Commit</div>
                <div class="meta-value">{{COMMIT}}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Branch</div>
                <div class="meta-value">{{BRANCH}}</div>
            </div>
        </div>

        <h2>Summary</h2>
        <div class="summary-grid">
            <div class="stat-card">
                <div class="stat-value">{{TOTAL_FINDINGS}}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            <div class="stat-card p1">
                <div class="stat-value">{{P1_COUNT}}</div>
                <div class="stat-label">P1 Findings</div>
            </div>
            <div class="stat-card p2">
                <div class="stat-value">{{P2_COUNT}}</div>
                <div class="stat-label">P2 Findings</div>
            </div>
            <div class="stat-card p3">
                <div class="stat-value">{{P3_COUNT}}</div>
                <div class="stat-label">P3 Findings</div>
            </div>
            <div class="stat-card p4">
                <div class="stat-value">{{P4_COUNT}}</div>
                <div class="stat-label">P4 Findings</div>
            </div>
            <div class="stat-card safe">
                <div class="stat-value">{{SAFE_COUNT}}</div>
                <div class="stat-label">Conclusive Safe</div>
            </div>
            <div class="stat-card ambiguous">
                <div class="stat-value">{{AMBIGUOUS_COUNT}}</div>
                <div class="stat-label">Ambiguous</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{NOISE_REDUCTION}}%</div>
                <div class="stat-label">Noise Reduction</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{LLM_CALLS}}</div>
                <div class="stat-label">LLM Calls</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{LLM_RATIO}}%</div>
                <div class="stat-label">LLM Call Ratio</div>
            </div>
        </div>

        <div class="filters">
            <div class="filter-group">
                <label>Filter by Tier</label>
                <select id="tierFilter" onchange="applyFilters()">
                    <option value="">All Tiers</option>
                    <option value="P1">P1</option>
                    <option value="P2">P2</option>
                    <option value="P3">P3</option>
                    <option value="P4">P4</option>
                </select>
            </div>
            <div class="filter-group">
                <label>Filter by Bucket</label>
                <select id="bucketFilter" onchange="applyFilters()">
                    <option value="">All Buckets</option>
                    <option value="conclusive_danger">Conclusive Danger</option>
                    <option value="conclusive_safe">Conclusive Safe</option>
                    <option value="ambiguous">Ambiguous</option>
                    <option value="not_analyzed">Not Analyzed</option>
                </select>
            </div>
            <div class="filter-group">
                <label>Filter by Category</label>
                <select id="categoryFilter" onchange="applyFilters()">
                    <option value="">All Categories</option>
                    <option value="dependency">Dependency</option>
                    <option value="code">Code</option>
                    <option value="secret">Secret</option>
                    <option value="other">Other</option>
                </select>
            </div>
            <div class="filter-group">
                <label>Search</label>
                <input type="text" id="searchFilter" placeholder="Search findings..." oninput="applyFilters()">
            </div>
        </div>

        <h2>Findings ({{TOTAL_FINDINGS}} total)</h2>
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
                        <th>File</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="findingsBody">
                    {{FINDINGS_ROWS}}
                </tbody>
            </table>
        </div>

        <div id="conclusiveSafeSection" style="display: {{SAFE_DISPLAY}};">
            <h2>Filtered as Conclusive Safe ({{SAFE_COUNT}} findings)</h2>
            <p>The following findings were determined to be safe and filtered from the priority list:</p>
            <ul>
                {{SAFE_FINDINGS_LIST}}
            </ul>
        </div>

        {% if WARNINGS %}
        <div class="warnings">
            <div class="warnings-title">⚠ Warnings</div>
            {% for warning in WARNINGS %}
            <div class="warning-item">{{warning}}</div>
            {% endfor %}
        </div>
        {% endif %}

        <div class="footer">
            Report generated by VULCAN v{{VULCAN_VERSION}} at {{TIMESTAMP}}
        </div>
    </div>

    <script>
        // Findings data embedded as JSON
        const findingsData = {{FINDINGS_JSON}};
        
        // Initialize table
        function renderTable() {
            const tbody = document.getElementById('findingsBody');
            tbody.innerHTML = '';
            
            findingsData.forEach((finding, index) => {
                const row = document.createElement('tr');
                row.className = finding.tier ? 'tier-' + finding.tier.toLowerCase() : '';
                
                const bucketClass = {
                    'conclusive_danger': 'badge-danger',
                    'conclusive_safe': 'badge-safe',
                    'ambiguous': 'badge-ambiguous',
                    'not_analyzed': 'badge-not-analyzed'
                }[finding.bucket] || '';
                
                const categoryClass = {
                    'secret': 'badge-secret',
                    'dependency': 'badge-dependency',
                    'code': 'badge-code',
                    'other': 'badge-other'
                }[finding.category] || '';
                
                const tierClass = finding.tier ? 'badge-' + finding.tier.toLowerCase() : '';
                
                row.innerHTML = `
                    <td>${index + 1}</td>
                    <td><span class="badge ${tierClass}">${finding.tier || '-'}</span></td>
                    <td><strong>${escapeHtml(finding.title)}</strong></td>
                    <td>${escapeHtml(finding.source_tool)}</td>
                    <td><span class="badge ${categoryClass}">${escapeHtml(finding.category)}</span></td>
                    <td>${finding.severity}/5 (${escapeHtml(finding.raw_severity)})</td>
                    <td>${finding.score ? finding.score.toFixed(1) : '-'}</td>
                    <td><span class="badge ${bucketClass}">${escapeHtml(finding.bucket)}</span></td>
                    <td>${escapeHtml(finding.file || '-')}${finding.line_start ? ':' + finding.line_start + (finding.line_end && finding.line_end !== finding.line_start ? '-' + finding.line_end : '') : ''}</td>
                    <td><button class="expander" onclick="toggleDetails(this, ${index})">▼ Details</button></td>
                `;
                
                // Add details row
                const detailsRow = document.createElement('tr');
                detailsRow.className = 'details';
                detailsRow.innerHTML = `
                    <td colspan="10">
                        <div class="detail-row">
                            <span class="detail-label">Finding ID:</span>
                            <span class="detail-value">${escapeHtml(finding.id)}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-label">Rule ID:</span>
                            <span class="detail-value">${escapeHtml(finding.rule_id || '-')}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-label">CVEs:</span>
                            <span class="detail-value">${escapeHtml(finding.cve_ids?.join(', ') || '-')}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-label">CWEs:</span>
                            <span class="detail-value">${escapeHtml(finding.cwe_ids?.join(', ') || '-')}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-label">Score:</span>
                            <span class="detail-value">${finding.score ? finding.score.toFixed(1) + '/100' : '-'}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-label">Confidence:</span>
                            <span class="detail-value">${finding.confidence !== undefined ? finding.confidence + '%' : '-'}</span>
                        </div>
                        ${finding.explanation ? `<div class="detail-row"><span class="detail-label">Explanation:</span><span class="detail-value">${escapeHtml(finding.explanation)}</span></div>` : ''}
                        ${finding.fix_hint ? `<div class="detail-row"><span class="detail-label">Fix Hint:</span><span class="detail-value">${escapeHtml(finding.fix_hint)}</span></div>` : ''}
                        ${finding.llm ? `
                            <div class="detail-row">
                                <span class="detail-label">LLM Verdict:</span>
                                <span class="detail-value">${escapeHtml(finding.llm.verdict)} (confidence: ${finding.llm.confidence}%)</span>
                            </div>
                            <div class="detail-row">
                                <span class="detail-label">LLM Rationale:</span>
                                <span class="detail-value">${escapeHtml(finding.llm.rationale)}</span>
                            </div>
                            <div class="detail-row">
                                <span class="detail-label">LLM Suggested Fix:</span>
                                <span class="detail-value">${escapeHtml(finding.llm.suggested_fix || '-')}</span>
                            </div>
                        ` : ''}
                        ${finding.reachability ? `
                            <div class="evidence">
                                <div class="evidence-title">Reachability: ${escapeHtml(finding.reachability.status)}</div>
                                ${finding.reachability.call_path?.length ? `<div>Call path: ${escapeHtml(finding.reachability.call_path.join(' → '))}</div>` : ''}
                                ${finding.reachability.notes ? `<div>${escapeHtml(finding.reachability.notes)}</div>` : ''}
                            </div>
                        ` : ''}
                        ${finding.taint ? `
                            <div class="evidence">
                                <div class="evidence-title">Taint: ${escapeHtml(finding.taint.status)}</div>
                                ${finding.taint.source ? `<div>Source: ${escapeHtml(finding.taint.source)}</div>` : ''}
                                ${finding.taint.sink ? `<div>Sink: ${escapeHtml(finding.taint.sink)}</div>` : ''}
                                ${finding.taint.sanitizers_found?.length ? `<div>Sanitizers: ${escapeHtml(finding.taint.sanitizers_found.join(', '))}</div>` : ''}
                                ${finding.taint.path?.length ? `<div class="code-slice">${escapeHtml(finding.taint.path.map(p => p.file + ':' + p.line + ' ' + p.code).join('\\n'))}</div>` : ''}
                            </div>
                        ` : ''}
                        ${finding.analysis_status?.length ? `<div class="detail-row"><span class="detail-label">Analysis Notes:</span><span class="detail-value">${escapeHtml(finding.analysis_status.join(', '))}</span></div>` : ''}
                    </div>
                `;
                
                tbody.appendChild(row);
                tbody.appendChild(detailsRow);
            });
        }
        
        function escapeHtml(text) {
            if (!text) return '-';
            return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#039;');
        }
        
        function toggleDetails(button, index) {
            const detailsRow = button.closest('tr').nextElementSibling;
            const isOpen = detailsRow.classList.contains('open');
            
            if (isOpen) {
                detailsRow.classList.remove('open');
                button.textContent = '▼ Details';
            } else {
                detailsRow.classList.add('open');
                button.textContent = '▲ Hide';
            }
        }
        
        function applyFilters() {
            const tierFilter = document.getElementById('tierFilter').value;
            const bucketFilter = document.getElementById('bucketFilter').value;
            const categoryFilter = document.getElementById('categoryFilter').value;
            const searchFilter = document.getElementById('searchFilter').value.toLowerCase();
            
            const rows = document.querySelectorAll('#findingsBody tr:not(.details)');
            
            rows.forEach((row, index) => {
                const finding = findingsData[index];
                if (!finding) return;
                
                let show = true;
                
                if (tierFilter && finding.tier !== tierFilter) show = false;
                if (bucketFilter && finding.bucket !== bucketFilter) show = false;
                if (categoryFilter && finding.category !== categoryFilter) show = false;
                if (searchFilter) {
                    const searchText = `${finding.title} ${finding.id} ${finding.rule_id || ''} ${finding.file || ''} ${finding.category}`.toLowerCase();
                    if (!searchText.includes(searchFilter)) show = false;
                }
                
                const detailsRow = row.nextElementSibling;
                if (show) {
                    row.style.display = '';
                    if (detailsRow?.classList.contains('open')) {
                        detailsRow.style.display = '';
                    }
                } else {
                    row.style.display = 'none';
                    detailsRow?.classList.remove('open');
                    detailsRow.style.display = 'none';
                }
            });
        }
        
        // Initialize
        document.addEventListener('DOMContentLoaded', () => {
            renderTable();
        });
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

    # Prepare template variables
    s = report.summary
    meta = report.meta

    # Findings JSON for embedding
    findings_json = []
    for f in report.findings:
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
            "category": f.category.value,
            "file": f.file,
            "line_start": f.line_start,
            "line_end": f.line_end,
            "rule_id": f.rule_id,
            "cve_ids": f.cve_ids,
            "cwe_ids": f.cwe_ids,
            "confidence": f.confidence,
            "explanation": f.explanation,
            "fix_hint": f.fix_hint,
            "llm": {
                "verdict": f.llm.verdict.value,
                "confidence": f.llm.confidence,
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

    import json
    findings_json_str = json.dumps(findings_json)

    # Build findings rows HTML
    tier_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    sorted_findings = sorted(
        report.findings,
        key=lambda f: (
            tier_order.get(f.tier.value, 4) if f.tier else 4,
            -f.score if f.score else 0
        )
    )

    findings_rows = []
    for i, f in enumerate(sorted_findings):
        tier_class = f.tier.value.lower() if f.tier else ""
        bucket_class = {
            "conclusive_danger": "badge-danger",
            "conclusive_safe": "badge-safe",
            "ambiguous": "badge-ambiguous",
            "not_analyzed": "badge-not-analyzed"
        }.get(f.bucket.value, "")

        category_class = {
            "secret": "badge-secret",
            "dependency": "badge-dependency",
            "code": "badge-code",
            "other": "badge-other"
        }.get(f.category.value, "")

        tier_badge = f'<span class="badge badge-{f.tier.value.lower()}">{f.tier.value}</span>' if f.tier else "-"
        bucket_badge = f'<span class="badge {bucket_class}">{f.bucket.value}</span>'
        category_badge = f'<span class="badge {category_class}">{f.category.value}</span>'

        file_loc = f.file or "-"
        if f.line_start:
            file_loc += f":{f.line_start}"
            if f.line_end and f.line_end != f.line_start:
                file_loc += f"-{f.line_end}"

        findings_rows.append(f"""
        <tr class="tier-{tier_class}">
            <td>{i+1}</td>
            <td>{tier_badge}</td>
            <td><strong>{f.title}</strong></td>
            <td>{f.source_tool.value}</td>
            <td>{category_badge}</td>
            <td>{f.severity}/5 ({f.raw_severity})</td>
            <td>{f"{f.score:.1f}" if f.score else '-'}</td>
            <td>{bucket_badge}</td>
            <td>{file_loc}</td>
            <td><button class="expander" onclick="toggleDetails(this, {i})">▼ Details</button></td>
        </tr>""")

    findings_rows_html = "\n".join(findings_rows)

    # Conclusive safe section
    conclusive_safe = [f for f in report.findings if f.bucket.value == "conclusive_safe"]
    safe_display = "block" if conclusive_safe else "none"
    safe_list = "\n".join([f"<li>{f.id}: {f.title} (severity {f.severity})</li>" for f in conclusive_safe[:20]])
    if len(conclusive_safe) > 20:
        safe_list += f"<li>... and {len(conclusive_safe) - 20} more</li>"

    # Warnings
    warnings_html = ""
    if report.warnings:
        warnings_html = "<div class=\"warnings\"><div class=\"warnings-title\">⚠ Warnings</div>" + \
            "".join([f"<div class=\"warning-item\">{w}</div>" for w in report.warnings]) + "</div>"

    # Fill template
    html = HTML_TEMPLATE.replace("{{VULCAN_VERSION}}", meta.vulcan_version)
    html = html.replace("{{TIMESTAMP}}", meta.timestamp.isoformat())
    html = html.replace("{{REPO_PATH}}", meta.repo_path or "-")
    html = html.replace("{{COMMIT}}", meta.commit or "-")
    html = html.replace("{{BRANCH}}", meta.branch or "-")
    html = html.replace("{{TOTAL_FINDINGS}}", str(s.total_findings))
    html = html.replace("{{P1_COUNT}}", str(s.by_tier.get(PriorityTier.P1, 0)))
    html = html.replace("{{P2_COUNT}}", str(s.by_tier.get(PriorityTier.P2, 0)))
    html = html.replace("{{P3_COUNT}}", str(s.by_tier.get(PriorityTier.P3, 0)))
    html = html.replace("{{P4_COUNT}}", str(s.by_tier.get(PriorityTier.P4, 0)))
    html = html.replace("{{SAFE_COUNT}}", str(s.by_bucket.get(FindingBucket.CONCLUSIVE_SAFE, 0)))
    html = html.replace("{{AMBIGUOUS_COUNT}}", str(s.by_bucket.get(FindingBucket.AMBIGUOUS, 0)))
    html = html.replace("{{NOISE_REDUCTION}}", f"{s.noise_reduction_pct:.1f}")
    html = html.replace("{{LLM_CALLS}}", str(s.llm_calls))
    html = html.replace("{{LLM_RATIO}}", f"{s.llm_call_ratio:.1f}")
    html = html.replace("{{FINDINGS_ROWS}}", findings_rows_html)
    html = html.replace("{{FINDINGS_JSON}}", findings_json_str)
    html = html.replace("{{SAFE_DISPLAY}}", safe_display)
    html = html.replace("{{SAFE_FINDINGS_LIST}}", safe_list)
    html = html.replace("{{WARNINGS}}", warnings_html)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html)
    logger.info(f"HTML report written: {output_path}")
