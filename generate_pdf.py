#!/usr/bin/env python3
"""
Generate a 3-page PDF about the VULCAN project methodology.
Focus: WHY this methodology, trade-offs, decision rationale.
"""
from fpdf import FPDF

class VulcanPDF(FPDF):
    def header(self):
        if self.page_no() > 1:
            self.set_font('Helvetica', 'I', 7)
            self.set_text_color(128)
            self.cell(0, 4, 'VULCAN Methodology', align='L')
            self.cell(0, 4, f'Page {self.page_no()}', align='R', new_x="LMARGIN", new_y="NEXT")
            self.line(10, 10, 200, 10)
            self.ln(2)

    def footer(self):
        self.set_y(-12)
        self.set_font('Helvetica', 'I', 6)
        self.set_text_color(160)
        self.cell(0, 8, 'VULCAN - Team 08, VVIT Capstone | github.com/Himesh69/Vulcan', align='C')

    def section_title(self, title):
        self.set_font('Helvetica', 'B', 11)
        self.set_text_color(25, 60, 120)
        self.cell(0, 6, title, new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(25, 60, 120)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(2)

    def body_text(self, text):
        self.set_font('Helvetica', '', 9)
        self.set_text_color(40)
        self.multi_cell(0, 4.2, text)
        self.ln(1.5)

    def bullet(self, text, indent=12):
        self.set_font('Helvetica', '', 9)
        self.set_text_color(40)
        self.cell(indent, 4.2, '')
        self.set_font('ZapfDingbats', '', 5)
        self.cell(4, 4.2, 'l')
        self.set_font('Helvetica', '', 9)
        self.multi_cell(0, 4.2, text)
        self.ln(0.8)

    def rationale(self, why, tradeoff):
        self.set_font('Helvetica', 'I', 8)
        self.set_text_color(80, 50, 20)
        self.cell(12, 3.8, '')
        self.cell(0, 3.8, f'Why: {why}', new_x="LMARGIN", new_y="NEXT")
        self.cell(12, 3.8, '')
        self.cell(0, 3.8, f'Trade-off: {tradeoff}', new_x="LMARGIN", new_y="NEXT")
        self.ln(1.5)

    def diagram(self, lines):
        self.set_font('Courier', '', 6.5)
        self.set_text_color(60, 60, 60)
        self.set_fill_color(245, 247, 250)
        for line in lines:
            self.cell(0, 3.5, line, fill=True, new_x="LMARGIN", new_y="NEXT")
        self.ln(3)


pdf = VulcanPDF()
pdf.set_auto_page_break(auto=True, margin=18)
pdf.add_page()

# ===== PAGE 1: Methodology Overview & Why =====
pdf.section_title('VULCAN Methodology: Consolidate -> Analyze -> Enrich -> Rank')
pdf.body_text(
    'VULCAN is a deterministic-first security findings pipeline. Core methodology: '
    'ingest from Trivy (SCA) + SonarCloud (SAST), normalize to unified schema, '
    'apply Joern CPG reachability/taint analysis, then selectively enrich only '
    'ambiguous findings with LLM reasoning. Output: ranked, actionable report.'
)

pdf.section_title('Why This Methodology? (The Problem)')
pdf.body_text(
    'SAST/SCA tools produce high volumes of findings with no shared schema, no exploitability '
    'context, and no prioritization. Teams drown in false positives and cannot answer '
    '"which of these can actually be exploited?"'
)

pdf.rationale(
    'Unified Finding schema across scanners',
    'Upfront normalization effort; enables cross-tool dedup and consistent scoring'
)
pdf.rationale(
    'Deterministic CPG analysis before any LLM',
    'LLMs are non-deterministic, costly, rate-limited. Joern gives ground truth for reachability/taint first'
)
pdf.rationale(
    'LLM only on ambiguous findings (budget-controlled, cached)',
    'Cuts API calls by ~80% vs naive enrichment. Cache prevents repeat costs on re-runs'
)
pdf.rationale(
    'Composite scoring with explicit weights',
    'No black-box ML. Weights are auditable and tunable. Missing components excluded from both numerator & denominator'
)

pdf.section_title('Decision Matrix: Why These Choices?')

pdf.set_font('Helvetica', 'B', 9)
pdf.cell(0, 5, 'Scanner Selection: Trivy (SCA) + SonarCloud (SAST)', new_x="LMARGIN", new_y="NEXT")
pdf.set_font('Helvetica', '', 9)
pdf.rationale('Free for OSS, CI-native, API-accessible', 'No Java SCA; self-hosted SonarQube adds ops burden')

pdf.set_font('Helvetica', 'B', 9)
pdf.cell(0, 5, 'Joern CPG over AST-only', new_x="LMARGIN", new_y="NEXT")
pdf.set_font('Helvetica', '', 9)
pdf.rationale('CPG gives call-graph + data-flow; AST only gives syntax', 'Slow build (2-5 min), 3 GB RAM. Pruned to pysrc2cpg only')
pdf.rationale('Taint tracking with sanitizer ruleset', 'Ruleset is a stub; custom validators need manual extension')

pdf.set_font('Helvetica', 'B', 9)
pdf.cell(0, 5, 'LLM Enrichment Strategy', new_x="LMARGIN", new_y="NEXT")
pdf.set_font('Helvetica', '', 9)
pdf.rationale('Only ambiguous {code,dep} findings; budget cap (25) + cache', 'Non-determinism: same finding may differ on re-run')
pdf.rationale('Batch API calls (batch_size>1) + token-bucket rate limiter', 'Single large prompt may hit context limits; fallback to sequential')

pdf.set_font('Helvetica', 'B', 9)
pdf.cell(0, 5, 'Scoring Formula', new_x="LMARGIN", new_y="NEXT")
pdf.set_font('Helvetica', '', 9)
pdf.body_text('score = 100 * SUM(w_i*v_i) / SUM(w_i) over applicable components only.')
pdf.rationale('Weights: severity 0.35, epss 0.20, reachability 0.25, taint 0.20', 'Weights reflect confidence: severity+reachability highest signal')
pdf.rationale('Missing components excluded from BOTH numerator & denominator', 'No penalty for gaps; score redistributes to available signals')
pdf.rationale('Tiers: P1>=75, P2 50-74.99, P3 25-49.99, P4<25', 'Thresholds tunable; exit code 1 on gate fail enables CI blocking')

# ===== PAGE 2: Pipeline Flow with Rationale =====
pdf.add_page()
pdf.section_title('Pipeline Flow (with Decision Rationale)')
pdf.diagram([
    '  [Trivy SCA]    [SonarCloud SAST]    [Source Code]',
    '       |               |                   |',
    '       v               v                   v',
    '  +-----------------------------------------------+',
    '  | NORMALIZE & DEDUP                             |',
    '  | Why: Single schema enables cross-tool logic   |',
    '  | Trade-off: Loss of tool-specific metadata     |',
    '  +--------------------+--------------------------+',
    '                       |',
    '                       v',
    '  +-----------------------------------------------+',
    '  | CLASSIFY: code | dep | secret | other         |',
    '  | Why: Routes each type to correct analysis     |',
    '  +--------------------+--------------------------+',
    '                       |',
    '        +--------------+--------------+',
    '        |              |              |',
    '        v              v              v',
    '   [Secrets]       [Code/Dep]       [Other]',
    '    -> danger      -> Joern CPG      -> n/a',
    '    (no LLM)       (reachability +  (score only)',
    '                   taint analysis)       |',
    '                   |              |',
    '                   v              v',
    '            +-----------------------+',
    '            | BUCKET ASSIGNMENT     |',
    '            | conclusive_danger     |  Exploitable path proven',
    '            | conclusive_safe       |  Not reachable OR sanitized',
    '            | ambiguous             |  Reachable but taint unclear',
    '            | not_analyzed          |  Outside CPG scope',
    '            +-----------+-----------+',
    '                        |',
    '           +------------+------------+',
    '           |            |            |',
    '           v            v            v',
    '       [Score only]  [LLM Enrich]  [Score only]',
    '                    (batch, cached)',
    '                    Why: Only gap-filling',
    '                    Trade-off: Adds latency',
    '           |            |            |',
    '           +------------+------------+',
    '                        |',
    '                        v',
    '              +-----------------------+',
    '              | COMPOSITE SCORE       |',
    '              | severity(0.35)        |  Highest confidence signal',
    '              | epss(0.20)            |  Exploit likelihood',
    '              | reachability(0.25)    |  CPG ground truth',
    '              | taint(0.20)           |  Data-flow evidence',
    '              | Missing excluded      |  No penalty for gaps',
    '              +-----------+-----------+',
    '                          |',
    '                          v',
    '              +-----------------------+',
    '              | TIER: P1/P2/P3/P4     |',
    '              | Reports: JSON/MD/HTML |',
    '              | Exit code on gate     |',
    '              +-----------------------+',
])

# ===== PAGE 3: Config, Trade-offs, Adoption =====
pdf.add_page()
pdf.section_title('Key Configuration (vulcan.yaml)')
pdf.set_font('Courier', '', 7)
pdf.set_text_color(40)
config = (
    'llm:\n'
    '  provider: "anthropic"\n'
    '  model: "claude-3-5-sonnet-latest"\n'
    '  max_calls: 25\n'
    '  batch_size: 5\n'
    '  rate_limit_rpm: 20\n'
    '  rate_limit_rpd: 1000\n'
    '  openai_base_url: "https://openrouter.ai/api/v1"\n'
    '  openai_api_key: "..."\n'
    '\n'
    'scoring:\n'
    '  weights:\n'
    '    severity: 0.35\n'
    '    epss: 0.20\n'
    '    reachability: 0.25\n'
    '    taint: 0.20\n'
    '  thresholds:\n'
    '    p1_min: 75\n'
    '    p2_min: 50\n'
    '    p3_min: 25\n'
    '\n'
    'output:\n'
    '  formats: ["json", "markdown", "html"]\n'
    '  fail_on: "P1"'
)
for line in config.split('\n'):
    pdf.cell(0, 3.5, line, new_x="LMARGIN", new_y="NEXT")
pdf.ln(3)

pdf.section_title('Known Trade-offs & Limitations')
pdf.bullet('Joern CPG: 2-5 min, 3 GB RAM. Not for ultra-fast CI (< 2 min).')
pdf.bullet('Sanitizer ruleset is a stub. Custom validators need manual extension.')
pdf.bullet('LLM non-determinism: same finding may differ on re-run. Cache mitigates.')
pdf.bullet('OpenRouter/NVIDIA NIM free tiers have strict RPM/RPD. Batch+limiter helps.')
pdf.bullet('SonarCloud needs cloud account. Self-hosted SonarQube adds infra.')
pdf.bullet('Only Python CPG frontend (pysrc2cpg). Add JOERN_FRONTENDS for Java/JS.')
pdf.bullet('Trivy DB downloads on first run (~100 MB). Mount cache volume for CI.')

pdf.section_title('When NOT to Use VULCAN')
pdf.bullet('Purely dependency-only scans (use Trivy directly).')
pdf.bullet('Teams needing sub-minute CI feedback (Joern is bottleneck).')
pdf.bullet('No cloud/API access for SonarCloud (self-host SonarQube instead).')
pdf.bullet('Heavy custom frameworks where sanitizer ruleset gaps are large.')

pdf.section_title('Adoption Path')
pdf.bullet('1. Run in "analyze" mode with existing Trivy/Sonar reports to validate quality.')
pdf.bullet('2. Add to CI as non-blocking (fail_on: none) to baseline noise reduction.')
pdf.bullet('3. Tune scoring weights & tier thresholds to match risk appetite.')
pdf.bullet('4. Enable LLM with low batch_size, monitor API usage, then increase.')
pdf.bullet('5. Set fail_on: P1/P2 once false positive rate is acceptable.')

pdf.section_title('Seeded Demo Cases (Validation Ground Truth)')
pdf.body_text('11 cases in demo-repo/ground_truth.yaml covering the decision matrix:')
pdf.bullet('1-2: Conclusive danger (SQLi, CMDi) -> P1, no LLM')
pdf.bullet('3: False positive (param query) -> conclusive_safe')
pdf.bullet('4-5: Ambiguous (custom validators) -> LLM enrichment')
pdf.bullet('6: Dead code (unreachable) -> conclusive_safe, low confidence')
pdf.bullet('7: Live dangerous sink (pickle) -> conclusive_danger')
pdf.bullet('8: Secret -> danger, redacted in reports')
pdf.bullet('9-11: Dep reachability (called, uncalled, transitive) -> ranked by reachability')

# Save
output_path = '/home/himesh/vulcan_v1/VULCAN_Methodology.pdf'
pdf.output(output_path)
print(f'PDF saved to {output_path}')
print(f'Pages: {pdf.pages_count}')