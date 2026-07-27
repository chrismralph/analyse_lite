import io
import re
import html
import base64
from datetime import datetime
from typing import List, Dict, Any
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, PageBreak, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.utils import ImageReader

CYRILLIC_TO_LATIN = {
    'а': 'a', 'б': 'b', 'в': 'v', 'г': 'g', 'д': 'd', 'е': 'e', 'ё': 'yo', 'ж': 'zh',
    'з': 'z', 'и': 'i', 'й': 'y', 'к': 'k', 'л': 'l', 'м': 'm', 'н': 'n', 'о': 'o',
    'п': 'p', 'р': 'r', 'с': 's', 'т': 't', 'у': 'u', 'ф': 'f', 'х': 'kh', 'ц': 'ts',
    'ч': 'ch', 'ш': 'sh', 'щ': 'shch', 'ъ': '', 'ы': 'y', 'ь': '', 'э': 'e', 'ю': 'yu',
    'я': 'ya'
}

def format_yara_indentation(yara_code: str) -> str:
    """
    Ensures standard 4-space YARA syntax indentation for meta, strings, and condition sections.
    """
    lines = yara_code.splitlines()
    formatted = []
    current_section = None
    in_comment_block = False
    
    for line in lines:
        stripped = line.strip()
        if not stripped:
            formatted.append('')
            continue
            
        if '/*' in stripped and '*/' in stripped:
            if current_section in ['meta:', 'strings:', 'condition:']:
                formatted.append('        ' + stripped)
            else:
                formatted.append('    ' + stripped)
            continue
        elif '/*' in stripped:
            in_comment_block = True
            formatted.append('    ' + stripped)
            continue
        elif '*/' in stripped:
            in_comment_block = False
            formatted.append('    ' + stripped)
            continue
            
        if in_comment_block:
            formatted.append('    ' + stripped)
            continue
            
        if stripped.startswith('rule ') or stripped == '}':
            current_section = None
            formatted.append(stripped)
        elif stripped in ['meta:', 'strings:', 'condition:']:
            current_section = stripped
            formatted.append('    ' + stripped)
        else:
            if current_section in ['meta:', 'strings:', 'condition:']:
                formatted.append('        ' + stripped)
            else:
                formatted.append(stripped)
                
    return '\n'.join(formatted)


def color_code_yara_html(yara_code: str) -> str:
    """
    Formats YARA code with HTML inline color coding and Courier monospaced font spans.
    """
    formatted_code = format_yara_indentation(yara_code)
    lines = formatted_code.splitlines()
    html_lines = []
    
    for line in lines:
        if not line:
            html_lines.append('&nbsp;')
            continue
            
        indent_len = len(line) - len(line.lstrip(' '))
        indent_html = '&nbsp;' * indent_len
        content = line.lstrip(' ')
        
        escaped = html.escape(content)
        
        # Comments
        if escaped.startswith('//') or escaped.startswith('/*') or escaped.startswith('*') or escaped.startswith('*/'):
            colored = f'<font color="#94a3b8"><i>{escaped}</i></font>'
        else:
            # Highlight strings "... "
            colored = re.sub(r'(&quot;.*?&quot;)', r'<font color="#a7f3d0">\1</font>', escaped)
            # Highlight hex sequence { ... }
            colored = re.sub(r'(\{[\s0-9a-fA-F\?]+\})', r'<font color="#4ade80"><b>\1</b></font>', colored)
            # Highlight $variable
            colored = re.sub(r'(\$[a-zA-Z0-9_]+)', r'<font color="#fbbf24"><b>\1</b></font>', colored)
            # Highlight Keywords
            for kw in ['rule', 'meta:', 'strings:', 'condition:']:
                colored = re.sub(rf'\b({kw})\b', r'<font color="#38bdf8"><b>\1</b></font>', colored)
            for kw in ['and', 'or', 'not', 'all', 'any', 'of', 'them', 'at', 'in']:
                colored = re.sub(rf'\b({kw})\b', r'<font color="#c084fc"><b>\1</b></font>', colored)
                
        html_lines.append(indent_html + colored)
        
    return '<br/>'.join(html_lines)


def generate_analyse_pdf_report(analyses_data: List[Dict[str, Any]], report_title: str, gemini_summary: str = "") -> io.BytesIO:
    """
    Generates a highly styled, print-friendly PDF document representing the target
    files, hashes, or domain analyses, enriched with Threat Actor links, Campaigns,
    AI Code Insights, and Gemini Executive Risk narratives.
    """
    buffer = io.BytesIO()
    
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()
    
    # Define premium Google Threat Intelligence (GTI) color theme tokens
    c_slate_dark = colors.HexColor("#0f172a")
    c_blue = colors.HexColor("#1d4ed8")
    c_blue_bg = colors.HexColor("#eff6ff")
    c_red = colors.HexColor("#b91c1c")
    c_red_bg = colors.HexColor("#fef2f2")
    c_amber = colors.HexColor("#b45309")
    c_amber_bg = colors.HexColor("#fffbeb")
    c_green = colors.HexColor("#16a34a")
    c_green_bg = colors.HexColor("#f0fdf4")
    c_gray_bg = colors.HexColor("#f1f5f9")
    c_border = colors.HexColor("#cbd5e1")
    c_text = colors.HexColor("#334155")
    
    title_style = ParagraphStyle(
        'ReportTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=18,
        textColor=c_slate_dark,
        spaceAfter=4
    )
    
    subtitle_style = ParagraphStyle(
        'ReportSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8,
        textColor=colors.HexColor("#4f46e5"),
        spaceAfter=6
    )
    
    heading_style = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        textColor=c_slate_dark,
        spaceBefore=12,
        spaceAfter=6,
        keepWithNext=True
    )
    
    body_style = ParagraphStyle(
        'BodyTextCustom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        textColor=c_text,
        leading=13
    )
    
    bold_body_style = ParagraphStyle(
        'BoldBodyText',
        parent=body_style,
        fontName='Helvetica-Bold'
    )
    
    badge_malicious = ParagraphStyle(
        'BadgeMalicious',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8,
        textColor=colors.HexColor("#b91c1c"),
        backColor=colors.HexColor("#fef2f2"),
        borderPadding=3,
        spaceAfter=0
    )
    
    badge_suspicious = ParagraphStyle(
        'BadgeSuspicious',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8,
        textColor=colors.HexColor("#b45309"),
        backColor=colors.HexColor("#fffbeb"),
        borderPadding=3,
        spaceAfter=0
    )
    
    badge_benign = ParagraphStyle(
        'BadgeBenign',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8,
        textColor=colors.HexColor("#16a34a"),
        backColor=colors.HexColor("#f0fdf4"),
        borderPadding=3,
        spaceAfter=0
    )
    
    badge_unknown = ParagraphStyle(
        'BadgeUnknown',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8,
        textColor=colors.HexColor("#475569"),
        backColor=colors.HexColor("#f1f5f9"),
        borderPadding=3,
        spaceAfter=0
    )

    story = []
    
    # Title Block
    story.append(Paragraph("GOOGLE THREAT INTELLIGENCE", subtitle_style))
    story.append(Paragraph(html.escape(report_title or "GTI Threat & Binary Analysis Report"), title_style))
    
    # Generated Metas
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    meta_text = f"<b>Generated On:</b> {now_str} | <b>Total Targets Analysed:</b> {len(analyses_data)}"
    story.append(Paragraph(meta_text, body_style))
    story.append(Spacer(1, 10))
    
    # Metric Summary Board
    total_targets = len(analyses_data)
    malicious_count = sum(
        1 for d in analyses_data 
        if "MALICIOUS" in str(d.get("verdict", "")).upper() or "MALICIOUS" in str(d.get("assess_verdict", "")).upper()
    )
    high_sev_count = sum(
        1 for d in analyses_data 
        if "HIGH" in str(d.get("severity", "")).upper() or "CRITICAL" in str(d.get("severity", "")).upper()
    )
    total_actors = len(set(actor for d in analyses_data for actor in d.get("threat_actor_names", [])))
    total_campaigns = len(set(cmp for d in analyses_data for cmp in d.get("campaign_names", [])))
    
    summary_data = [
        [
            Paragraph("<b>Total Targets</b>", body_style),
            Paragraph("<b>Malicious Verdicts</b>", body_style),
            Paragraph("<b>High Severity</b>", body_style),
            Paragraph("<b>Linked Threat Actors</b>", body_style),
            Paragraph("<b>Linked Campaigns</b>", body_style)
        ],
        [
            Paragraph(f"<font size=13 color='#0f172a'><b>{total_targets}</b></font>", body_style),
            Paragraph(f"<font size=13 color='#b91c1c'><b>{malicious_count}</b></font>", body_style),
            Paragraph(f"<font size=13 color='#b91c1c'><b>{high_sev_count}</b></font>", body_style),
            Paragraph(f"<font size=13 color='#b45309'><b>{total_actors}</b></font>", body_style),
            Paragraph(f"<font size=13 color='#1d4ed8'><b>{total_campaigns}</b></font>", body_style)
        ]
    ]
    
    summary_table = Table(summary_data, colWidths=[108, 108, 108, 108, 108])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), c_gray_bg),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('GRID', (0, 0), (-1, -1), 0.5, c_border),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 12))
    
    # 1. Executive AI Risk Report (Gemini Synthesis)
    if gemini_summary and gemini_summary.strip():
        story.append(Paragraph("Executive AI Risk Report (Gemini Synthesis)", heading_style))
        
        in_code_block = False
        code_block_lines = []
        code_block_lang = ""
        
        for line in gemini_summary.split('\n'):
            raw_line = line
            trimmed = line.strip()
            
            # Code block boundary check
            if trimmed.startswith('```'):
                if not in_code_block:
                    in_code_block = True
                    code_block_lang = trimmed[3:].strip().lower()
                    code_block_lines = []
                    continue
                else:
                    in_code_block = False
                    full_code = "\n".join(code_block_lines)
                    if code_block_lang == "yara" or "rule " in full_code:
                        html_code = color_code_yara_html(full_code)
                    else:
                        escaped_code = html.escape(full_code).replace('\n', '<br/>').replace(' ', '&nbsp;')
                        html_code = f'<font color="#f8fafc">{escaped_code}</font>'
                        
                    code_style = ParagraphStyle(
                        f'CodeBlock_{len(story)}',
                        parent=styles['Normal'],
                        fontName='Courier',
                        fontSize=8,
                        leading=11,
                        textColor=colors.HexColor("#f8fafc")
                    )
                    code_p = Paragraph(html_code, code_style)
                    code_table = Table([[code_p]], colWidths=[540])
                    code_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#334155")),
                        ('TOPPADDING', (0, 0), (-1, -1), 6),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                        ('LEFTPADDING', (0, 0), (-1, -1), 8),
                        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                    ]))
                    story.append(Spacer(1, 4))
                    story.append(code_table)
                    story.append(Spacer(1, 6))
                    continue
            
            if in_code_block:
                code_block_lines.append(raw_line)
                continue
                
            if not trimmed:
                story.append(Spacer(1, 4))
                continue
            
            # Handle Markdown Headings (#, ##, ###, ####)
            if trimmed.startswith('#### ') or trimmed.startswith('### ') or trimmed.startswith('## ') or trimmed.startswith('# '):
                header_text = re.sub(r'^#+\s*', '', trimmed)
                header_text = html.escape(header_text)
                header_text = re.sub(r'\*\*(.*?)\*\*', r'<b>\1</b>', header_text)
                subheading_style = ParagraphStyle(
                    f'GeminiSub_{len(story)}',
                    parent=styles['Heading3'],
                    fontName='Helvetica-Bold',
                    fontSize=11,
                    textColor=c_slate_dark,
                    spaceBefore=8,
                    spaceAfter=4,
                    keepWithNext=True
                )
                story.append(Paragraph(header_text, subheading_style))
            elif trimmed.startswith('- ') or trimmed.startswith('* '):
                bullet_text = trimmed[2:].strip()
                bullet_text = html.escape(bullet_text)
                bullet_text = re.sub(r'\*\*(.*?)\*\*', r'<b>\1</b>', bullet_text)
                bullet_text = re.sub(r'\[([^\]]+)\]\((https?://[^\s)]+)\)', r'<a href="\2"><font color="#1d4ed8"><u>\1</u></font></a>', bullet_text)
                bullet_p = Paragraph(f"• {bullet_text}", ParagraphStyle(
                    f'GeminiBullet_{len(story)}',
                    parent=body_style,
                    leftIndent=15,
                    firstLineIndent=-10,
                    spaceBefore=2,
                    spaceAfter=2
                ))
                story.append(bullet_p)
            else:
                text_escaped = html.escape(trimmed)
                text_escaped = re.sub(r'\*\*(.*?)\*\*', r'<b>\1</b>', text_escaped)
                text_escaped = re.sub(r'\[([^\]]+)\]\((https?://[^\s)]+)\)', r'<a href="\2"><font color="#1d4ed8"><u>\1</u></font></a>', text_escaped)
                p = Paragraph(text_escaped, body_style)
                story.append(p)
        story.append(Spacer(1, 15))
    
    # 2. Detailed Artifact & Hash Analysis Section
    story.append(Paragraph("Detailed Artifact & Hash Analysis", heading_style))
    
    for idx, item in enumerate(analyses_data):
        blocks = []
        
        primary_title = html.escape(str(item.get("primary_title", "Unknown Target")))
        raw_hash = item.get("file_hash") or item.get("target") or ""
        if not re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', str(raw_hash)):
            raw_hash = ""
        file_hash = html.escape(str(raw_hash))
        verdict = html.escape(str(item.get("verdict", "Unknown")))
        assess_verdict = html.escape(str(item.get("assess_verdict", "N/A")))
        severity = html.escape(str(item.get("severity", "N/A")))
        summary = str(item.get("summary", "") or "").strip()
        threat_actors = item.get("threat_actor_names", [])
        campaigns = item.get("campaign_names", [])
        
        # Determine badge style
        v_upper = verdict.upper()
        a_upper = assess_verdict.upper()
        s_upper = severity.upper()
        
        if "MALICIOUS" in v_upper or "MALICIOUS" in a_upper or "HIGH" in s_upper or "CRITICAL" in s_upper:
            badge_p = Paragraph("MALICIOUS / HIGH", badge_malicious)
            header_bg = c_red_bg
            header_border = colors.HexColor("#fecaca")
        elif "SUSPICIOUS" in v_upper or "SUSPICIOUS" in a_upper or "MEDIUM" in s_upper:
            badge_p = Paragraph("SUSPICIOUS", badge_suspicious)
            header_bg = c_amber_bg
            header_border = colors.HexColor("#fde68a")
        elif "BENIGN" in v_upper or "BENIGN" in a_upper or "HARMLESS" in v_upper or "UNDETECTED" in v_upper or "LOW" in s_upper or "NONE" in s_upper:
            badge_p = Paragraph(verdict.upper() if verdict != "Unknown" else "BENIGN", badge_benign)
            header_bg = c_green_bg
            header_border = colors.HexColor("#bbf7d0")
        else:
            badge_p = Paragraph(verdict.upper() if verdict != "Unknown" else "UNKNOWN", badge_unknown)
            header_bg = c_gray_bg
            header_border = c_border

        ioc_type = item.get("type", "file")
        gti_url = None
        if ioc_type == "file":
            target_hash = file_hash or (primary_title if re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', primary_title) else None)
            if target_hash:
                gti_url = f"https://www.virustotal.com/gui/file/{target_hash}"
        elif ioc_type == "domain":
            gti_url = f"https://www.virustotal.com/gui/domain/{primary_title}"
        elif ioc_type == "ip":
            gti_url = f"https://www.virustotal.com/gui/ip-address/{primary_title}"
        elif ioc_type == "url":
            u_id = item.get("url_id") or base64.b64encode(primary_title.encode('utf-8')).decode('utf-8').rstrip('=')
            gti_url = f"https://www.virustotal.com/gui/url/{u_id}"
        elif ioc_type == "mitre_ttp":
            gti_url = f"https://www.virustotal.com/gui/search/tag:{primary_title}"
        elif ioc_type in ["threat_actor", "industry_target"]:
            gti_url = f"https://www.virustotal.com/gui/search/entity:threat_actor%20{primary_title}"

        if gti_url:
            title_html = f'<a href="{gti_url}"><font color="#1d4ed8"><u><b>{primary_title}</b></u></font></a>'
        else:
            title_html = f'<b>{primary_title}</b>'

        header_left = title_html
        if ioc_type == "file" and file_hash and file_hash != primary_title:
            hash_url = f"https://www.virustotal.com/gui/file/{file_hash}"
            header_left += f'<br/><font size=8 color="#64748b">Hash: <a href="{hash_url}"><font color="#1d4ed8"><u><b>{file_hash}</b></u></font></a></font>'
        elif ioc_type != "file":
            header_left += f"<br/><font size=8 color='#64748b'>Type: <b>{ioc_type.upper()}</b></font>"
            
        header_data = [
            [
                Paragraph(header_left, bold_body_style),
                badge_p
            ],
            [
                Paragraph(f"<font size=8 color='#475569'>GTI Assessment: <b>{assess_verdict}</b> | Severity: <b>{severity}</b></font>", body_style),
                Paragraph(f"<font size=8 color='#64748b'>Verdict: <b>{verdict}</b></font>", body_style)
            ]
        ]
        
        target_table = Table(header_data, colWidths=[380, 160])
        target_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), header_bg),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('ALIGN', (1, 0), (1, 0), 'RIGHT'),
            ('ALIGN', (1, 1), (1, 1), 'RIGHT'),
            ('LINEBELOW', (0, 0), (-1, 0), 0.5, header_border),
            ('BOX', (0, 0), (-1, -1), 0.5, header_border),
        ]))
        blocks.append(target_table)
        
        # Threat Actors block
        if threat_actors:
            actors_str = ", ".join([html.escape(str(a)) for a in threat_actors])
            actors_p = Paragraph(f"🚨 <b>Associated Threat Actors:</b> {actors_str}", ParagraphStyle(
                f'TargetActors_{idx}',
                parent=body_style,
                fontSize=8.5,
                textColor=colors.HexColor("#991b1b"),
                backColor=colors.HexColor("#fef2f2"),
                borderColor=colors.HexColor("#ef4444"),
                borderWidth=0.5,
                borderPadding=5,
                spaceBefore=4,
                spaceAfter=4
            ))
            blocks.append(actors_p)
            
        # Campaigns block
        if campaigns:
            cmp_str = ", ".join([html.escape(str(c)) for c in campaigns])
            cmp_p = Paragraph(f"🎯 <b>Associated Campaigns:</b> {cmp_str}", ParagraphStyle(
                f'TargetCmp_{idx}',
                parent=body_style,
                fontSize=8.5,
                textColor=colors.HexColor("#b45309"),
                backColor=colors.HexColor("#fffbeb"),
                borderColor=colors.HexColor("#f59e0b"),
                borderWidth=0.5,
                borderPadding=5,
                spaceBefore=4,
                spaceAfter=4
            ))
            blocks.append(cmp_p)

        # Matched crowdsourced YARA rules
        crowdsourced_yara = item.get("crowdsourced_yara", [])
        if crowdsourced_yara:
            yara_lines = ["<b>Matched Crowdsourced YARA Rules:</b>"]
            for cy in crowdsourced_yara:
                desc = f" ({html.escape(cy['description'])})" if cy.get("description") else ""
                ruleset = f" in ruleset '{html.escape(cy['ruleset_name'])}'" if cy.get("ruleset_name") else ""
                yara_lines.append(f"• <code>{html.escape(cy['rule_name'])}</code>{ruleset}{desc} (Source: {html.escape(cy.get('source', 'N/A'))})")
            yara_p = Paragraph("<br/>".join(yara_lines), ParagraphStyle(
                f'TargetYara_{idx}', parent=body_style, fontSize=8, textColor=colors.HexColor("#334155"),
                backColor=c_gray_bg, borderColor=c_border, borderWidth=0.5, borderPadding=5, spaceBefore=4, spaceAfter=4
            ))
            blocks.append(yara_p)

        # Lookalike Sites sharing Favicon
        correlated_icons = item.get("correlated_icons", [])
        if correlated_icons:
            lookalikes_lines = ["<b>Correlated Lookalike Sites (Same Favicon):</b>"]
            for ci in correlated_icons:
                lookalikes_lines.append(f"• {html.escape(ci['target'])} (Type: {html.escape(ci['type'].upper())})")
            look_p = Paragraph("<br/>".join(lookalikes_lines), ParagraphStyle(
                f'TargetLook_{idx}', parent=body_style, fontSize=8, textColor=colors.HexColor("#1e3a8a"),
                backColor=colors.HexColor("#eff6ff"), borderColor=colors.HexColor("#bfdbfe"), borderWidth=0.5, borderPadding=5, spaceBefore=4, spaceAfter=4
            ))
            blocks.append(look_p)

        # MITRE ATT&CK TTP Pivot results
        behavioral_network = item.get("behavioral_network_iocs", {})
        if behavioral_network and (behavioral_network.get("domains") or behavioral_network.get("ips")):
            ttp_lines = ["<b>MITRE TTP Behavioral Network IOCs:</b>"]
            domains = behavioral_network.get("domains", [])
            if domains:
                ttp_lines.append(f"• <b>Contacted Domains:</b> {', '.join([html.escape(d) for d in domains[:10]])}" + ("..." if len(domains) > 10 else ""))
            ips = behavioral_network.get("ips", [])
            if ips:
                ttp_lines.append(f"• <b>Contacted IPs:</b> {', '.join([html.escape(ip) for ip in ips[:10]])}" + ("..." if len(ips) > 10 else ""))
            ttp_p = Paragraph("<br/>".join(ttp_lines), ParagraphStyle(
                f'TargetTTP_{idx}', parent=body_style, fontSize=8, textColor=colors.HexColor("#7c2d12"),
                backColor=colors.HexColor("#fff7ed"), borderColor=colors.HexColor("#ffedd5"), borderWidth=0.5, borderPadding=5, spaceBefore=4, spaceAfter=4
            ))
            blocks.append(ttp_p)

        # Threat Actor Campaign Indicator harvesting
        harvested_ioc_stream = item.get("harvested_ioc_stream", {})
        if harvested_ioc_stream and (harvested_ioc_stream.get("hashes") or harvested_ioc_stream.get("domains") or harvested_ioc_stream.get("ips")):
            harvest_lines = ["<b>Harvested Campaign Indicator Stream:</b>"]
            identified_actors = item.get("identified_actors", [])
            if identified_actors:
                names_str = ", ".join([html.escape(ia["name"]) for ia in identified_actors])
                harvest_lines.append(f"• <b>Identified Threat Actors:</b> {names_str}")
            
            hashes = harvested_ioc_stream.get("hashes", [])
            if hashes:
                harvest_lines.append(f"• <b>Hashes:</b> {', '.join([html.escape(h) for h in hashes[:5]])}" + (f"... and {len(hashes)-5} more" if len(hashes) > 5 else ""))
            domains = harvested_ioc_stream.get("domains", [])
            if domains:
                harvest_lines.append(f"• <b>Domains:</b> {', '.join([html.escape(d) for d in domains[:5]])}" + (f"... and {len(domains)-5} more" if len(domains) > 5 else ""))
            ips = harvested_ioc_stream.get("ips", [])
            if ips:
                harvest_lines.append(f"• <b>IPs:</b> {', '.join([html.escape(ip) for ip in ips[:5]])}" + (f"... and {len(ips)-5} more" if len(ips) > 5 else ""))
            
            harv_p = Paragraph("<br/>".join(harvest_lines), ParagraphStyle(
                f'TargetHarv_{idx}', parent=body_style, fontSize=8, textColor=colors.HexColor("#065f46"),
                backColor=colors.HexColor("#ecfdf5"), borderColor=colors.HexColor("#d1fae5"), borderWidth=0.5, borderPadding=5, spaceBefore=4, spaceAfter=4
            ))
            blocks.append(harv_p)

        # Communicating Infrastructure & Relationships Block
        comm_infra = item.get("communicating_infrastructure", {})
        if comm_infra and any(comm_infra.values()):
            comm_rows = [
                [
                    Paragraph("<b>Relationship Type</b>", bold_body_style),
                    Paragraph("<b>Communicating Indicator / Entity</b>", bold_body_style),
                    Paragraph("<b>Verdict / Context</b>", bold_body_style),
                    Paragraph("<b>GTI Action Link</b>", bold_body_style)
                ]
            ]
            
            # Contacted Domains
            for cd in comm_infra.get("contacted_domains", []):
                dom = html.escape(str(cd.get("domain", "")))
                verdict_str = html.escape(str(cd.get("verdict", "N/A")))
                link = html.escape(str(cd.get("gti_link", f"https://www.virustotal.com/gui/domain/{dom}")))
                v_cell = f'<font color="#b91c1c"><b>{verdict_str}</b></font>' if "malicious" in verdict_str.lower() else verdict_str
                comm_rows.append([
                    Paragraph("Contacted Domain", body_style),
                    Paragraph(f'<a href="{link}"><font color="#1d4ed8"><b>{dom}</b></font></a>', body_style),
                    Paragraph(v_cell, body_style),
                    Paragraph(f'<a href="{link}"><font color="#4f46e5"><u>Open GTI ↗</u></font></a>', body_style)
                ])

            # Contacted IPs
            for cip in comm_infra.get("contacted_ips", []):
                ip_val = html.escape(str(cip.get("ip", "")))
                verdict_str = html.escape(str(cip.get("verdict", "N/A")))
                link = html.escape(str(cip.get("gti_link", f"https://www.virustotal.com/gui/ip-address/{ip_val}")))
                v_cell = f'<font color="#b91c1c"><b>{verdict_str}</b></font>' if "malicious" in verdict_str.lower() else verdict_str
                comm_rows.append([
                    Paragraph("Contacted IP", body_style),
                    Paragraph(f'<a href="{link}"><font color="#1d4ed8"><b>{ip_val}</b></font></a>', body_style),
                    Paragraph(v_cell, body_style),
                    Paragraph(f'<a href="{link}"><font color="#4f46e5"><u>Open GTI ↗</u></font></a>', body_style)
                ])

            # Contacted / Associated URLs
            for curl in (comm_infra.get("contacted_urls", []) + comm_infra.get("urls", [])):
                u_val = html.escape(str(curl.get("url", "")))
                verdict_str = html.escape(str(curl.get("verdict", "N/A")))
                link = html.escape(str(curl.get("gti_link", "#")))
                v_cell = f'<font color="#b91c1c"><b>{verdict_str}</b></font>' if "malicious" in verdict_str.lower() else verdict_str
                comm_rows.append([
                    Paragraph("Contacted URL", body_style),
                    Paragraph(f'<a href="{link}"><font color="#1d4ed8"><b>{u_val}</b></font></a>', body_style),
                    Paragraph(v_cell, body_style),
                    Paragraph(f'<a href="{link}"><font color="#4f46e5"><u>Open GTI ↗</u></font></a>', body_style)
                ])

            # ITW URLs
            for itw in comm_infra.get("itw_urls", []):
                u_val = html.escape(str(itw.get("url", "")))
                verdict_str = html.escape(str(itw.get("verdict", "N/A")))
                link = html.escape(str(itw.get("gti_link", "#")))
                v_cell = f'<font color="#b91c1c"><b>{verdict_str}</b></font>' if "malicious" in verdict_str.lower() else verdict_str
                comm_rows.append([
                    Paragraph("In-The-Wild (ITW) URL", body_style),
                    Paragraph(f'<a href="{link}"><font color="#1d4ed8"><b>{u_val}</b></font></a>', body_style),
                    Paragraph(v_cell, body_style),
                    Paragraph(f'<a href="{link}"><font color="#4f46e5"><u>Open GTI ↗</u></font></a>', body_style)
                ])

            # Communicating Files
            for cf in comm_infra.get("communicating_files", []):
                fname = html.escape(str(cf.get("name", cf.get("file_hash", ""))))
                verdict_str = html.escape(str(cf.get("verdict", "N/A")))
                link = html.escape(str(cf.get("gti_link", "#")))
                v_cell = f'<font color="#b91c1c"><b>{verdict_str}</b></font>' if "malicious" in verdict_str.lower() else verdict_str
                comm_rows.append([
                    Paragraph("Communicating File", body_style),
                    Paragraph(f'<a href="{link}"><font color="#1d4ed8"><b>{fname}</b></font></a>', body_style),
                    Paragraph(v_cell, body_style),
                    Paragraph(f'<a href="{link}"><font color="#4f46e5"><u>Open GTI ↗</u></font></a>', body_style)
                ])

            # Execution Parents
            for ep in comm_infra.get("execution_parents", []):
                fname = html.escape(str(ep.get("name", ep.get("file_hash", ""))))
                verdict_str = html.escape(str(ep.get("verdict", "N/A")))
                link = html.escape(str(ep.get("gti_link", "#")))
                v_cell = f'<font color="#b91c1c"><b>{verdict_str}</b></font>' if "malicious" in verdict_str.lower() else verdict_str
                comm_rows.append([
                    Paragraph("Execution Parent Binary", body_style),
                    Paragraph(f'<a href="{link}"><font color="#1d4ed8"><b>{fname}</b></font></a>', body_style),
                    Paragraph(v_cell, body_style),
                    Paragraph(f'<a href="{link}"><font color="#4f46e5"><u>Open GTI ↗</u></font></a>', body_style)
                ])

            # Resolutions
            for res in comm_infra.get("resolutions", []):
                ent = html.escape(str(res.get("domain") or res.get("ip") or res.get("entity", "")))
                dt = html.escape(str(res.get("date", "N/A")))
                link = html.escape(str(res.get("gti_link", "#")))
                comm_rows.append([
                    Paragraph("Resolution", body_style),
                    Paragraph(f'<a href="{link}"><font color="#1d4ed8"><b>{ent}</b></font></a>', body_style),
                    Paragraph(f"Date: {dt}", body_style),
                    Paragraph(f'<a href="{link}"><font color="#4f46e5"><u>Open GTI ↗</u></font></a>', body_style)
                ])

            # Subdomains
            for sub in comm_infra.get("subdomains", []):
                sdom = html.escape(str(sub.get("domain", "")))
                link = html.escape(str(sub.get("gti_link", "#")))
                comm_rows.append([
                    Paragraph("Subdomain", body_style),
                    Paragraph(f'<a href="{link}"><font color="#1d4ed8"><b>{sdom}</b></font></a>', body_style),
                    Paragraph("-", body_style),
                    Paragraph(f'<a href="{link}"><font color="#4f46e5"><u>Open GTI ↗</u></font></a>', body_style)
                ])

            if len(comm_rows) > 1:
                label_p = Paragraph("🌐 <b>Communicating Infrastructure & Network Relationships:</b>", ParagraphStyle(
                    f'TargetCommLabel_{idx}', parent=body_style, fontSize=8.5, textColor=colors.HexColor("#0f172a"),
                    spaceBefore=6, spaceAfter=4, keepWithNext=True
                ))
                blocks.append(label_p)
                
                comm_table = Table(comm_rows, colWidths=[110, 200, 110, 120])
                comm_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), c_gray_bg),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
                    ('TOPPADDING', (0, 0), (-1, -1), 3),
                    ('GRID', (0, 0), (-1, -1), 0.5, c_border),
                ]))
                blocks.append(comm_table)
            
        # Code Insights / Summary block
        if summary and summary != "No insights found." and summary != "No summary found.":
            clean_sum = re.sub(r'<[^>]*>', '', summary)
            clean_sum = html.escape(html.unescape(clean_sum)).replace('\n', '<br/>')
            clean_sum = re.sub(r'\*\*(.*?)\*\*', r'<b>\1</b>', clean_sum)
            sum_p = Paragraph(f"<b>AI Code Insights / Technical Summary:</b><br/>{clean_sum}", ParagraphStyle(
                f'TargetSum_{idx}',
                parent=body_style,
                fontSize=8.5,
                textColor=c_text,
                backColor=colors.HexColor("#f8fafc"),
                borderColor=c_border,
                borderWidth=0.5,
                borderPadding=6,
                spaceBefore=4,
                spaceAfter=6
            ))
            blocks.append(sum_p)
            
        # Screenshot block
        screenshot_path = item.get("screenshot_path")
        if screenshot_path:
            try:
                img = ImageReader(screenshot_path)
                orig_w, orig_h = img.getSize()
                
                max_w = 500.0
                scale = max_w / orig_w
                img_w = max_w
                img_h = orig_h * scale
                
                if img_h > 350.0:
                    max_h = 350.0
                    scale = max_h / orig_h
                    img_w = orig_w * scale
                    img_h = max_h
                    
                screenshot_flowable = Image(screenshot_path, width=img_w, height=img_h)
                screenshot_flowable.hAlign = 'CENTER'
                
                label_style = ParagraphStyle(
                    f'ScreenshotLabel_{idx}', parent=body_style, fontSize=8.5, textColor=colors.HexColor("#475569"),
                    spaceBefore=6, spaceAfter=4, keepWithNext=True
                )
                blocks.append(Paragraph("📸 <b>Visual Analysis Screenshot:</b>", label_style))
                blocks.append(screenshot_flowable)
                blocks.append(Spacer(1, 4))
            except Exception as e:
                pass
            
        story.append(KeepTogether([target_table]))
        if len(blocks) > 1:
            story.extend(blocks[1:])
        story.append(Spacer(1, 10))
        
    def add_metadata(canvas, doc_obj):
        canvas.setTitle(f"{report_title or 'GTI Analysis Report'}")
        canvas.setAuthor("Google Threat Intelligence")
        canvas.setSubject("GTI Bulk Hash & Binary Analysis Report")
        canvas.setCreator("Jumpstart Enablement Platform")

    doc.build(story, onFirstPage=add_metadata, onLaterPages=add_metadata)
    buffer.seek(0)
    return buffer
