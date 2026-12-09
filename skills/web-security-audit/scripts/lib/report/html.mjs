// Standalone HTML reports: one file, no scripts, no external resources.
// One renderer, several templates (see templates.mjs).
// Suitable for sending to a client and for printing or saving as PDF.
//
// Everything that originates from the audited site passes through esc().
// The page also carries a CSP that forbids scripts and network loads, so even
// an escaping mistake could not turn site-supplied text into active content.

import { buildReportModel } from './model.mjs';
import { daysText, describe, fill, formatDate, getLocale, labelSep } from './i18n.mjs';

export function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const safeUrl = (url) => (/^https:\/\/[^\s"'<>]+$/.test(String(url)) ? esc(url) : '#');
const safeColor = (color) => (/^#[0-9a-fA-F]{6}$/.test(String(color ?? '')) ? color : '');

/** Tiny Markdown subset for analyst notes: paragraphs, bullet lists, headings, **bold**, `code`. Input is escaped first. */
export function notesToHtml(text) {
  const inline = (s) => esc(s).replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/`([^`]+)`/g, '<code>$1</code>');
  const blocks = [];
  let list = null;
  let para = [];
  const flush = () => {
    if (para.length) blocks.push(`<p>${inline(para.join(' '))}</p>`);
    if (list) blocks.push(`<ul>${list.map((item) => `<li>${inline(item)}</li>`).join('')}</ul>`);
    para = [];
    list = null;
  };
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    const bullet = /^[-*]\s+(.*)$/.exec(line);
    const heading = /^#{1,6}\s+(.*)$/.exec(line);
    if (!line) flush();
    else if (heading) {
      flush();
      blocks.push(`<h4>${inline(heading[1])}</h4>`);
    } else if (bullet) {
      if (para.length) flush();
      (list ??= []).push(bullet[1]);
    } else {
      if (list) flush();
      para.push(line);
    }
  }
  flush();
  return blocks.join('\n');
}

const CSS = `
:root{--ink:#17212f;--muted:#5a6575;--line:#dde3ea;--soft:#f4f6f9;--paper:#fff;--accent:#1d4f7c;
--issue:#b42318;--issue-bg:#fef3f2;--risk:#b54708;--risk-bg:#fff4e8;--rec:#1a5fb4;--rec-bg:#eef5ff;
--pass:#0b6b43;--pass-bg:#eaf7f0;--unv:#4b5565;--unv-bg:#f1f3f6;--info:#3f4a8a;--info-bg:#f0f2fb}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--soft);color:var(--ink);font:15px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
html:lang(ja) body{font-family:"Hiragino Sans","Hiragino Kaku Gothic ProN","Yu Gothic UI","Yu Gothic","Noto Sans JP",Meiryo,system-ui,sans-serif;line-height:1.8}
html:lang(ko) body{font-family:"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",system-ui,sans-serif;line-height:1.75;word-break:keep-all}
html:lang(zh) body{font-family:"PingFang SC","Microsoft YaHei","Noto Sans SC","Hiragino Sans GB",system-ui,sans-serif;line-height:1.75}
.page{max-width:980px;margin:0 auto;background:var(--paper);padding:0 56px 48px;box-shadow:0 1px 3px rgba(16,24,40,.08)}
.cover{border-top:6px solid var(--accent);padding:36px 0 28px;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:12px;min-height:36px;margin-bottom:28px;font-weight:650;font-size:16px;color:var(--ink)}
.brand img{max-height:44px;max-width:200px}
.doc-type{margin:0 0 6px;color:var(--accent);font-size:12.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
html:lang(ja) .doc-type,html:lang(ko) .doc-type,html:lang(zh) .doc-type{letter-spacing:.06em}
h1{margin:0;font-size:32px;line-height:1.25;letter-spacing:-.01em;overflow-wrap:anywhere}
.site-label{margin:6px 0 0;color:var(--muted);font-size:16px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px 28px;margin:26px 0 0;padding:0}
.meta div{min-width:0}
.meta dt{font-size:11.5px;font-weight:700;color:var(--muted);letter-spacing:.06em;text-transform:uppercase}
.meta dd{margin:2px 0 0;overflow-wrap:anywhere}
section{padding-top:34px}
h2{margin:0 0 16px;font-size:20px;line-height:1.3;padding-bottom:8px;border-bottom:2px solid var(--ink)}
h3{margin:30px 0 4px;font-size:16.5px}
h4{margin:0;font-size:15.5px;line-height:1.4}
h5{margin:14px 0 4px;font-size:11.5px;font-weight:700;color:var(--muted);letter-spacing:.06em;text-transform:uppercase}
p{margin:0 0 10px}
.muted{color:var(--muted)}
.small{font-size:13px}
a{color:var(--accent)}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:12.5px}
code{overflow-wrap:anywhere}
pre{margin:8px 0 0;padding:12px 14px;background:#f6f8fa;border:1px solid var(--line);border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.5}
.verdict{border-left:5px solid var(--unv);background:var(--unv-bg);padding:16px 20px;border-radius:0 8px 8px 0;margin-bottom:16px}
.verdict-title{margin:0 0 2px;font-size:19px;font-weight:700}
.verdict p:last-child{margin:0}
.verdict--action_required{border-color:var(--issue);background:var(--issue-bg)}.verdict--action_required .verdict-title{color:var(--issue)}
.verdict--attention_recommended{border-color:var(--risk);background:var(--risk-bg)}.verdict--attention_recommended .verdict-title{color:var(--risk)}
.verdict--minor_improvements{border-color:var(--rec);background:var(--rec-bg)}.verdict--minor_improvements .verdict-title{color:var(--rec)}
.verdict--no_issues_found{border-color:var(--pass);background:var(--pass-bg)}.verdict--no_issues_found .verdict-title{color:var(--pass)}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;list-style:none;margin:18px 0 6px;padding:0}
.tile{border:1px solid var(--line);border-top:4px solid var(--unv);border-radius:8px;padding:12px 14px}
.tile b{display:block;font-size:30px;line-height:1.1;font-variant-numeric:tabular-nums}
.tile span{font-size:12.5px;color:var(--muted)}
.tile--issue{border-top-color:var(--issue)}.tile--issue b{color:var(--issue)}
.tile--risk{border-top-color:var(--risk)}.tile--risk b{color:var(--risk)}
.tile--recommendation{border-top-color:var(--rec)}.tile--recommendation b{color:var(--rec)}
.tile--pass{border-top-color:var(--pass)}.tile--pass b{color:var(--pass)}
.tile.is-zero b{color:var(--muted)}
.notice{margin:12px 0 0;padding:10px 14px;border:1px solid var(--line);border-radius:6px;background:var(--soft);font-size:13.5px}
.notes{margin-top:18px;padding:16px 20px;border:1px solid var(--line);border-radius:8px}
.notes h3{margin:0 0 8px}.notes ul{margin:0 0 10px;padding-left:20px}
.wide{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-size:11.5px;font-weight:700;color:var(--muted);letter-spacing:.05em;text-transform:uppercase;padding:8px 10px;border-bottom:1px solid var(--ink);vertical-align:bottom}
td{padding:10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.nowrap,td.key{white-space:nowrap}
.item-title{font-weight:650}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:650;line-height:1.7;white-space:nowrap;border:1px solid transparent}
.pill--issue{color:var(--issue);background:var(--issue-bg);border-color:#f5c6c0}
.pill--risk{color:var(--risk);background:var(--risk-bg);border-color:#f6d3a8}
.pill--recommendation{color:var(--rec);background:var(--rec-bg);border-color:#c3dafb}
.pill--pass{color:var(--pass);background:var(--pass-bg);border-color:#b9e3cd}
.pill--unverified,.pill--not_applicable{color:var(--unv);background:var(--unv-bg);border-color:#d5dae2}
.pill--info{color:var(--info);background:var(--info-bg);border-color:#cfd5f2}
.prio{display:inline-block;min-width:30px;text-align:center;padding:1px 6px;border-radius:4px;font-size:12px;font-weight:700;color:#fff;background:var(--unv)}
.prio--P1{background:var(--issue)}.prio--P2{background:var(--risk)}.prio--P3{background:#5d6b7e}
.cat-desc{margin:0 0 14px;color:var(--muted);font-size:14px}
.finding{border:1px solid var(--line);border-left:5px solid var(--unv);border-radius:0 8px 8px 0;padding:16px 20px;margin:0 0 14px;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.finding--issue{border-left-color:var(--issue)}.finding--risk{border-left-color:var(--risk)}.finding--recommendation{border-left-color:var(--rec)}
.tags{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:8px;font-size:12.5px;color:var(--muted)}
.lead{margin:6px 0 4px;font-size:15px}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:4px 28px}
.cols>div{min-width:0}
.evidence{margin:0;display:grid;grid-template-columns:1fr;gap:6px}
.evidence dt{font-size:12.5px;color:var(--muted)}
.evidence dd{margin:0}
.evidence code{display:block;background:#f6f8fa;border:1px solid var(--line);border-radius:5px;padding:5px 8px}
.when{margin:8px 0 0;font-size:12px;color:var(--muted)}
.eg{margin:10px 0 0}
.refs{margin:12px 0 0;font-size:12.5px;color:var(--muted)}
.delta{list-style:none;margin:0 0 14px;padding:0}
.delta li{padding:8px 0;border-bottom:1px solid var(--line)}
.delta-head{display:flex;align-items:center;gap:10px;margin:18px 0 4px;font-weight:650}
.mark{display:inline-block;width:22px;height:22px;line-height:22px;border-radius:50%;text-align:center;color:#fff;font-size:13px;font-weight:700;background:var(--unv)}
.mark--resolved{background:var(--pass)}.mark--new{background:var(--issue)}.mark--changed{background:var(--risk)}
.pill--new{color:var(--issue);background:#fff;border-color:var(--issue)}
.finding.keep{break-inside:avoid;padding:12px 18px;margin-bottom:10px}.finding.keep .cols p{margin-bottom:0}.finding.keep h5{margin-top:8px}
.box{display:inline-block;width:15px;height:15px;border:1.5px solid var(--ink);border-radius:3px;margin-right:10px;vertical-align:-2px;background:#fff}
.tags code{margin-left:auto;color:var(--muted)}
.signoff{display:grid;grid-template-columns:repeat(3,1fr);gap:20px;margin:16px 0 0;break-inside:avoid}
.signoff dt{font-size:11.5px;font-weight:700;color:var(--muted);letter-spacing:.06em;text-transform:uppercase}
.signoff dd{margin:0;height:24px;border-bottom:1px solid var(--muted)}
.tally{display:flex;flex-wrap:wrap;gap:10px 26px;list-style:none;margin:14px 0 4px;padding:0}
.tally b{margin-left:4px;font-variant-numeric:tabular-nums}
h2 .prio{vertical-align:3px;margin-right:4px}
h2 .count{color:var(--muted);font-weight:400}
.brieflist{list-style:none;margin:0;padding:0}
.brieflist li{display:grid;grid-template-columns:minmax(180px,32%) 1fr;gap:4px 20px;padding:7px 0;border-bottom:1px solid var(--line);break-inside:avoid}
.t-executive td{padding-top:7px;padding-bottom:7px}
.t-executive .delta li{padding:5px 0}
.pointer{margin:14px 0 0;color:var(--muted);font-size:13.5px}
.legend{display:grid;grid-template-columns:auto 1fr;gap:8px 14px;margin:0;font-size:13.5px}
.legend dd{margin:0}
.limits{margin:0;padding-left:20px}
.limits li{margin-bottom:6px}
footer{margin-top:36px;padding-top:16px;border-top:1px solid var(--line);font-size:12.5px;color:var(--muted)}
footer p{margin:0 0 4px}
@media screen and (max-width:760px){.brieflist li{grid-template-columns:1fr}.signoff{grid-template-columns:1fr}.page{padding:0 20px 32px}.tiles{grid-template-columns:repeat(2,1fr)}.cols{grid-template-columns:1fr}h1{font-size:26px}
 .wide{-webkit-overflow-scrolling:touch}.wide.scroll table{min-width:660px}}
@page{size:A4;margin:14mm 13mm}
@media print{body{background:#fff;font-size:9.5pt;line-height:1.5}html:lang(ja) body,html:lang(ko) body,html:lang(zh) body{line-height:1.65}.page{max-width:none;padding:0;box-shadow:none}
 h1{font-size:24pt}h2{font-size:14pt;margin-bottom:10px}.finding{padding:10px 14px;margin-bottom:9px}.lead{font-size:10pt}pre,code{font-size:8pt}.cover{padding:22px 0 18px}.brand{margin-bottom:18px}
 *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 .wide{overflow:visible}table{font-size:9.5pt}h2,h3,h4,h5{break-after:avoid}tr,.verdict,.tile{break-inside:avoid}section{padding-top:16px}a{color:inherit;text-decoration:none}
 .finding{break-inside:auto}.finding .tags,.finding h4,.finding .lead,.finding h5,.eg{break-after:avoid}pre,.evidence div,.refs,.when{break-inside:avoid}}
`;

function head(title, locale, accent) {
  return `<!doctype html>
<html lang="${esc(locale.meta.htmlLang)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'">
<meta name="robots" content="noindex">
<meta name="generator" content="web-security-audit">
<title>${esc(title)}</title>
<style>${CSS}${accent ? `:root{--accent:${accent}}` : ''}</style>
</head>`;
}

function brandBlock(m) {
  const logo = /^data:image\/(png|jpeg|gif|webp|svg\+xml);base64,[A-Za-z0-9+/=]+$/.test(m.brand.logoDataUri) ? `<img src="${m.brand.logoDataUri}" alt="">` : '';
  if (!logo && !m.brand.name) return '';
  return `<div class="brand">${logo}<span>${esc(m.brand.name)}</span></div>`;
}

const pill = (f) => `<span class="pill pill--${esc(f.status)}">${esc(f.text.status)}</span>`;

function tiles(counts, locale) {
  return `<ul class="tiles">${['issue', 'risk', 'recommendation', 'pass', 'unverified']
    .map((key) => `<li class="tile tile--${key}${counts[key] ? '' : ' is-zero'}"><b>${Number(counts[key]) || 0}</b><span>${esc(locale.status[key])}</span></li>`)
    .join('')}</ul>`;
}

function findingCard(f, ui, locale) {
  const sep = labelSep(locale);
  const tags = [pill(f)];
  if (f.severity !== 'none') tags.push(`<span>${esc(ui.severity)}${sep}<strong>${esc(f.text.severity)}</strong></span>`);
  if (f.priority) tags.push(`<span><span class="prio prio--${esc(f.priority)}">${esc(f.priority)}</span> ${esc(f.text.priority)}</span>`);
  const evidence = f.evidence.length
    ? `<h5>${esc(ui.observed)}</h5><dl class="evidence">${f.evidence.map((e) => `<div><dt>${esc(e.label)}</dt><dd><code>${esc(e.value)}</code></dd></div>`).join('')}</dl>
       <p class="when">${esc(ui.checkedAt)}${sep}${esc(formatDate(f.observedAt, locale, { withTime: true }))}</p>`
    : '';
  const snippets = f.snippets.map((s) => `<p class="small muted eg">${esc(fill(ui.example, { stack: s.label }))}</p><pre><code>${esc(s.code)}</code></pre>`).join('');
  const refs = f.references.length
    ? `<p class="refs">${esc(ui.references)}${sep}${f.references.map((r) => `<a href="${safeUrl(r.url)}" rel="noopener noreferrer">${esc(r.title)}</a>`).join(' · ')}</p>`
    : '';
  return `<article class="finding finding--${esc(f.status)}" id="${esc(f.id.replace(/[^a-z0-9]+/gi, '-'))}">
<div class="tags">${tags.join('')}</div>
<h4>${esc(f.text.title)}</h4>
<p class="lead">${esc(f.text.summary)}</p>
<div class="cols">
<div>${evidence}</div>
<div>${f.text.why ? `<h5>${esc(ui.whyItMatters)}</h5><p>${esc(f.text.why)}</p>` : ''}${f.text.fix ? `<h5>${esc(ui.howToFix)}</h5><p>${esc(f.text.fix)}</p>` : ''}${snippets}</div>
</div>
${refs}
</article>`;
}

const simpleRows = (ui, rows) =>
  `<div class="wide"><table><thead><tr><th style="width:34%">${esc(ui.check)}</th><th>${esc(ui.result)}</th></tr></thead><tbody>${rows
    .map((f) => `<tr><td class="item-title">${esc(f.text.title)}</td><td>${esc(f.text.summary)}</td></tr>`)
    .join('')}</tbody></table></div>`;

function comparisonSection(m, { facts: showFacts = true, counts = false } = {}) {
  const c = m.comparison;
  if (!c) return '';
  const { ui } = m;
  const group = (kind, mark, title, entries, body) =>
    entries.length
      ? `<div class="delta-head"><span class="mark mark--${kind}">${mark}</span>${esc(title)} (${entries.length})</div><ul class="delta">${entries.map((e) => `<li><span class="item-title">${esc(e.title)}</span><br>${body(e)}</li>`).join('')}</ul>`
      : '';
  const facts = showFacts && c.facts.length
    ? `<h3>${esc(ui.configChanges)}</h3><div class="wide scroll"><table><thead><tr><th style="width:24%"></th><th>${esc(ui.before)}</th><th>${esc(ui.after)}</th></tr></thead><tbody>${c.facts
        .map((f) => `<tr><td class="key"><code>${esc(f.key)}</code></td><td>${f.before ? `<code>${esc(f.before)}</code>` : '–'}</td><td>${f.after ? `<code>${esc(f.after)}</code>` : '–'}</td></tr>`)
        .join('')}</tbody></table></div>`
    : '';
  return `<section id="changes">
<h2>${esc(ui.comparison)}</h2>
<p class="muted">${esc(counts ? c.countsLine : c.intro)}</p>
${c.hasChanges ? '' : `<p>${esc(ui.noChanges)}</p>`}
${group('resolved', '✓', ui.resolvedFindings, c.resolved, (e) => `<span class="muted">${esc(e.toText.summary)}</span>`)}
${group('new', '!', ui.newFindings, c.new, (e) => `<span class="pill pill--${esc(e.to.status)}">${esc(e.toText.status)}</span> ${esc(e.toText.summary)}`)}
${group('changed', '↕', ui.changedFindings, c.changed, (e) => `<span class="muted">${esc(e.fromText.status)}${e.from.severity !== 'none' ? ` (${esc(e.fromText.severity)})` : ''} → </span><span class="pill pill--${esc(e.to.status)}">${esc(e.toText.status)}</span> ${esc(e.toText.summary)}`)}
${counts && c.unchangedLine ? `<p class="muted">${esc(c.unchangedLine)}</p>` : ''}
${facts}
</section>`;
}

function scopeSection(ui, locale, { priorities = true, pointer = false } = {}) {
  const statusLegend = `<h3>${esc(ui.statusLegend)}</h3>
<dl class="legend">${['issue', 'risk', 'recommendation', 'unverified', 'info', 'pass', 'not_applicable']
    .map((key) => `<dt><span class="pill pill--${key}">${esc(locale.status[key])}</span></dt><dd>${esc(locale.statusHelp[key])}</dd>`)
    .join('')}</dl>`;
  const priorityLegend = priorities ? `<h3>${esc(ui.priority)}</h3>
<dl class="legend">${['P1', 'P2', 'P3'].map((key) => `<dt><span class="prio prio--${key}">${key}</span> ${esc(locale.priority[key])}</dt><dd>${esc(locale.priorityHelp[key])}</dd>`).join('')}</dl>` : '';
  return `<section id="scope">
<h2>${esc(ui.scope)}</h2>
<p>${esc(ui.scopeIntro)}</p>
<ul class="limits">${ui.scopeLimits.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>
${pointer ? `<p class="pointer">${esc(ui.seeFullReport)}</p>` : ''}
${statusLegend}
${priorityLegend}
</section>`;
}

const footer = (ui, version) => `<footer><p>${esc(ui.disclaimer)}</p><p>${esc(ui.untrustedNote)}</p><p>${esc(ui.generatedBy)} ${esc(version)}</p></footer>`;

// ---------------------------------------------------------------- shared sections

function cover(m) {
  const { ui, result } = m;
  const meta = [
    [ui.target, `<code>${esc(result.target.url)}</code>`],
    [ui.auditedAt, esc(m.checkedAt)],
  ];
  if (m.brand.client) meta.push([ui.preparedFor, esc(m.brand.client)]);
  if (m.brand.name) meta.push([ui.preparedBy, esc(m.brand.name)]);
  if (m.technologies.length && m.template !== 'executive') meta.push([ui.technologies, esc(m.technologies.slice(0, 8).join(', '))]);
  return `<header class="cover">
${brandBlock(m)}
<p class="doc-type">${esc(m.title)}</p>
<h1>${esc(m.host)}</h1>
${m.label ? `<p class="site-label">${esc(m.label)}</p>` : ''}
<dl class="meta">${meta.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>
</header>`;
}

function summarySection(m, title) {
  const { ui, locale } = m;
  return `<section id="summary">
<h2>${esc(title)}</h2>
<div class="verdict verdict--${esc(m.overall.key)}"><p class="verdict-title">${esc(m.overall.title)}</p><p>${esc(m.overall.text)}</p></div>
<p>${esc(m.sentence)}</p>
${tiles(m.counts, locale)}
${m.limitations.map((l) => `<p class="notice">${esc(l)}</p>`).join('')}
${m.notes ? `<div class="notes"><h3>${esc(ui.auditorNotes)}</h3>${notesToHtml(m.notes)}</div>` : ''}
</section>`;
}

function actionsSection(m, title) {
  const { ui } = m;
  const isNew = (f) => (m.template === 'periodic' && m.comparison?.newIds.has(f.id) ? ` <span class="pill pill--new">${esc(ui.newFindings)}</span>` : '');
  const table = m.actions.length
    ? `<div class="wide scroll"><table><thead><tr><th style="width:15%">${esc(ui.priority)}</th><th>${esc(ui.check)}</th><th style="width:16%">${esc(ui.category)}</th><th style="width:20%">${esc(ui.status)}</th></tr></thead><tbody>${m.actions
        .map(
          (f) => `<tr><td class="nowrap"><span class="prio prio--${esc(f.priority)}">${esc(f.priority)}</span> <span class="small">${esc(f.text.priority)}</span></td>
<td><span class="item-title">${esc(f.text.title)}</span>${isNew(f)}<br><span class="small">${esc(f.text.summary)}</span></td>
<td class="small">${esc(f.text.category)}</td><td>${pill(f)}<br><span class="small muted">${esc(ui.severity)}${m.sep}${esc(f.text.severity)}</span></td></tr>`,
        )
        .join('')}</tbody></table></div>`
    : `<p>${esc(ui.noActions)}</p>`;
  return `<section id="actions">
<h2>${esc(title)}</h2>
${table}
</section>`;
}

function categorySection(m, { compact = false } = {}) {
  const { ui, locale } = m;
  const keys = ['issue', 'risk', 'recommendation', 'pass', 'unverified'];
  return `<section id="areas">
<h2>${esc(ui.byCategory)}</h2>
<div class="wide scroll"><table><thead><tr><th>${esc(ui.category)}</th>${keys.map((k) => `<th class="num">${esc(locale.status[k])}</th>`).join('')}</tr></thead><tbody>${m.categories
    .map((c) => `<tr><td><span class="item-title">${esc(c.title)}</span>${compact ? '' : `<br><span class="small muted">${esc(c.description)}</span>`}</td>${keys.map((k) => `<td class="num">${Number(c.counts[k]) || 0}</td>`).join('')}</tr>`)
    .join('')}</tbody></table></div>
</section>`;
}

const listSection = (ui, title, rows, id = '') => (rows.length ? `<section${id ? ` id="${id}"` : ''}><h2>${esc(title)}</h2>${simpleRows(ui, rows)}</section>` : '');

// ---------------------------------------------------------------- templates

function fullBody(m) {
  const { ui, locale } = m;
  const details = m.actions.length
    ? `<section id="details"><h2>${esc(ui.details)}</h2>${m.categories
        .filter((c) => c.actionable.length)
        .map((c) => `<h3>${esc(c.title)}</h3><p class="cat-desc">${esc(c.description)}</p>${c.actionable.map((f) => findingCard(f, ui, locale)).join('\n')}`)
        .join('\n')}</section>`
    : '';
  return [
    summarySection(m, ui.executiveSummary),
    actionsSection(m, ui.priorityActions),
    comparisonSection(m),
    categorySection(m),
    details,
    listSection(ui, ui.notVerified, m.unverified, 'not-verified'),
    listSection(ui, ui.informational, m.info, 'informational'),
    listSection(ui, ui.passedChecks, m.passed, 'passed'),
    listSection(ui, ui.notApplicable, m.notApplicable, 'not-applicable'),
    scopeSection(ui, locale),
  ];
}

/** For a decision-maker: status, what needs attention and why. No evidence tables or configuration snippets. */
function executiveBody(m) {
  const { ui, locale } = m;
  const card = (f) => `<article class="finding finding--${esc(f.status)} keep">
<div class="tags"><span><span class="prio prio--${esc(f.priority)}">${esc(f.priority)}</span> ${esc(f.text.priority)}</span>${pill(f)}<span>${esc(ui.severity)}${m.sep}<strong>${esc(f.text.severity)}</strong></span></div>
<h4>${esc(f.text.title)}</h4>
<p class="lead">${esc(f.text.summary)}</p>
<div class="cols">
<div>${f.text.why ? `<h5>${esc(ui.whyItMatters)}</h5><p>${esc(f.text.why)}</p>` : ''}</div>
<div>${f.text.fix ? `<h5>${esc(ui.howToFix)}</h5><p>${esc(f.text.fix)}</p>` : ''}</div>
</div>
</article>`;
  const urgent = m.urgent.length ? m.urgent.map(card).join('\n') : `<p>${esc(m.actions.length ? ui.noUrgentActions : ui.noActions)}</p>`;
  return [
    summarySection(m, ui.executiveSummary),
    `<section id="key-actions"><h2>${esc(ui.keyActions)}</h2>${urgent}</section>`,
    m.later.length
      ? `<section id="other-improvements"><h2>${esc(ui.otherImprovements)}</h2><ul class="brieflist">${m.later.map((f) => `<li><span class="item-title">${esc(f.text.title)}</span><span class="small muted">${esc(f.text.summary)}</span></li>`).join('')}</ul></section>`
      : '',
    comparisonSection(m, { facts: false, counts: true }),
    categorySection(m, { compact: true }),
    scopeSection(ui, locale, { priorities: false, pointer: true }),
  ];
}

/** For whoever makes the changes: tasks by priority with fix steps, and room to note who does what by when. */
function checklistBody(m) {
  const { ui, locale } = m;
  const task = (f) => {
    const evidence = f.evidence.length
      ? `<h5>${esc(ui.observed)}</h5><dl class="evidence">${f.evidence.map((e) => `<div><dt>${esc(e.label)}</dt><dd><code>${esc(e.value)}</code></dd></div>`).join('')}</dl>
<p class="when">${esc(ui.checkedAt)}${m.sep}${esc(formatDate(f.observedAt, locale, { withTime: true }))}</p>`
      : '';
    const snippets = f.snippets.map((s) => `<p class="small muted eg">${esc(fill(ui.example, { stack: s.label }))}</p><pre><code>${esc(s.code)}</code></pre>`).join('');
    const refs = f.references.length
      ? `<p class="refs">${esc(ui.references)}${m.sep}${f.references.map((r) => `<a href="${safeUrl(r.url)}" rel="noopener noreferrer">${esc(r.title)}</a>`).join(' · ')}</p>`
      : '';
    return `<article class="finding finding--${esc(f.status)} task" id="${esc(f.id.replace(/[^a-z0-9]+/gi, '-'))}">
<div class="tags">${pill(f)}<span>${esc(ui.severity)}${m.sep}<strong>${esc(f.text.severity)}</strong></span><code>${esc(f.id)}</code></div>
<h4><span class="box"></span>${esc(f.text.title)}</h4>
<p class="lead">${esc(f.text.summary)}</p>
<div class="cols">
<div>${f.text.fix ? `<h5>${esc(ui.howToFix)}</h5><p>${esc(f.text.fix)}</p>` : ''}${snippets}</div>
<div>${evidence}</div>
</div>
${refs}
<dl class="signoff"><div><dt>${esc(ui.owner)}</dt><dd></dd></div><div><dt>${esc(ui.dueDate)}</dt><dd></dd></div><div><dt>${esc(ui.doneDate)}</dt><dd></dd></div></dl>
</article>`;
  };
  const groups = m.byPriority
    .filter((g) => g.items.length)
    .map((g) => `<section id="${g.key.toLowerCase()}"><h2><span class="prio prio--${g.key}">${g.key}</span> ${esc(g.title)} <span class="count">(${g.items.length})</span></h2><p class="cat-desc">${esc(g.help)}</p>${g.items.map(task).join('\n')}</section>`);
  const tally = `<ul class="tally">${m.byPriority.map((g) => `<li><span class="prio prio--${g.key}">${g.key}</span> ${esc(g.title)} <b>${g.items.length}</b></li>`).join('')}</ul>`;
  return [
    `<section id="overview"><p>${esc(ui.checklistIntro)}</p>${tally}${m.actions.length ? '' : `<p>${esc(ui.noActions)}</p>`}${m.limitations.map((l) => `<p class="notice">${esc(l)}</p>`).join('')}</section>`,
    ...groups,
    listSection(ui, ui.notVerified, m.unverified, 'not-verified'),
    scopeSection(ui, locale, { priorities: false }),
  ];
}

/** For a recurring report: what changed since last time, dates to watch, what is still open. */
function periodicBody(m) {
  const { ui, locale } = m;
  const dates = `<section id="dates">
<h2>${esc(ui.keyDates)}</h2>
<div class="wide"><table><thead><tr><th>${esc(ui.item)}</th><th>${esc(ui.date)}</th><th>${esc(ui.remaining)}</th></tr></thead><tbody>${m.keyDates
    .map((d) => `<tr><td class="item-title">${esc(d.label)}</td><td>${d.known ? esc(d.date) : '–'}</td><td${d.known ? '' : ' class="muted"'}>${esc(d.remaining)}</td></tr>`)
    .join('')}</tbody></table></div>
</section>`;
  return [
    summarySection(m, ui.currentStatus),
    m.comparison ? comparisonSection(m, { counts: true }) : `<section id="changes"><h2>${esc(ui.comparison)}</h2><p>${esc(ui.firstCheck)}</p></section>`,
    dates,
    actionsSection(m, ui.openItems),
    scopeSection(ui, locale, { pointer: true }),
  ];
}

const BODIES = { full: fullBody, executive: executiveBody, checklist: checklistBody, periodic: periodicBody };

/** @param {{lang?: string, template?: string, comparison?: object, brand?: object, notes?: string}} [options] */
export function renderHtml(result, options = {}) {
  const m = buildReportModel(result, options);
  return `${head(`${m.title}${m.sep}${m.host}`, m.locale, safeColor(m.brand.color))}
<body class="t-${m.template}">
<div class="page">
${cover(m)}
${BODIES[m.template](m).filter(Boolean).join('\n')}
${footer(m.ui, result.tool.version)}
</div>
</body>
</html>
`;
}

/** Batch overview page. `batch` comes from summarizeBatch() in batch.mjs. */
export function renderBatchHtml(batch, { lang = 'en', brand = {}, notes = '' } = {}) {
  const locale = getLocale(lang);
  const { ui } = locale;
  const m = { brand: { name: brand.name ?? '', logoDataUri: brand.logoDataUri ?? '', color: brand.color ?? '', client: brand.client ?? '' } };
  const text = (id, category, f) => describe({ id, category, ...f }, locale);
  const dateCell = (iso, days) => (iso ? `${esc(formatDate(iso, locale))}<br><span class="small muted">${esc(daysText(days, locale))}</span>` : `<span class="muted">${esc(ui.unknown)}</span>`);
  const siteRows = batch.sites
    .map((s) => {
      const overall = locale.overall[s.overall] ?? locale.overall.incomplete;
      const top = s.topFindings.slice(0, 3).map((f) => `<span class="prio prio--${esc(f.priority)}">${esc(f.priority)}</span> ${esc(text(f.id, f.category, f).title)}`).join('<br>');
      return `<tr><td><span class="item-title">${esc(s.displayHost)}</span>${s.label ? `<br><span class="small muted">${esc(s.label)}</span>` : ''}</td>
<td><span class="pill pill--${s.overall === 'action_required' ? 'issue' : s.overall === 'attention_recommended' ? 'risk' : s.overall === 'minor_improvements' ? 'recommendation' : s.overall === 'no_issues_found' ? 'pass' : 'unverified'}">${esc(overall.title)}</span></td>
<td class="num">${s.counts.issue}</td><td class="num">${s.counts.risk}</td><td class="num">${s.counts.recommendation}</td>
<td class="small">${dateCell(s.certExpiresAt, s.certDaysLeft)}</td><td class="small">${dateCell(s.domainExpiresAt, s.domainDaysLeft)}</td>
<td class="small">${top || `<span class="muted">${esc(ui.none)}</span>`}</td></tr>`;
    })
    .join('');
  const common = batch.common
    .slice(0, 15)
    .map((c) => {
      const t = text(c.id, c.category, c.worst);
      return `<tr><td class="nowrap"><span class="prio prio--${esc(c.worst.priority)}">${esc(c.worst.priority)}</span></td><td><span class="item-title">${esc(t.title)}</span><br><span class="small muted">${esc(t.category)}</span></td>
<td class="num">${c.sites.length} / ${batch.totals.sites}</td><td class="small">${esc(c.sites.slice(0, 12).join(', '))}${c.sites.length > 12 ? ' …' : ''}</td></tr>`;
    })
    .join('');
  const failed = batch.failures.length
    ? `<section><h2>${esc(ui.failedSites)}</h2><div class="wide"><table><tbody>${batch.failures.map((f) => `<tr><td class="item-title">${esc(f.input)}</td><td>${esc(f.error)}</td></tr>`).join('')}</tbody></table></div></section>`
    : '';
  const meta = [
    [ui.sitesAudited, String(batch.totals.sites)],
    [ui.auditedAt, esc(formatDate(batch.finishedAt, locale, { withTime: true }))],
  ];
  if (m.brand.client) meta.push([ui.preparedFor, esc(m.brand.client)]);
  if (m.brand.name) meta.push([ui.preparedBy, esc(m.brand.name)]);
  return `${head(ui.batchTitle, locale, safeColor(m.brand.color))}
<body>
<div class="page">
<header class="cover">
${brandBlock(m)}
<p class="doc-type">${esc(ui.batchTitle)}</p>
<h1>${esc(fill(ui.sitesHeading, { n: batch.totals.sites }))}</h1>
<dl class="meta">${meta.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>
</header>
<section>
<h2>${esc(ui.executiveSummary)}</h2>
${tiles(batch.totals.counts, locale)}
${notes ? `<div class="notes"><h3>${esc(ui.auditorNotes)}</h3>${notesToHtml(notes)}</div>` : ''}
</section>
<section>
<h2>${esc(ui.commonFindings)}</h2>
${common ? `<div class="wide scroll"><table><thead><tr><th style="width:8%">${esc(ui.priority)}</th><th>${esc(ui.check)}</th><th class="num" style="width:12%">${esc(ui.affectedSites)}</th><th style="width:40%">${esc(ui.sites)}</th></tr></thead><tbody>${common}</tbody></table></div>` : `<p>${esc(ui.noActions)}</p>`}
</section>
<section>
<h2>${esc(ui.perSite)}</h2>
<div class="wide scroll"><table><thead><tr><th>${esc(ui.site)}</th><th>${esc(ui.overall)}</th><th class="num">${esc(locale.status.issue)}</th><th class="num">${esc(locale.status.risk)}</th><th class="num">${esc(locale.status.recommendation)}</th><th>${esc(ui.certExpiry)}</th><th>${esc(ui.domainExpiry)}</th><th style="width:26%">${esc(ui.priorityActions)}</th></tr></thead><tbody>${siteRows}</tbody></table></div>
</section>
${failed}
${scopeSection(ui, locale)}
${footer(ui, batch.tool.version)}
</div>
</body>
</html>
`;
}
