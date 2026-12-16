"""Render an analysis result as Markdown / HTML / JSON."""
import html
import json

from . import guidance, privacy


VERDICT_LABEL = {'confirm': 'CONFIRMED against the raw log', 'reject': 'REJECTED (not a real issue)', 'unsure': 'UNSURE - needs more checking'}


def _verdict(res, f):
    return (res.get('verdicts') or {}).get(f['id'])


def to_json(res):
    out = dict(res)
    vs = res.get('verdicts') or {}
    out['findings'] = [dict(f, verdict=vs.get(f['id'])) for f in res.get('findings', [])]
    out['case_pack'] = guidance.build(res, version=res.get('version'))
    return json.dumps(out, indent=2, default=str)


def _kb_md(r, indent='- '):
    """Markdown block for one kb_research result."""
    if not r:
        return []
    if r['status'] == 'none':
        L = [indent + '**%s KB research:** %s' % (r.get('vendor', 'Broadcom'), r['message'])]
        if r.get('searched'):
            L.append('  - Manual search phrase: `%s`' % r['searched'])
        return L
    L = [indent + '**%s KB research** (%s)' % (r.get('vendor', 'Broadcom'), r['message'])]
    for en in r['entries']:
        arts = '; '.join('[%s](%s) %s%s' % (a.get('label') or 'KB ' + a['id'], a['url'], a['title'], (' (seen %s)' % a['seen']) if a.get('seen') else '') for a in en['articles'][:4])
        L.append('  - **%s**%s: %s' % (en['topic'], (' _(related, matched by rule only)_' if en['precision'] == 'general' else (' _(synthetic scenario - not a resolved case)_' if en.get('synthetic') else ' _(from a resolved support case, anonymised)_') if en['precision'] == 'case-template' else ''), arts))
        if en.get('cause'):
            L.append('    - Cause: %s' % en['cause'])
        if en.get('resolution'):
            L.append('    - Resolution:')
            L += ['      %d. %s' % (i, x) for i, x in enumerate(en['resolution'], 1)]
        else:
            L.append('    - Resolution: not captured in the research summary - open the article.')
        if en.get('notes'):
            L.append('    - Note: %s' % en['notes'])
    if r.get('more'):
        L.append('  - ... and %d more related KB topic(s) in the JSON export.' % r['more'])
    return L


def _kb_html(r):
    if not r:
        return ''
    e = html.escape
    if r['status'] == 'none':
        return '<div class="kb"><b>%s KB research:</b> %s%s</div>' % (e(r.get('vendor', 'Broadcom')), e(r['message']), ' Manual search phrase: <code>%s</code>' % e(r['searched']) if r.get('searched') else '')
    h = ['<div class="kb"><b>%s KB research</b> <small>(%s)</small>' % (e(r.get('vendor', 'Broadcom')), e(r['message']))]
    for en in r['entries']:
        h.append('<div><b>%s</b>%s: %s' % (e(en['topic']), (' <i>(related, matched by rule only)</i>' if en['precision'] == 'general' else (' <i>(synthetic scenario - not a resolved case)</i>' if en.get('synthetic') else ' <i>(from a resolved support case, anonymised)</i>') if en['precision'] == 'case-template' else ''),
                                          '; '.join('<a href="%s">%s</a> %s%s' % (e(a['url']), e(a.get('label') or 'KB ' + a['id']), e(a['title']), (' <small>(seen %s)</small>' % e(a['seen'])) if a.get('seen') else '') for a in en['articles'][:4])))
        if en.get('cause'):
            h.append('<br>Cause: %s' % e(en['cause']))
        if en.get('resolution'):
            h.append('<ol>%s</ol>' % ''.join('<li>%s</li>' % e(x) for x in en['resolution']))
        else:
            h.append('<br>Resolution: not captured in the research summary - open the article.')
        if en.get('notes'):
            h.append('<br><small>Note: %s</small>' % e(en['notes']))
        h.append('</div>')
    h.append('</div>')
    return ''.join(h)


KB_FOOTER_VATES = ('KB research is matched from the LogLens KB library, a dated snapshot of public Vates / XCP-ng / Xen Orchestra pages seen in web-search results '
                  '(summaries, not article text; not a live search). Open each page and confirm it applies to your exact version before acting.')
KB_FOOTER = ('KB research is matched from the LogLens KB library, a dated snapshot of Broadcom knowledge-base research '
             '(summaries, not article text; not a live search). Open each article and confirm it applies to your exact build before acting.')


def _footer(res):
    return KB_FOOTER_VATES if (res.get('kb_library') or {}).get('vendor') == 'Vates/XCP-ng' else KB_FOOTER


def to_markdown(res, case_pack=None):
    w = res['window']
    L = ['# Log analysis report', '',
         '- **Bundle:** %s  (%s)' % (res['bundle'], ', '.join(res['products'])),
         '- **Customer issue:** %s' % (res['issue'] or '_not provided_'),
         '- **Incident time:** %s (%s)' % (w['anchor'], w['anchor_source']),
         '- **Analysis window:** %s -> %s  (-%sh / +%sh)' % (w['start'], w['end'], w['before_h'], w['after_h']),
         '']
    st = res['stats']
    L += ['**Noise removed:** scanned %s lines in %s files; %s were inside the window, %s outside it '
          '(%s error-level lines ignored as out-of-window).' % (
              st.get('lines_total', 0), st.get('files_scanned', 0), st.get('lines_in_window', 0),
              st.get('lines_outside_window', 0), st.get('errors_outside_window', 0)), '']
    L.append('## Ranked findings')
    if not res['findings']:
        L.append('_No significant findings inside the window. Widen the window or check the incident time._')
    for i, f in enumerate(res['findings'], 1):
        kb = ' · KB %s' % f['kb'] if f.get('kb') else ''
        L += ['', '### %d. %s  `score %s · %s · %s`%s' % (i, f['title'], f['score'], f['confidence'], f['severity'], kb),
              '- %s occurrences, first %s, last %s' % (f['count'], f['first_seen'], f['last_seen'])]
        v = _verdict(res, f)
        L.append('- **Reviewer verdict:** %s%s' % (VERDICT_LABEL[v['v']] if v else 'not reviewed yet', (' - ' + v['note']) if v and v.get('note') else ''))
        if f.get('root_of'):
            L.append('- _Earlier warning that likely explains:_ %s' % f['root_of'])
        if f.get('symptom_of'):
            L.append('- _Likely a downstream symptom of:_ %s' % f['symptom_of'])
        if f.get('advice'):
            L.append('- **Next step:** %s' % f['advice'])
        for x in f.get('scsi') or []:
            L.append('- **SCSI decoded:** `%s` - %s' % (x['raw'], x['summary']))
        for x in f.get('mce') or []:
            L.append('- **MCE decoded:** `%s` - %s' % (x['status'], x['summary']))
        if f.get('search'):
            L.append('- KB search phrase: `%s`' % f['search'])
        for s in f['samples'][:3]:
            L += ['', '  `%s:%s`' % (s['file'], s['line']), '  ```', '  ' + s['text'], '  ```']
        kbl = _kb_md(f.get('kb_research'))
        if kbl:
            L += [''] + kbl
    if res.get('sequence'):
        L += ['', '## Event sequence (first seen)']
        for s in res['sequence']:
            L.append('- %s - %s' % (s['time'], s['title']))
    if res.get('report_findings'):
        L += ['', '## %s findings' % ' / '.join(dict.fromkeys(rf['source'] for rf in res['report_findings']))]
        for rf in res['report_findings']:
            L.append('- [%s] %s%s - score %s%s' % (rf['source'], rf['title'], ' (KB %s)' % rf['kb'] if rf.get('kb') else '',
                                                   rf['score'], ' **stale - outside window**' if rf.get('stale') else ''))
            if rf.get('kb_research') and rf['kb_research']['status'] == 'none':
                L.append('  - Broadcom KB research: %s' % rf['kb_research']['message'])
    L += [''] + guidance.to_markdown(case_pack or guidance.build(res, version=res.get('version'))).rstrip().splitlines()
    L += ['', '---', '_%s_' % _footer(res)]
    return '\n'.join(L) + '\n'


def to_html(res):
    e = html.escape
    w = res['window']
    parts = ['<!doctype html><meta charset="utf-8"><title>Log analysis report</title>'
             '<style>body{font:14px/1.5 system-ui,sans-serif;max-width:980px;margin:24px auto;padding:0 16px;color:#1b1f24}'
             'h1{font-size:22px}.f{border:1px solid #d0d7de;border-radius:8px;padding:12px 14px;margin:12px 0}'
             '.b{display:inline-block;padding:1px 8px;border-radius:10px;background:#eaeef2;font-size:12px;margin-left:6px}'
             'pre{background:#f6f8fa;padding:8px;overflow:auto;border-radius:6px;font-size:12px}'
             '.crit{border-left:4px solid #cf222e}.high{border-left:4px solid #bc4c00}.medium{border-left:4px solid #9a6700}.low{border-left:4px solid #6e7781}'
             '.stale{opacity:.6}.kb{margin-top:8px;padding:8px;background:#f6f8fa;border-radius:6px;font-size:13px}</style>']
    parts.append('<h1>Log analysis report</h1>')
    parts.append('<p><b>Bundle:</b> %s (%s)<br><b>Issue:</b> %s<br><b>Incident time:</b> %s (%s)<br><b>Window:</b> %s &rarr; %s</p>' % (
        e(res['bundle']), e(', '.join(res['products'])), e(res['issue'] or 'not provided'), e(str(w['anchor'])),
        e(w['anchor_source']), e(str(w['start'])), e(str(w['end']))))
    st = res['stats']
    parts.append('<p><b>Noise removed:</b> %s lines scanned, %s in window, %s outside; %s out-of-window error lines ignored.</p>' % (
        st.get('lines_total', 0), st.get('lines_in_window', 0), st.get('lines_outside_window', 0), st.get('errors_outside_window', 0)))
    for i, f in enumerate(res['findings'], 1):
        cls = {'critical': 'crit', 'error': 'high'}.get(f['severity'], f['severity'])
        parts.append('<div class="f %s"><b>%d. %s</b><span class="b">score %s</span><span class="b">%s</span>%s'
                     % (e(cls), i, e(f['title']), f['score'], e(f['confidence']),
                        '<span class="b">KB %s</span>' % e(str(f['kb'])) if f.get('kb') else ''))
        parts.append('<br>%s occurrences &middot; first %s &middot; last %s' % (f['count'], e(str(f['first_seen'])), e(str(f['last_seen']))))
        v = _verdict(res, f)
        parts.append('<br><b>Reviewer verdict:</b> %s%s' % (e(VERDICT_LABEL[v['v']]) if v else 'not reviewed yet', (' &mdash; ' + e(v['note'])) if v and v.get('note') else ''))
        if f.get('root_of'):
            parts.append('<br><i>Earlier warning that likely explains: %s</i>' % e(f['root_of']))
        if f.get('symptom_of'):
            parts.append('<br><i>Likely a downstream symptom of: %s</i>' % e(f['symptom_of']))
        if f.get('advice'):
            parts.append('<br><b>Next step:</b> %s' % e(f['advice']))
        for x in f.get('scsi') or []:
            parts.append('<br><b>SCSI decoded:</b> <code>%s</code> - %s' % (e(x['raw']), e(x['summary'])))
        for x in f.get('mce') or []:
            parts.append('<br><b>MCE decoded:</b> <code>%s</code> - %s' % (e(x['status']), e(x['summary'])))
        for s in f['samples'][:3]:
            parts.append('<pre>%s:%s\n%s</pre>' % (e(s['file']), s['line'], e(s['text'])))
        parts.append(_kb_html(f.get('kb_research')))
        parts.append('</div>')
    for rf in res.get('report_findings', []):
        parts.append('<div class="f %s"><b>[%s] %s</b>%s</div>' % ('stale' if rf.get('stale') else '', e(rf['source']), e(rf['title']),
                                                                     ' (stale, outside window)' if rf.get('stale') else ''))
    parts.append('<div class="f"><pre>%s</pre></div>' % e(guidance.to_markdown(guidance.build(res, version=res.get('version')))))
    parts.append('<p><small>%s</small></p>' % e(_footer(res)))
    return ''.join(parts)


def render(res, fmt, redact=False, mask_ips=True, terms=()):
    """Render `res` as md / json / html; with redact=True emails, secrets, links, IPs and `terms` are masked first.
    Returns (text, redaction_categories)."""
    body = {'md': to_markdown, 'json': to_json, 'html': to_html}[fmt](res)
    if not redact:
        return body, ()
    return privacy.redact(body, mask_ips=mask_ips, extra_terms=terms)
