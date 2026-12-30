"""Rebuild mergeguard-ai.zip: gated demo in #try + duration pricing. Idempotent."""
import pathlib, re, shutil, sys, zipfile
root = pathlib.Path('.')
src = root / 'mergeguard-ai.zip'
pkg = root / 'pkg'
if pkg.exists():
    shutil.rmtree(pkg)
pkg.mkdir()
with zipfile.ZipFile(src) as z:
    names = z.namelist()
    z.extractall(pkg)
indexes = sorted(pkg.rglob('index.html'), key=lambda p: len(p.parts))
if not indexes:
    sys.exit('index.html not found in zip')
site = indexes[0].parent
FILES = ['scanner.py', 'scan.py', 'test_examples.py', 'agent_guard.py', 'compliance_audit.py', 'README.md', 'lead-form.html']
for f in FILES:
    shutil.copy(root / f, site / f)
    if site != pkg:
        shutil.copy(root / f, pkg / f)
form = (root / 'lead-form.html').read_text()
html_path = indexes[0]
html = html_path.read_text(errors='ignore')
GUMROAD = 'https://ansariverse6.gumroad.com/l/mergeguard-ai-subscription'
BALLWOOL = 'https://ballwool.com/products/571205/mergeguard-ai-ai-code-security-scanner-for-python'
html = re.sub(r'<!-- mergeguard-lead-form -->.*?<!-- /mergeguard-lead-form -->', '', html, flags=re.S)
html = re.sub(r'<div id="gateUnlock"[^>]*>(.*?)</div>', r'\1', html, flags=re.S)
if '[hidden]{display:none!important}' not in html:
    html = html.replace('</head>', '<style>[hidden]{display:none!important}</style></head>', 1)
anchor = re.compile(r'<a\b[^>]*href=["\'][^"\']*scanner\.py[^"\']*["\'][^>]*>.*?</a>', re.S | re.I)
m = anchor.search(html)
if not m:
    sys.exit('scanner.py download anchor not found')
html = html[:m.start()] + '<div id="gateUnlock" hidden>' + m.group(0) + '</div>' + html[m.end():]
parts = html.split('id="gateUnlock"', 1)
if len(parts) == 2:
    head, tail = parts
    head = anchor.sub('', head)
    first = anchor.search(tail)
    if first:
        tail = tail[:first.end()] + anchor.sub('', tail[first.end():])
    html = head + 'id="gateUnlock"' + tail
for old in ['Download free scanner and run it locally on a file or folder. No upload, no signup.',
            'Download the free scanner and run it locally on a file or folder. No upload, no signup.',
            'Download the free scanner, run it on any repo, see your score.']:
    html = html.replace(old, 'Enter your work email above to unlock the free scanner download. Run it locally. No code upload.')
try_m = re.search(r'<section\b[^>]*id=["\']try["\'][^>]*>', html, re.I)
if not try_m:
    sys.exit('#try section not found')
html = html[:try_m.end()] + form + html[try_m.end():]
pat = re.compile(r'<section\b[^>]*id=["\']pricing["\'][^>]*>.*?(?=<section\b[^>]*id=["\']try["\']|<footer\b|</body>)', re.S | re.I)
html, removed = pat.subn('', html)
print('removed appended pricing sections:', removed)
for old, new in [('Free Scanner', '1 Month'), ('Private Audit', '3 Months'), ('Fix Pack', '6 Months'),
                 ('Team Pilot', '12 Months'), ('Starter', '1 Month'), ('>Free<', '>1 Month<'),
                 ('>Pro<', '>3 Months<'), ('>Team<', '>6 Months<'), ('>Business<', '>12 Months<')]:
    html = html.replace(old, new)
html = re.sub(r'(>1 Month<.{0,300}?)\$\d+(?:/month)?', r'\g<1>$5', html, count=1, flags=re.S)
html = re.sub(r'(>3 Months<.{0,300}?)\$\d+(?:/month)?', r'\g<1>$12', html, count=1, flags=re.S)
html = re.sub(r'(>6 Months<.{0,300}?)\$\d+(?:/month)?', r'\g<1>$21', html, count=1, flags=re.S)
html = re.sub(r'(>12 Months<.{0,300}?)\$\d+(?:/month)?(?:/committer/mo)?', r'\g<1>$36', html, count=1, flags=re.S)
html = html.replace('/committer/mo', '')
for old, new in [
    ('Scanner + 20 checks', 'Full MergeGuard AI tool access for 1 month.'),
    ('Private report + fix guidance', 'Full MergeGuard AI tool access for 3 months.'),
    ('Scanner + all modules + priority', 'Full MergeGuard AI tool access for 6 months.'),
    ('Full tool for your team', 'Full MergeGuard AI tool access for 12 months.'), ('Free scanner download, no card required', 'Full MergeGuard AI tool access for 1 month.'), ('Unlimited scans, all rules, email support', 'Full MergeGuard AI tool access for 3 months.'), ('Everything in Pro, team dashboard, priority support', 'Full MergeGuard AI tool access for 6 months.'), ('Everything in Team, audit reports, onboarding', 'Full MergeGuard AI tool access for 12 months.'), ('CLI scanner + browser demo, secret and injection rules, JSON report.', 'Full MergeGuard AI tool access for 1 month.'), ('Human-reviewed audit of your AI-generated code with a written findings report.', 'Full MergeGuard AI tool access for 3 months.'), ('Audit plus ready-to-apply patches for the issues found.', 'Full MergeGuard AI tool access for 6 months.'), ('Scanner rollout, custom rules, and team training for your repo.', 'Full MergeGuard AI tool access for 12 months.')]:
    html = html.replace(old, new)
html = html.replace(BALLWOOL, GUMROAD)
html = re.sub(r'<a\b[^>]*href=["\']#try["\'][^>]*>\s*Run free scan\s*</a>',
              '<a href="' + GUMROAD + '">Subscribe on Gumroad</a>', html, flags=re.I)
html = html.replace('Get full version', 'Subscribe on Gumroad')
note = ('<p style="text-align:center;margin:24px auto">Same MergeGuard AI tool, choose duration on Gumroad: '
        '<a href="' + GUMROAD + '">1 month $5, 3 months $12, 6 months $21, 12 months $36</a>. '
        'Prefer one-time? <a href="' + BALLWOOL + '">Ballwool $29 one-time</a>.</p>')
html = re.sub(r'<p[^>]*>Same MergeGuard AI tool, choose duration.*?</p>', '', html, flags=re.S); html = re.sub(r'<p[^>]*>Subscription plans via Gumroad:.*?</p>', note, html, flags=re.S)
if 'Same MergeGuard AI tool, choose duration' not in html:
    try_m = re.search(r'<section\b[^>]*id=["\']try["\'][^>]*>', html, re.I)
    html = html[:try_m.start()] + note + html[try_m.start():]
html = re.sub(r'<a\b[^>]*href=["\'][^"\']*order\.html[^"\']*["\'][^>]*>.*?</a>',
              '<a href="' + GUMROAD + '">Subscribe from $5 on Gumroad</a>', html, flags=re.S | re.I)
html = html.replace('CLI scanner, GitHub Action, 12 rules, JSON report.', 'Full MergeGuard AI tool access for 1 month.').replace('Human-reviewed report, prioritized fixes, Health Score, 48-hour delivery.', 'Full MergeGuard AI tool access for 3 months.').replace('Audit + step-by-step fix guidance + re-scan after fixes.', 'Full MergeGuard AI tool access for 6 months.').replace('Ongoing PR gating for teams. 5-seat minimum, 14-day no-card pilot on one repo.', 'Full MergeGuard AI tool access for 12 months.'); html = html.replace('Subscribe $5/month on Gumroad', 'Subscribe from $5 on Gumroad')
html = html.replace('Subscribe $5/month','Subscribe 1 month $5').replace('Subscribe $12/month','Subscribe 3 months $12').replace('Subscribe $21/month','Subscribe 6 months $21').replace('Subscribe $36/month','Subscribe 12 months $36').replace('$5/month','$5').replace('$12/month','$12').replace('$21/month','$21').replace('$36/month','$36'); html = html.replace('$49','$5').replace('$99', '$36').replace('Order audit', 'Subscribe')
html = html.replace('$49','$5').replace('$99','$12'); html=re.sub(r'(>6 Months<.{0,600}?)Subscribe from \$5 on Gumroad',r'\g<1>Subscribe 6 months $21 on Gumroad',html,count=1,flags=re.S); html=re.sub(r'(>12 Months<.{0,600}?)Subscribe from \$5 on Gumroad',r'\g<1>Subscribe 12 months $36 on Gumroad',html,count=1,flags=re.S); html=html.replace('Full MergeGuard AI tool access for 1 month.','Full MergeGuard AI tool access for 1 month.<br><a href="'+GUMROAD+'">Subscribe 1 month $5 on Gumroad</a>',1) if 'Subscribe 1 month $5' not in html else html; html=html.replace('</head>','<style>a[href*="gumroad.com/l/mergeguard"]{display:inline-block;background:linear-gradient(90deg,#7c3aed,#0891b2);color:#fff!important;text-decoration:none!important;padding:10px 18px;border-radius:10px;font-weight:700;margin:8px 4px;line-height:1.3}</style></head>',1) if 'gumroad.com/l/mergeguard"]{display' not in html else html; html_path.write_text(html)
final = html_path.read_text()
assert 'n8n.umirai.ai/webhook/mergeguard-lead' in final
assert 'id="gateUnlock" hidden' in final
assert final.find('id="try"') < final.find('mergeguard-lead-form')
for s in ['1 Month', '3 Months', '6 Months', '12 Months', '$5', '$12', '$21', '$36', 'Same MergeGuard AI tool']:
    assert s in final, s
for old in ['>Starter<', '>Pro<', '>Team<', '>Business<', 'Private Audit', 'Fix Pack', 'Team Pilot', '$49', '$99']:
    assert old not in final, old
assert GUMROAD in final and BALLWOOL in final
for f in ['scanner.py', 'scan.py', 'test_examples.py', 'agent_guard.py', 'compliance_audit.py']:
    compile((site / f).read_text(), f, 'exec')
out = root / 'mergeguard-ai.zip'
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for p in sorted(pkg.rglob('*')):
        if p.is_file():
            z.write(p, p.relative_to(pkg))
print('rebuilt', out, out.stat().st_size, 'bytes')
