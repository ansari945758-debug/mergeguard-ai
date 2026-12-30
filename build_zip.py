"""Rebuild mergeguard-ai.zip: gated demo in #try + subscription pricing. Idempotent."""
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
print('zip contents:')
for n in names:
    print(' ', n)
indexes = sorted(pkg.rglob('index.html'), key=lambda p: len(p.parts))
if not indexes:
    sys.exit('index.html not found in zip')
site = indexes[0].parent
print('site dir:', site)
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
if 'Private Audit' in html:
    html = html.replace('Free Scanner', 'Starter').replace('Private Audit', 'Pro')
    html = html.replace('Fix Pack', 'Team').replace('Team Pilot', 'Business')
    html = re.sub(r'\$0(?![\d.])', '$5/month', html)
    html = html.replace('$49', '$12/month').replace('$99', '$21/month').replace('$29', '$36/month')
    html = html.replace(BALLWOOL, GUMROAD).replace('Get full version', 'Subscribe on Gumroad')
    html = re.sub(r'<a\b[^>]*href=["\']#try["\'][^>]*>\s*Run free scan\s*</a>',
                  '<a href="' + GUMROAD + '">Subscribe on Gumroad</a>', html, flags=re.I)
# fix-up for partially transformed cards from earlier builds
html = html.replace('>Free<', '>Starter<').replace('/committer/mo', '')
html = re.sub(r'(>Pro<.{0,300}?)\$5/month', r'\g<1>$12/month', html, count=1, flags=re.S)
html = re.sub(r'(>Team<.{0,300}?)\$36/month', r'\g<1>$21/month', html, count=1, flags=re.S)
note = ('<p style="text-align:center;margin:24px auto">Subscription plans via Gumroad: '
        '<a href="' + GUMROAD + '">Starter $5/month, Pro $12/month, Team $21/month, Business $36/month</a>. '
        'Prefer one-time? <a href="' + BALLWOOL + '">Ballwool $29 one-time</a>.</p>')
if 'Ballwool $29 one-time' not in html:
    try_m = re.search(r'<section\b[^>]*id=["\']try["\'][^>]*>', html, re.I)
    html = html[:try_m.start()] + note + html[try_m.start():]
html = re.sub(r'<a\b[^>]*href=["\'][^"\']*order\.html[^"\']*["\'][^>]*>.*?</a>',
              '<a href="' + GUMROAD + '">Subscribe $5/month on Gumroad</a>', html, flags=re.S | re.I)
html = html.replace('$49', '$5/month').replace('$99', '$36/month')
html = html.replace('Order audit', 'Subscribe')
html_path.write_text(html)
final = html_path.read_text()
assert 'n8n.umirai.ai/webhook/mergeguard-lead' in final
assert 'id="gateUnlock" hidden' in final
assert final.find('id="try"') < final.find('mergeguard-lead-form')
for price in ['$5', '$12', '$21', '$36']:
    assert price in final, price
assert GUMROAD in final and BALLWOOL in final
assert '$49' not in final and '$99' not in final
for old in ['Private Audit', 'Fix Pack', 'Team Pilot']:
    assert old not in final, old
for f in ['scanner.py', 'scan.py', 'test_examples.py', 'agent_guard.py', 'compliance_audit.py']:
    compile((site / f).read_text(), f, 'exec')
out = root / 'mergeguard-ai.zip'
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for p in sorted(pkg.rglob('*')):
        if p.is_file():
            z.write(p, p.relative_to(pkg))
print('rebuilt', out, out.stat().st_size, 'bytes')
