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
# --- idempotency: strip previous injections ---
html = re.sub(r'<!-- mergeguard-lead-form -->.*?<!-- /mergeguard-lead-form -->', '', html, flags=re.S)
html = re.sub(r'<div id="gateUnlock"[^>]*>(.*?)</div>', r'\1', html, flags=re.S)
# --- gate the direct scanner download behind the email form ---
if '[hidden]{display:none!important}' not in html:
    html = html.replace('</head>', '<style>[hidden]{display:none!important}</style></head>', 1)
anchor = re.compile(r'<a\b[^>]*href=["\'][^"\']*scanner\.py[^"\']*["\'][^>]*>.*?</a>', re.S | re.I)
m = anchor.search(html)
if not m:
    sys.exit('scanner.py download anchor not found')
html = html[:m.start()] + '<div id="gateUnlock" hidden>' + m.group(0) + '</div>' + html[m.end():]
html = anchor.sub('', html, count=0) if False else html
# remove any other ungated scanner.py anchors outside gateUnlock
parts = html.split('id="gateUnlock"', 1)
if len(parts) == 2:
    head, tail = parts
    head = anchor.sub('', head)
    # tail: keep first anchor (the gated one), drop later ones
    first = anchor.search(tail)
    if first:
        tail = tail[:first.end()] + anchor.sub('', tail[first.end():])
    html = head + 'id="gateUnlock"' + tail
html = html.replace('Download free scanner and run it locally on a file or folder. No upload, no signup.', 'Enter your work email to unlock the free scanner download. Run it locally on a file or folder. No code upload.')
# --- email form inside #try ---
try_m = re.search(r'<section\b[^>]*id=["\']try["\'][^>]*>', html, re.I)
if not try_m:
    sys.exit('#try section not found')
html = html[:try_m.end()] + form + html[try_m.end():]
# --- subscription pricing $5/$12/$21/$36, Gumroad CTA + Ballwool one-time ---
def card(name, price, blurb):
    return ('<div style="border:1px solid #d0d7de;border-radius:16px;padding:24px;text-align:left">'
            '<h3>' + name + '</h3><p style="font-size:32px;margin:8px 0"><strong>$' + price + '</strong>/month</p>'
            '<p>' + blurb + '</p>'
            '<p><a href="' + GUMROAD + '" style="display:inline-block;padding:12px 20px;border-radius:10px;background:#111;color:#fff;text-decoration:none">Subscribe on Gumroad</a></p></div>')
pricing = ('<section id="pricing" style="max-width:1100px;margin:48px auto;padding:0 20px;text-align:center">'
           '<h2>Pricing</h2><p>Subscription plans via Gumroad. Cancel anytime.</p>'
           '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px">'
           + card('Starter', '5', 'Monthly scanner updates and new security rules.')
           + card('Pro', '12', 'Everything in Starter, plus priority support.')
           + card('Team', '21', 'Everything in Pro, for small teams shipping AI code.')
           + card('Business', '36', 'Everything in Team, with priority review support.')
           + '</div>'
           '<p style="margin-top:20px">Prefer one-time? Get the full bundle once on '
           '<a href="' + BALLWOOL + '">Ballwool ($29 one-time)</a>.</p></section>')
html, n = re.subn(r'<section\b[^>]*id=["\']pricing["\'][^>]*>.*?(?=<section\b|<footer\b|</body>)', pricing, html, count=1, flags=re.S | re.I)
if n == 0:
    i = html.lower().rfind('</body>')
    html = html[:i] + pricing + html[i:] if i != -1 else html + pricing
# --- remove old $49/$99 offers and order-audit CTAs ---
html = re.sub(r'<a\b[^>]*href=["\'][^"\']*order\.html[^"\']*["\'][^>]*>.*?</a>',
              '<a href="' + GUMROAD + '">Subscribe $5/month on Gumroad</a>', html, flags=re.S | re.I)
html = html.replace('$49', '$5/month').replace('$99', '$36/month')
html = html.replace('49 private', 'subscription').replace('Order audit', 'Subscribe')
html_path.write_text(html)
final = html_path.read_text()
assert 'n8n.umirai.ai/webhook/mergeguard-lead' in final
assert 'id="gateUnlock" hidden' in final
assert final.find('id="try"') < final.find('mergeguard-lead-form') < final.find('id="pricing"')
for price in ['$5', '$12', '$21', '$36']:
    assert price in final, price
assert GUMROAD in final and BALLWOOL in final
assert '$49' not in final and '$99' not in final
for f in ['scanner.py', 'scan.py', 'test_examples.py', 'agent_guard.py', 'compliance_audit.py']:
    compile((site / f).read_text(), f, 'exec')
out = root / 'mergeguard-ai.zip'
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for p in sorted(pkg.rglob('*')):
        if p.is_file():
            z.write(p, p.relative_to(pkg))
print('rebuilt', out, out.stat().st_size, 'bytes')
