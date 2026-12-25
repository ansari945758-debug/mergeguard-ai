"""Rebuild mergeguard-ai.zip with modules 1-4 + lead form. Idempotent."""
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
for f in ['agent_guard.py', 'compliance_audit.py', 'README.md', 'lead-form.html']:
    shutil.copy(root / f, site / f)
    if site != pkg:
        shutil.copy(root / f, pkg / f)
form = (root / 'lead-form.html').read_text()
html_path = indexes[0]
html = html_path.read_text(errors='ignore')
html = re.sub(r'<!-- mergeguard-lead-form -->.*?<!-- /mergeguard-lead-form -->', '', html, flags=re.S)
if '</body>' in html.lower():
    i = html.lower().rfind('</body>')
    html = html[:i] + form + html[i:]
else:
    html = html + form
html_path.write_text(html)
assert 'n8n.umirai.ai/webhook/mergeguard-lead' in html_path.read_text()
for f in ['agent_guard.py', 'compliance_audit.py']:
    compile((site / f).read_text(), f, 'exec')
out = root / 'mergeguard-ai-new.zip'
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for p in sorted(pkg.rglob('*')):
        if p.is_file() and '__pycache__' not in p.parts:
            z.write(p, p.relative_to(pkg))
shutil.move(out, src)
shutil.copy(src, root / 'mergeguard-ai-modules1-4.zip')
print('rebuilt', src, src.stat().st_size, 'bytes')
