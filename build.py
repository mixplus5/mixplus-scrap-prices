import json, re, sys

def esc_js_template(s: str) -> str:
    return s.replace('\\', '\\\\').replace('`', '\\`').replace('${', '\\${')

idx = open('index.html', encoding='utf-8').read()
adm = open('admin.html', encoding='utf-8').read()
prices = json.load(open('prices.json', encoding='utf-8'))
src = open('worker.src.js', encoding='utf-8').read()

out = src.replace('__INDEX_HTML__', esc_js_template(idx))
out = out.replace('__ADMIN_HTML__', esc_js_template(adm))
out = out.replace('__DEFAULT_PRICES__', json.dumps(prices, ensure_ascii=False))
open('worker.js', 'w', encoding='utf-8').write(out)
print('worker.js bytes', len(out.encode('utf-8')))
