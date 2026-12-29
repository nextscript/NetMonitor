"""Vergleicht die Sprachpakete in lang/ mit den tr()-Texten im Quelltext.
Aufruf: python langcheck.py [--write]   (--write ergänzt fehlende Texte leer und entfernt überholte)"""
import glob, json, os, re, sys
os.chdir(os.path.dirname(os.path.abspath(__file__))); sys.stdout.reconfigure(encoding='utf-8')
LIT = r'"(?:[^"\\]|\\.)*"'
QT = ['&Yes', 'Cancel', 'Discard']  # Knöpfe, die Qt selbst beschriftet

def source():
    keys = {}
    for f in sorted(glob.glob('src/*.cpp') + glob.glob('src/*.h')):
        s = open(f, encoding='utf-8').read()
        for m in re.finditer(r'(?:\btr\(|\bQT_TR_NOOP\(|\bQT_TRANSLATE_NOOP\(\s*"QObject",)\s*((?:' + LIT + r'\s*)+)', s):
            t = ''.join(x[1:-1] for x in re.findall(LIT, m.group(1)))
            keys.setdefault(re.sub(r'\\(.)', lambda c: {'n': '\n', 't': '\t'}.get(c[1], c[1]), t), f)
    for q in QT: keys.setdefault(q, 'Qt')
    return keys

def marks(s): return sorted(set(x.replace('L', '') for x in re.findall(r'%L?[1-9]', s)))

if __name__ == '__main__':
    keys, bad = source(), 0
    for f in sorted(glob.glob('lang/*.json')):
        d = json.load(open(f, encoding='utf-8-sig')); t = d['texts']
        miss = [k for k in keys if not t.get(k)]; old = [k for k in t if k not in keys]; ph = [k for k in keys if t.get(k) and marks(k) != marks(t[k])]
        # Leerzeichen und Umbrüche am Rand gehören zum Satzbau
        edge = [k for k in keys if t.get(k) and t[k][0] not in ',.;' and (k[:1].isspace(), k[-1:].isspace()) != (t[k][:1].isspace(), t[k][-1:].isspace())]
        print(f'{f}: {len(keys) - len(miss)} von {len(keys)} Texten')
        for name, l in (('fehlt', miss), ('überholt', old), ('Platzhalter', ph), ('Rand', edge)):
            for k in l: print(f'   {name}: {k!r}' + (f' -> {t[k]!r}' if t.get(k) else ''))
        bad += len(miss) + len(old) + len(ph) + len(edge)
        if '--write' in sys.argv and (miss or old):
            d['texts'] = {k: t.get(k, '') for k in keys}
            json.dump(d, open(f, 'w', encoding='utf-8', newline='\n'), ensure_ascii=False, indent=1)
    sys.exit(bad > 0)
