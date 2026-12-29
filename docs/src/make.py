import sys,os,shutil,re
D=sys.argv[1]; I=sys.argv[2] if len(sys.argv)>2 else D+"/img"; here=os.path.dirname(os.path.abspath(sys.argv[0])); D=D.rstrip('/'); t=open(here+'/template.md',encoding='utf-8').read(); n=t.count('§')
N=dict(de='Deutsch',en='English',es='Español',pl='Polski',el='Ελληνικά',fr='Français',it='Italiano',pt='Português',nl='Nederlands',tr='Türkçe',cs='Čeština',ro='Română',ru='Русский')
P=['netz','nachfrage','bandbreite','leitung','stabilitaet','wlan','dnstest','widget','dns','dns-regeln','widget-dns']; out={}
for l in N:
    r=open(f'{here}/{l}.txt',encoding='utf-8').read().rstrip('\n').split('\n'); assert len(r)==n and all(x.strip() for x in r),(l,len(r),n)
    nav=' · '.join(f'**{N[k]}**' if k==l else f'[{N[k]}](SHOWCASE.{k}.md)' for k in N); it=iter(r); s=re.sub('§',lambda m:next(it),t).replace('{nav}',nav).replace('{L}',l)
    for p in P: assert os.path.getsize(f'{I}/{l}/{p}.png')>3000 and f'img/{l}/{p}.png' in s
    out[l]=s
de=out['de']; sig=lambda s:[re.match(r'(#+|- |\d\. |\||!|<img|\*|\[|$)?',x).group(0) for x in s.split('\n')]
for l,s in out.items():
    if sig(s)!=sig(de): print('Aufbau weicht ab',l,[i for i,(a,b) in enumerate(zip(sig(s),sig(de))) if a!=b][:5])
    open(f'{D}/SHOWCASE.{l}.md','w',encoding='utf-8',newline='\n').write(s); os.makedirs(f'{D}/img/{l}',exist_ok=True)
    if I!=D+'/img':
      for p in P: shutil.copyfile(f'{I}/{l}/{p}.png',f'{D}/img/{l}/{p}.png')
r=re.sub(r'\]\(SHOWCASE\.','](docs/SHOWCASE.',out['en']).replace('](img/','](docs/img/').replace('src="img/','src="docs/img/') # README im Hauptordner = englische Fassung
open(f'{D}/../README.md','w',encoding='utf-8',newline='\n').write(r)
print('fertig',len(out),n)
