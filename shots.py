# Fügt je zwei Bildschirmfotos zusammen: python shots.py <Ordner/Präfix> <Nummern...>
import sys
from PIL import Image
p,n=sys.argv[1],sys.argv[2:]
for k in range(0,len(n),2):
    a=[Image.open(f'{p}{i}.png').convert('RGB') for i in n[k:k+2]]; o=Image.new('RGB',(a[0].width,a[0].height*len(a)))
    for i,x in enumerate(a): o.paste(x,(0,i*x.height))
    o.save(f'{p}_{"_".join(n[k:k+2])}.png')
