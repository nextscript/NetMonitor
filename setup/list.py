# Schreibt die Dateiliste für das Deinstallieren: nur was das Setup selbst angelegt hat, wird gelöscht
import os,sys
root,out=sys.argv[1],sys.argv[2]; files=[];dirs=[]
for d,_,f in os.walk(root):
    r=os.path.relpath(d,root); dirs+= [] if r=='.' else [r]; files+=[os.path.normpath(os.path.join(r,x)) for x in f]
with open(out,'w',encoding='utf-8-sig') as o:
    for x in sorted(files): o.write(f'Delete {"/REBOOTOK " if x.endswith(".sys") else ""}"$INSTDIR\\{x}"\n')
    for x in sorted(dirs,key=len,reverse=True): o.write(f'RMDir {"/REBOOTOK " if x=="windivert" else ""}"$INSTDIR\\{x}"\n')
print(len(files),'Dateien')
