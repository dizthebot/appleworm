import re,sys,os
# flag: copy(SRC, P, LEN1) followed within 3 lines by P += LEN2 where LEN1 != LEN2
cp=re.compile(r'\b(bcopy|memcpy|SOCKADDR_COPY|memmove)\s*\((.*)\)\s*;')
root=sys.argv[1]; hits=0
for d,_,fs in os.walk(root):
    for f in fs:
        if not f.endswith(('.c','.cpp')): continue
        path=os.path.join(d,f)
        L=open(path,errors='ignore').read().split('\n')
        for i,l in enumerate(L):
            m=cp.search(l)
            if not m: continue
            args=[a.strip() for a in re.split(r',(?![^()]*\))',m.group(2))]
            if len(args)!=3: continue
            if m.group(1)=='bcopy': dst,ln=args[1],args[2]
            else: dst,ln=args[0],args[2]
            dst=dst.strip('() ')
            for j in range(i+1,min(i+4,len(L))):
                a=re.match(r'\s*'+re.escape(dst)+r'\s*\+=\s*(.*);',L[j])
                if a:
                    adv=a.group(1).strip()
                    if adv.replace(' ','')!=ln.replace(' ','') and 'ALIGN' not in adv:
                        hits+=1; print(f'{path}:{i+1}: copy_len={ln!r} advance={adv!r}')
                    break
print('HITS',hits)
