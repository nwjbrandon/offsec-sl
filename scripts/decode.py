import sys,re,html,json
def rev(v):
    # astro serialization: [type, value]; 0=plain,1=array
    if isinstance(v,list) and len(v)==2 and isinstance(v[0],int):
        t,val=v
        if t==0:
            if isinstance(val,dict): return {k:rev(x) for k,x in val.items()}
            return val
        if t==1: return [rev(x) for x in val]
        return val
    if isinstance(v,dict): return {k:rev(x) for k,x in v.items()}
    return v
s=open(sys.argv[1],encoding='utf-8').read()
out={}
for m in re.finditer(r'<astro-island[^>]*component-url="([^"]+)"[^>]*props=\'([^\']*)\'',s):
    name=m.group(1).split('/')[-1].split('.')[0]
    props=rev(json.loads(html.unescape(m.group(2))))
    out.setdefault(name,[]).append(props)
print(json.dumps(out,indent=1,ensure_ascii=False))
