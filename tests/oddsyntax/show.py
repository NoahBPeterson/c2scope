"""show.py DIR CFG,MUTATION,FUNCTION ..: a pair's verdict both ways and its differing instructions (C2_BUILD as for run.py)."""
import sys,difflib,os; sys.path[:0]=['tests/oddsyntax','tools']; import check as K, neartriage as N
def t(x): return x[0]+' '+', '.join('L%s'%o[1] if o[0]=='T' else str(o[1]) if o[0] in 'ri' else '[%s]'%'+'.join(str(z) for z in(o[1],o[2] and '%s*%d'%(o[2],o[3]),o[4]) if z not in(None,0)) for o in x[1])
for q in sys.argv[2:]:
    c,m,f=q.split(','); d=sys.argv[1]; A=K.load('%s/%s/base.obj'%(d,c))[f]; B=K.load('%s/%s/%s.obj'%(d,c,m))[f]
    s=f if c[5]=='-' and c[6]=='O' else '_'+f; r=N.triage(N.read_obj('%s/%s/base.obj'%(d,c),s)[0],N.read_obj('%s/%s/%s.obj'%(d,c,m),s)[0]); v=N.triage(N.read_obj('%s/%s/%s.obj'%(d,c,m),s)[0],N.read_obj('%s/%s/base.obj'%(d,c),s)[0])
    print('=====',q,r['class'],r.get('sub'),'| reversed',v['class'],'|',' ## '.join(r['detail'])[:420])
    a,b=map(lambda L:[t(x) for x in L],(A,B)); w=lambda L:[__import__('re').sub(r'\bL\d+','L',x) for x in L]; k=0
    for op,i,j,g,h in difflib.SequenceMatcher(None,w(a),w(b),False).get_opcodes():
        if op!='equal' and k<14:
            for z in range(max(j-i,h-g)): k+=1; print('   %4s %-44s| %4s %s'%(i+z if i+z<j else '',a[i+z] if i+z<j else '',g+z if g+z<h else '',b[g+z] if g+z<h else '')) if k<15 else 0
