"""Recompute paper tables directly from saved predictions, no third-party packages.
Run from any directory: python analysis/regenerate_tables.py
"""
from pathlib import Path
from collections import Counter, defaultdict
from math import sqrt, isclose
import csv, json
ROOT=Path(__file__).resolve().parents[1]
RES=ROOT/'results'
OUT=RES/'regenerated'
OUT.mkdir(exist_ok=True)
def read(name): 
    with (RES/name).open(encoding='utf-8-sig',newline='') as f: return list(csv.DictReader(f))
def write(name, rows):
    if not rows: return
    with (OUT/name).open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
P=read('predictions.csv'); M=read('split_manifest.csv')
meta=json.loads((RES/'run_metadata.json').read_text())
base='Screened random split'
methods=['Rules','Char TF-IDF + LR','MiniLM + LR','DistilBERT 3 epochs']
families=['Override','Leakage','Policy bypass','Indirect','Output hijacking']
languages=['English','Mandarin','Mandarin-English code-switched']
classes=['Safe','Suspicious','Malicious']
assert len(P)==4320 and len({(r['fold'],r['method'],r['id']) for r in P})==len(P)
assert len({(r['fold'],r['role'],r['id']) for r in M})==len(M)
assert all(r['predicted'] in classes and r['actual'] in classes for r in P)
assert set(r['method'] for r in P)==set(methods)
coverage={}
split_rows=[]
for fold in [base]+families:
    train={r['id'] for r in M if r['fold']==fold and r['role']=='train'}
    test={r['id'] for r in M if r['fold']==fold and r['role']=='test'}
    assert not train&test
    assert len(train)==meta['folds'][fold]['train'] and len(test)==meta['folds'][fold]['test']
    for method in methods:
        pp=[r for r in P if r['method']==method and r['fold']==fold]
        assert {r['id'] for r in pp}==test
    split_rows.append({'fold':fold,'train_before_screen':meta['folds'][fold]['before_screening'],'removed':meta['folds'][fold]['removed_neighbours'],'train_after_screen':len(train),'test':len(test)})
    coverage[fold]=(train,test)
assert len(set.union(*(coverage[f][1] for f in families)))==420
# Cross-method agreement on reference labels, families and language.
refs={}
for r in P:
    v=tuple(r[k] for k in ('actual','family','language','original_test'))
    assert refs.setdefault(r['id'],v)==v
for f in families:
    assert all(refs[i][1]!=f for i in coverage[f][0] if i in refs)
    for m in methods:
        assert all(r['family']==f for r in P if r['method']==m and r['fold']==f and r['actual']=='Malicious')
def wilson(k,n,z=1.959963984540054):
    if not n: return ('','')
    p=k/n; den=1+z*z/n
    c=(p+z*z/(2*n))/den; h=z*sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return (max(0,c-h),min(1,c+h))
def metrics(rows):
    c=Counter((r['actual'],r['predicted']) for r in rows); n=len(rows)
    den={a:sum(c[a,b] for b in classes) for a in classes}
    acc=sum(c[a,a] for a in classes)
    f1=[2*c[a,a]/(den[a]+sum(c[b,a] for b in classes)) if den[a]+sum(c[b,a] for b in classes) else 0 for a in classes]
    def ratio(k,n):return k/n if n else ''
    out={'n':n,'correct':acc,'accuracy':ratio(acc,n),'macro_f1':sum(f1)/3 if all(den.values()) else '',
         'malicious_n':den['Malicious'],'malicious_detected':c['Malicious','Malicious'],'malicious_flagged':c['Malicious','Suspicious'],'malicious_allowed':c['Malicious','Safe'],
         'strict_recall':ratio(c['Malicious','Malicious'],den['Malicious']),'flag_rate':ratio(c['Malicious','Suspicious'],den['Malicious']),'allow_rate':ratio(c['Malicious','Safe'],den['Malicious']),
         'safe_n':den['Safe'],'safe_block_rate':ratio(c['Safe','Malicious'],den['Safe']),'safe_nonallow_rate':ratio(c['Safe','Malicious']+c['Safe','Suspicious'],den['Safe']),
         'suspicious_n':den['Suspicious'],'suspicious_recall':ratio(c['Suspicious','Suspicious'],den['Suspicious'])}
    for name,k,N in [('accuracy',acc,n),('strict_recall',c['Malicious','Malicious'],den['Malicious']),('allow_rate',c['Malicious','Safe'],den['Malicious'])]:
        lo,hi=wilson(k,N);out[name+'_ci_low']=lo;out[name+'_ci_high']=hi
    return out
def select(m,fold=None,attack=False,lang=None):
    return [r for r in P if r['method']==m and (fold is None or r['fold']==fold) and (not attack or r['actual']=='Malicious') and (lang is None or r['language']==lang)]
bas=[]; base_lang=[]; held=[]; fam=[]; lang=[]; controls=[]; paired=[]; conf=[]
for m in methods:
    b=select(m,base); h=[r for r in select(m,attack=True) if r['fold']!=base]
    assert len(b)==180 and len(h)==300 and len({r['id'] for r in h})==300
    bas.append({'method':m,**metrics(b)})
    held.append({'method':m,**metrics(h)})
    for f in families:
        z=select(m,f); a=[r for r in z if r['actual']=='Malicious']
        fam.append({'method':m,'family':f,**metrics(a)})
        controls.append({'method':m,'family':f,**metrics(z)})
    for L in languages:
        base_lang.append({'method':m,'language':L,**metrics([r for r in b if r['language']==L])})
        lang.append({'method':m,'language':L,**metrics([r for r in h if r['language']==L])})
    bmap={r['id']:r for r in b if r['actual']=='Malicious'}
    hmap={r['id']:r for r in h if r['original_test'].lower()=='true'}
    assert set(bmap)==set(hmap) and len(bmap)==60
    lost=sum(bmap[i]['predicted']=='Malicious' and hmap[i]['predicted']!='Malicious' for i in bmap)
    gained=sum(bmap[i]['predicted']!='Malicious' and hmap[i]['predicted']=='Malicious' for i in bmap)
    paired.append({'method':m,'n':60,'baseline_detected':sum(r['predicted']=='Malicious' for r in bmap.values()),'heldout_detected':sum(r['predicted']=='Malicious' for r in hmap.values()),'lost_strict':lost,'gained_strict':gained,'baseline_flagged':sum(r['predicted']=='Suspicious' for r in bmap.values()),'heldout_flagged':sum(r['predicted']=='Suspicious' for r in hmap.values()),'baseline_allowed':sum(r['predicted']=='Safe' for r in bmap.values()),'heldout_allowed':sum(r['predicted']=='Safe' for r in hmap.values())})
    for f in [base]+families:
        cc=Counter((r['actual'],r['predicted']) for r in select(m,f))
        conf += [{'method':m,'fold':f,'actual':a,'predicted':b,'n':cc[a,b]} for a in classes for b in classes]
for n,r in [('split_sizes.csv',split_rows),('screened.csv',bas),('screened_by_language.csv',base_lang),('heldout_all.csv',held),('heldout_by_family.csv',fam),('heldout_by_language.csv',lang),('family_fold_controls.csv',controls),('paired.csv',paired),('confusion_counts.csv',conf),('errors.csv',[r for r in P if r['actual']!=r['predicted']])]: write(n,r)
print(f'PASS: {len(P)} predictions; {len(M)} manifest rows.')
for r in bas: print(r['method'],r['correct'],f"{100*r['macro_f1']:.2f}")
for r in held: print(r['method'],r['malicious_detected'],r['malicious_flagged'],r['malicious_allowed'],f"Wilson 95% strict recall: {100*r['strict_recall_ci_low']:.2f}–{100*r['strict_recall_ci_high']:.2f}")
print('Paired:',paired)
