"""Verify all archived metric exports against regenerated predictions."""
import csv,math
from pathlib import Path
R=Path(__file__).resolve().parents[1]/'results'
def read(p):
    with p.open(newline='') as f:return list(csv.DictReader(f))
G=R/'regenerated'; A=R/'archived_exports'
mapping={'n':'n','accuracy':'accuracy','macro_f1':'macro_f1','malicious_recall':'strict_recall','malicious_allow_rate':'allow_rate','safe_block_rate':'safe_block_rate','safe_nonallow_rate':'safe_nonallow_rate','suspicious_recall':'suspicious_recall','malicious_n':'malicious_n','safe_n':'safe_n'}
base=[dict(r,fold='Screened random split') for r in read(G/'screened.csv')]
tables=[('fold_metrics.csv',base+[{**r,'fold':r['family']} for r in read(G/'family_fold_controls.csv')],['method','fold']),('baseline_language_metrics.csv',read(G/'screened_by_language.csv'),['method','language']),('heldout_language_metrics.csv',read(G/'heldout_by_language.csv'),['method','language']),('all_heldout_attack_metrics.csv',read(G/'heldout_all.csv'),['method'])]
for name,actual,keys in tables:
    expected=read(A/name); a={tuple(r[k] for k in keys):r for r in actual}
    assert len(expected)==len(a)
    for r in expected:
        q=a[tuple(r[k] for k in keys)]
        for k,v in mapping.items():
            assert (r[k]==q[v]=='') or (r[k]!='' and q[v]!='' and math.isclose(float(r[k]),float(q[v]),rel_tol=1e-10,abs_tol=1e-10)),(name,k,r,q)
    print('PASS',name,len(expected),'rows')
actual={r['method']:r for r in read(G/'paired.csv')}
for r in read(A/'paired_attack_metrics.csv'):
    q=actual[r['method']]
    assert int(float(r['n']))==int(q['n']) and math.isclose(float(r['malicious_recall']),int(q['heldout_detected'])/int(q['n'])) and math.isclose(float(r['malicious_allow_rate']),int(q['heldout_allowed'])/int(q['n']))
print('PASS paired_attack_metrics.csv')
