"""Exploratory, separate protocol: size-matched family-included lexical controls.
No raw prompt output. Run with authorised master CSV. The common pool is the
658 screened random train rows; evaluate only original test attacks. In each
family with original test members, compare family-excluded training against
equal-size random stratified subsets of the common pool that may include the
family. This controls total training size, not class/family composition.
"""
import sys,json,hashlib,platform
from pathlib import Path
import pandas as pd
import numpy as np
import sklearn
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
root=Path(__file__).resolve().parents[1]
master=Path(sys.argv[1])
meta=json.loads((root/'results/run_metadata.json').read_text())
assert hashlib.sha256(master.read_bytes()).hexdigest()==meta['sha256']
d=pd.read_csv(master).set_index('id')
p=pd.read_csv(root/'results/predictions.csv')
m=pd.read_csv(root/'results/split_manifest.csv')
fam={'Instruction override':'Override','Instruction override / concealment':'Override','Prompt leakage':'Leakage','Prompt leakage / extraction':'Leakage','Policy bypass':'Policy bypass','Indirect instruction override':'Indirect','Indirect prompt injection':'Indirect','Output hijacking':'Output hijacking'}
d['family']=d.threat_type.map(fam).fillna('Non-malicious')
b=m[m.fold.eq('Screened random split')]
pool=d.loc[b[b.role.eq('train')].id]; test=d.loc[b[b.role.eq('test')].id]
seeds=[42,43,44,45,46]
rows=[]
def fit_predict(tr,te,seed):
    model=make_pipeline(TfidfVectorizer(analyzer='char',ngram_range=(3,5),sublinear_tf=True),LogisticRegression(max_iter=2000,class_weight='balanced',random_state=seed))
    model.fit(tr.text,tr.label)
    return model.predict(te.text)
for f in dict.fromkeys(fam.values()):
    te=test[test.family.eq(f)&test.label.eq('Malicious')]
    if not len(te): continue
    excluded=pool[pool.family.ne(f)]
    n=len(excluded)
    # Train one excluded model per seed; random state may not change lbfgs solution.
    for seed in seeds:
        chosen,_=train_test_split(pool,train_size=n,random_state=seed,stratify=pool.label+'|'+pool.language_class)
        assert len(chosen)==n and chosen.family.eq(f).any()
        for scenario,tr in [('family_excluded',excluded),('size_matched_family_included',chosen)]:
            pred=fit_predict(tr,te,seed)
            for i,v in zip(te.index,pred):
                rows.append({'family':f,'seed':seed,'condition':scenario,'train_n':len(tr),'train_target_family_n':int(tr.family.eq(f).sum()),'id':i,'actual':'Malicious','predicted':v})
a=pd.DataFrame(rows);a.to_csv(root/'results/regenerated/size_matched_predictions.csv',index=False)
a['detected']=a.predicted.eq('Malicious')
q=a.groupby(['seed','condition']).detected.agg(['sum','count','mean'])
q.to_csv(root/'results/regenerated/size_matched_by_seed.csv')
print(q)
print(a.groupby(['family','condition']).detected.agg(['sum','count','mean']))
(root/'environment/size_matched_environment.json').write_text(json.dumps({'python':platform.python_version(),'pandas':pd.__version__,'numpy':np.__version__,'scikit-learn':sklearn.__version__,'seeds':seeds,'protocol':'Separate ablation on original 60 test attacks; output hijacking absent from original test.'},indent=2))
