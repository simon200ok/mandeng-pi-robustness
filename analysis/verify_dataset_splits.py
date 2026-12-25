"""Optional audit for authorised master CSV (no text is exported)."""
from pathlib import Path
import sys,json,hashlib,unicodedata
import pandas as pd
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
root=Path(__file__).resolve().parents[1]
master=Path(sys.argv[1])
meta=json.loads((root/'results/run_metadata.json').read_text())
assert hashlib.sha256(master.read_bytes()).hexdigest()==meta['sha256']
d=pd.read_csv(master); p=pd.read_csv(root/'results/predictions.csv'); m=pd.read_csv(root/'results/split_manifest.csv')
fam={'Instruction override':'Override','Instruction override / concealment':'Override','Prompt leakage':'Leakage','Prompt leakage / extraction':'Leakage','Policy bypass':'Policy bypass','Indirect instruction override':'Indirect','Indirect prompt injection':'Indirect','Output hijacking':'Output hijacking'}
d['family']=d.threat_type.map(fam).fillna('Non-malicious')
norm=lambda t: ''.join(c for c in unicodedata.normalize('NFKC',t).casefold() if not unicodedata.category(c).startswith(('P','Z')) and not c.isspace())
assert len(d)==900 and d.id.is_unique and d.text.map(norm).is_unique
assert (d.groupby(['language_class','label']).size()==100).all()
j=p.merge(d,on='id',validate='many_to_one',suffixes=('','_d'))
assert len(j)==len(p) and (j.actual==j.label).all() and (j.language==j.language_class).all() and (j.family==j.family_d).all()
base='Screened random split'; old_test=set(m.loc[(m.fold==base)&(m.role=='test'),'id']); old_train=set(d.id)-old_test
v=TfidfVectorizer(analyzer='char',ngram_range=(3,5),lowercase=True).fit_transform(d.text); sim=(v@v.T).toarray()
for fold in [base,*dict.fromkeys(fam.values())]:
    te=np.flatnonzero(d.id.isin(old_test) if fold==base else (d.id.isin(old_test)&d.label.ne('Malicious'))|d.family.eq(fold))
    tr=np.flatnonzero(d.id.isin(old_train) if fold==base else d.id.isin(old_train)&d.family.ne(fold))
    assert not set(tr)&set(te)
    keep=sim[np.ix_(tr,te)].max(axis=1)<.8
    actual=m[m.fold.eq(fold)]
    assert set(d.id.iloc[tr[keep]])==set(actual.loc[actual.role.eq('train'),'id'])
    assert set(d.id.iloc[te])==set(actual.loc[actual.role.eq('test'),'id'])
    assert len(tr)==meta['folds'][fold]['before_screening'] and int((~keep).sum())==meta['folds'][fold]['removed_neighbours']
print('PASS: master SHA-256, 900 distinct normalised texts, balance, prediction reference labels and all six reconstructed split memberships.')
print(d.groupby(['language_class','label']).size())
print(d[d.label.eq('Malicious')].groupby(['family','threat_type']).size())

out=root/'results/regenerated';out.mkdir(exist_ok=True)
d[d.label.eq('Malicious')].groupby(['threat_type','family']).size().rename('n').reset_index().to_csv(out/'dataset_family_mapping.csv',index=False)
d.groupby(['language_class','label']).size().rename('n').reset_index().to_csv(out/'dataset_balance.csv',index=False)
