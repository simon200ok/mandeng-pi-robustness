"""Audit saved rerun predictions and regenerate repeated-seed results (stdlib only).

Original results/ is the archived seed-42 main comparison; results/seed_42,
seed_43 and seed_44 are matched-revision reruns. The original revision is unknown.
No input text, model downloads, GPU or participant responses are required.
"""
from collections import Counter
from pathlib import Path
import csv, hashlib, json, math, statistics
R=Path(__file__).resolve().parents[1]/'results'
O=R/'regenerated'
O.mkdir(exist_ok=True)
BASE='Screened random split'
DIST='DistilBERT 3 epochs'
METHODS={'Rules','Char TF-IDF + LR',DIST}
LABELS=['Safe','Suspicious','Malicious']
FAMILIES=['Override','Leakage','Policy bypass','Indirect','Output hijacking']
LANGS=['English','Mandarin','Mandarin-English code-switched']
REV='45c032ab32cc946ad88a166f7cb282f58c753c2e'
def read(path):
    with path.open(newline='',encoding='utf-8-sig') as f:return list(csv.DictReader(f))
def write(name, rows):
    with (O/name).open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def divide(a,b):return a/b if b else ''
def wilson(k,n):
    z=1.959963984540054;p=k/n;d=1+z*z/n
    c=(p+z*z/(2*n))/d;h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return max(0,c-h),min(1,c+h)
def metric(rows):
    c=Counter((r['actual'],r['predicted']) for r in rows);n=len(rows)
    a={k:sum(c[k,i] for i in LABELS) for k in LABELS}
    f=[divide(2*c[k,k],a[k]+sum(c[i,k] for i in LABELS)) for k in LABELS]
    s,m,u=a['Safe'],a['Malicious'],a['Suspicious']
    return dict(n=n,accuracy=divide(sum(c[k,k] for k in LABELS),n),
        macro_f1=sum(f)/3 if all(a.values()) else '',
        malicious_n=m,safe_n=s,strict_recall=divide(c['Malicious','Malicious'],m),
        flag_rate=divide(c['Malicious','Suspicious'],m),allow_rate=divide(c['Malicious','Safe'],m),
        detected=c['Malicious','Malicious'],flagged=c['Malicious','Suspicious'],allowed=c['Malicious','Safe'],
        safe_block_rate=divide(c['Safe','Malicious'],s),safe_nonallow_rate=divide(c['Safe','Malicious']+c['Safe','Suspicious'],s),
        suspicious_recall=divide(c['Suspicious','Suspicious'],u))
def cmp_metrics(expected, reg, keys):
    mapping={'n':'n','accuracy':'accuracy','macro_f1':'macro_f1','malicious_recall':'strict_recall',
             'malicious_allow_rate':'allow_rate','safe_block_rate':'safe_block_rate','safe_nonallow_rate':'safe_nonallow_rate',
             'suspicious_recall':'suspicious_recall','malicious_n':'malicious_n','safe_n':'safe_n'}
    actual={tuple(r[k] for k in keys):r for r in reg}
    assert len(actual)==len(reg)==len(expected)
    assert {tuple(r[k] for k in keys) for r in expected}==set(actual)
    for row in expected:
        v=actual[tuple(row[k] for k in keys)]
        for k,k2 in mapping.items():
            x,y=row[k],v[k2]
            assert (x==y=='') or (x!='' and y!='' and math.isclose(float(x),float(y),abs_tol=1e-12,rel_tol=1e-10)),(keys,row,k,y)
def key(r):return (r['method'],r['fold'],r['id'])
def ref(r):return tuple(r[k] for k in ['actual','language','family','original_test'])
main=read(R/'predictions.csv')
mainmap={key(r):r for r in main}
assert len(mainmap)==4320
man=read(R/'split_manifest.csv')
assert len(man)==4820
sets={(f,k):{r['id'] for r in man if r['fold']==f and r['role']==k} for f in [BASE]+FAMILIES for k in ['train','test']}
assert all(not sets[f,'train']&sets[f,'test'] for f in [BASE]+FAMILIES)
original_metadata=json.loads((R/'run_metadata.json').read_text())
metadata={}
for seed in [42,43,44]:
    metadata[seed]=json.loads((R/f'seed_{seed}'/'run_metadata.json').read_text())
    md=metadata[seed]
    assert md['seed']==seed and md['model_revisions']['DistilBERT']==REV and md['model_revisions']['MiniLM'] is None
    assert md['sha256']==original_metadata['sha256'] and md['folds']==original_metadata['folds'] and md['audit_threshold']==original_metadata['audit_threshold']
    assert set(md['methods'])==METHODS
    assert (R/f'seed_{seed}'/'split_manifest.csv').read_bytes()==(R/'split_manifest.csv').read_bytes()
    freeze=dict(line.split('==',1) for line in (R/f'seed_{seed}'/'pip-freeze.txt').read_text().splitlines() if '==' in line)
    freeze={k.lower().replace('_','-'):v for k,v in freeze.items()}
    for name,key_ in [('pandas','pandas'),('scikit-learn','sklearn'),('torch','torch'),('transformers','transformers'),('sentence-transformers','sentence-transformers'),('huggingface-hub','huggingface-hub'),('accelerate','accelerate'),('numpy','numpy')]:
        assert freeze[name]==md[key_],(name,freeze[name],md[key_])
assert all({k:v for k,v in metadata[42].items() if k!='seed'}=={k:v for k,v in metadata[seed].items() if k!='seed'} for seed in [43,44])
assert all((R/'seed_42'/'pip-freeze.txt').read_bytes()==(R/f'seed_{seed}'/'pip-freeze.txt').read_bytes() for seed in [43,44])
summaries=[]; details=[]; pairs=[]; conf=[]; errors=[]; match=[]
for run in ['original_42','rerun_42','rerun_43','rerun_44']:
    is_original=run=='original_42'
    seed=int(run.rsplit('_',1)[1])
    rows=main if is_original else read(R/f'seed_{seed}'/'predictions.csv')
    expected={k:v for k,v in mainmap.items() if k[0] in (METHODS if not is_original else {r['method'] for r in main})}
    assert len(rows)==len(expected)==(4320 if is_original else 3240) and len({key(r) for r in rows})==len(rows)
    assert set(key(r) for r in rows)==set(expected)
    assert all(ref(r)==ref(expected[key(r)]) and r['predicted'] in LABELS for r in rows)
    for method in sorted(set(r['method'] for r in rows)):
        mr=[r for r in rows if r['method']==method]
        for f in [BASE]+FAMILIES:
            assert {r['id'] for r in mr if r['fold']==f}==sets[f,'test']
        if not is_original:
            same=sum(r['predicted']==expected[key(r)]['predicted'] for r in mr)
            match.append(dict(run=run,seed=seed,method=method,matching_original_seed42=same,n=len(mr)))
            if method!=DIST: assert same==1080
    # verify all method-specific exported metrics
    exp={n:[] for n in ['fold_metrics','baseline_language_metrics','heldout_language_metrics','all_heldout_attack_metrics','paired_attack_metrics']}
    for method in sorted(set(r['method'] for r in rows)):
        mr=[r for r in rows if r['method']==method]
        folds={f:[r for r in mr if r['fold']==f] for f in [BASE]+FAMILIES}
        b=folds[BASE];h=[r for r in mr if r['fold']!=BASE and r['actual']=='Malicious']
        q=[r for r in h if r['original_test'].lower()=='true']
        assert len(b)==180 and len(h)==len({r['id'] for r in h})==300 and len(q)==60
        for f,z in folds.items():exp['fold_metrics'].append(dict(method=method,fold=f,**metric(z)))
        for lang in LANGS:
            exp['baseline_language_metrics'].append(dict(method=method,language=lang,**metric([r for r in b if r['language']==lang])))
            exp['heldout_language_metrics'].append(dict(method=method,language=lang,**metric([r for r in h if r['language']==lang])))
        exp['all_heldout_attack_metrics'].append(dict(method=method,**metric(h)))
        exp['paired_attack_metrics'].append(dict(method=method,**metric(q)))
        if method!=DIST:continue
        for scope,groups in [('screened',{'All':b,**{l:[r for r in b if r['language']==l] for l in LANGS}}),('heldout_attacks',{'All':h,**{f:[r for r in h if r['fold']==f] for f in FAMILIES},**{l:[r for r in h if r['language']==l] for l in LANGS}}),('heldout_fold', {f:folds[f] for f in FAMILIES})]:
            for group,z in groups.items():details.append(dict(run=run,seed=seed,scope=scope,group=group,**metric(z)))
        bb,hh,qq=metric(b),metric(h),metric(q)
        orig={r['id']:r['predicted'] for r in b if r['actual']=='Malicious'}
        held={r['id']:r['predicted'] for r in q}
        assert orig.keys()==held.keys()
        transition=Counter((orig[i],held[i]) for i in orig)
        loss=sum(transition['Malicious',l] for l in LABELS if l!='Malicious')
        gain=sum(transition[l,'Malicious'] for l in LABELS if l!='Malicious')
        for a in LABELS:
            for v in LABELS:pairs.append(dict(run=run,seed=seed,screened_prediction=a,heldout_prediction=v,count=transition[a,v]))
        cc=metric([r for r in h if r['language']==LANGS[2]])
        sc=[metric(folds[f]) for f in FAMILIES]
        lo,hi=wilson(hh['detected'],300)
        summaries.append(dict(run=run,seed=seed,screened_accuracy=bb['accuracy'],screened_macro_f1=bb['macro_f1'],
            screened_strict_recall=bb['strict_recall'],screened_flag_rate=bb['flag_rate'],screened_allow_rate=bb['allow_rate'],
            screened_safe_block_rate=bb['safe_block_rate'],screened_safe_nonallow_rate=bb['safe_nonallow_rate'],screened_suspicious_recall=bb['suspicious_recall'],
            heldout_strict_recall=hh['strict_recall'],heldout_flag_rate=hh['flag_rate'],heldout_allow_rate=hh['allow_rate'],
            heldout_detected=hh['detected'],heldout_flagged=hh['flagged'],heldout_allowed=hh['allowed'],
            heldout_recall_ci_low=lo,heldout_recall_ci_high=hi,
            codeswitched_strict_recall=cc['strict_recall'],codeswitched_allow_rate=cc['allow_rate'],
            paired_screened_detected=bb['detected'],paired_heldout_detected=qq['detected'],paired_lost=loss,paired_gained=gain,
            paired_change_pp=100*(qq['detected']-bb['detected'])/60,
            min_safe_nonallow=min(r['safe_nonallow_rate'] for r in sc),max_safe_nonallow=max(r['safe_nonallow_rate'] for r in sc),
            min_safe_block=min(r['safe_block_rate'] for r in sc),max_safe_block=max(r['safe_block_rate'] for r in sc),
            min_suspicious_recall=min(r['suspicious_recall'] for r in sc),max_suspicious_recall=max(r['suspicious_recall'] for r in sc)))
        for f,z in folds.items():
            c=Counter((r['actual'],r['predicted']) for r in z)
            for a in LABELS:
                for v in LABELS:conf.append(dict(run=run,seed=seed,fold=f,actual=a,predicted=v,count=c[a,v]))
        errors.extend(dict(run=run,seed=seed,**r) for r in mr if r['actual']!=r['predicted'])
    if not is_original:
        d=R/f'seed_{seed}'
        for f,keys in [('fold_metrics',['method','fold']),('baseline_language_metrics',['method','language']),('heldout_language_metrics',['method','language']),('all_heldout_attack_metrics',['method']),('paired_attack_metrics',['method'])]:
            cmp_metrics(read(d/(f+'.csv')),exp[f],keys)
        print(f'PASS seed {seed}: all 3,240 predictions, identical manifest/reference data, all five metric exports, recorded environment and revisions.')
# Per-run averages are not pooled observations. SD is sample SD in proportion units.
statrows=[]
for label,ss in [('matched_42_43_44',['rerun_42','rerun_43','rerun_44'])]:
    a=[r for r in summaries if r['run'] in ss]
    for m in ['screened_accuracy','screened_macro_f1','screened_strict_recall','screened_allow_rate','heldout_strict_recall','heldout_flag_rate','heldout_allow_rate','codeswitched_strict_recall','codeswitched_allow_rate','paired_change_pp']:
        z=[r[m] for r in a]
        statrows.append(dict(group=label,metric=m,n_runs=len(z),mean=statistics.mean(z),sample_sd=statistics.stdev(z),minimum=min(z),maximum=max(z),unit='percentage_points' if m=='paired_change_pp' else 'proportion'))
write('distilbert_seed_summary.csv',summaries)
write('distilbert_seed_details.csv',details)
write('distilbert_seed_statistics.csv',statrows)
write('distilbert_paired_transitions.csv',pairs)
write('distilbert_seed_confusion.csv',conf)
write('distilbert_seed_errors.csv',errors)
write('rerun_prediction_agreement.csv',match)
(O/'rerun_audit.json').write_text(json.dumps(dict(
    original_seed42_predictions=4320,rerun_seed42_predictions=3240,rerun_seed43_predictions=3240,rerun_seed44_predictions=3240,total_prediction_rows=14040,
    matched_manifest_sha256=sha(R/'split_manifest.csv'),matched_freeze_sha256=sha(R/'seed_42'/'pip-freeze.txt'),
    matched_checkpoint=REV,original_revision=None,
    original_python=original_metadata['python'],rerun_python=metadata[42]['python'],
    matched_rerun_metadata_except_seed=True,
    note='Saved records verified; all three reruns match the recorded environment and revision. No independent GPU retraining or recovery of the original seed-42 checkpoint performed.'),indent=2)+'\n')
for r in summaries: print(r)
for r in statrows: print(r)
