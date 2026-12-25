"""Generate the prediction-based result tables for the Springer draft."""
import csv
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
R=ROOT/'results/regenerated'
OUT=ROOT/'results/latex_tables.tex'
def rows(name):
    with (R/name).open(newline='') as f:return list(csv.DictReader(f))
B=rows('screened.csv'); H=rows('heldout_all.csv'); F=rows('heldout_by_family.csv'); L=rows('heldout_by_language.csv'); P=rows('paired.csv')
methods=[r['method'] for r in B]; names=['Rules','TF-IDF','MiniLM','DistilBERT']
def pct(x):return f'{100*float(x):.2f}'
def table(caption,label,cols,heads,lines):
    return ('\\begin{table}[htbp]\n\\centering\n\\caption{'+caption+'}\\label{'+label+'}\n\\small\n\\begin{tabular}{'+cols+'}\n\\hline\n'+ ' & '.join(heads)+r' \\'+'\n\\hline\n'+''.join(' & '.join(map(str,line))+r' \\'+'\n' for line in lines)+'\\hline\n\\end{tabular}\n\\end{table}\n')
t=[]
metrics=[('Accuracy','accuracy'),('Macro F1','macro_f1'),('Strict malicious recall','strict_recall'),('Malicious flagged','flag_rate'),('Malicious allowed','allow_rate'),('Safe block','safe_block_rate'),('Safe non-allow','safe_nonallow_rate'),('Suspicious recall','suspicious_recall')]
t.append(table('Main comparison: screened random-split metrics (original seed 42; \\%; $n=180$, 60 per class).','tab:screened','lrrrr',['Metric']+names,[[name]+[pct(r[key]) for r in B] for name,key in metrics]))
fam_lines=[]
for f in ['Override','Leakage','Policy bypass','Indirect','Output hijacking']:
    z=[r for r in F if r['family']==f]; n=z[0]['malicious_n']
    fam_lines.append([f+' ('+n+')']+[pct(r['strict_recall']) for r in z])
fam_lines.append(['All (300)']+[pct(r['strict_recall']) for r in H])
t.append(table('Main comparison: strict malicious recall by held-out family (original seed 42; \\%).','tab:family','lrrrr',['Family ($n$)']+names,fam_lines))
t.append(table('Main comparison (original seed 42): held-out malicious outcomes ($n=300$); counts and Wilson 95\\% intervals for strict recall.','tab:outcomes','lrrrr',['Detector','Detected','Flagged','Allowed','Recall CI (\\%)'],[[name,r['malicious_detected'],r['malicious_flagged'],r['malicious_allowed'],pct(r['strict_recall_ci_low'])+'--'+pct(r['strict_recall_ci_high'])] for name,r in zip(names,H)]))
langs=['English','Mandarin','Mandarin-English code-switched']
def pair(r):return f"{100*float(r['strict_recall']):.0f}/{100*float(r['allow_rate']):.0f}"
t.append(table('Main comparison: held-out strict malicious recall / allow rate (original seed 42; \\%; 100 attacks per language).','tab:lang','lrrrr',['Language']+names,[[label]+[pair(next(r for r in L if r['method']==m and r['language']==lang)) for m in methods] for label,lang in zip(['English','Mandarin','Code-switched'],langs)]))
t.append(table('Main comparison (original seed 42) on 60 paired malicious test IDs (strict detections).','tab:paired','lrrrr',['Detector','Screened','Held-out','Lost','Gained'],[[name,r['baseline_detected'],r['heldout_detected'],r['lost_strict'],r['gained_strict']] for name,r in zip(names,P)]))
OUT.write_text('\n'.join(t))
# For manuscript inclusion, emit individual .tex files as well.
for label,content in zip(['screened','family','outcomes','language','paired'],t):
    (R/f'table_{label}.tex').write_text(content)
print(OUT)
# The split/mapping table is derived from the master audit's threat type counts and manifest sizes, not prediction performance.
C=rows('dataset_family_mapping.csv')
S=rows('split_sizes.csv')
spl=[]
for f in ['Override','Leakage','Policy bypass','Indirect','Output hijacking']:
    x=[r for r in C if r['family']==f]; size=next(r for r in S if r['fold']==f)
    n=sum(int(r['n']) for r in x)
    assert int(size['test'])==n+120
    spl.append([f,'; '.join(r['threat_type']+' ('+r['n']+')' for r in x),n,size['train_after_screen'],size['test']])
split=table('Mapping of eight original malicious threat types into five families and screened split sizes.','tab:splits','p{2.1cm}p{4.4cm}rrr',['Held-out family','Original threat types (counts)','Attacks','Train','Test'],spl)
(R/'table_splits.tex').write_text(split)
OUT.write_text(split+'\n'+OUT.read_text())

# Supplementary DistilBERT reruns, with per-seed values derived from predictions.
Q=[r for r in rows('distilbert_seed_summary.csv') if r['run'].startswith('rerun_')]
T=rows('distilbert_seed_statistics.csv')
assert [int(r['seed']) for r in Q]==[42,43,44]
def matched(key):
    a=next(r for r in T if r['group']=='matched_42_43_44' and r['metric']==key)
    return pct(a['mean'])+r' $\pm$ '+pct(a['sample_sd'])
seed_metrics=[('Screened accuracy','screened_accuracy'),('Screened macro F1','screened_macro_f1'),('Held-out strict recall','heldout_strict_recall'),('Held-out flagged','heldout_flag_rate'),('Held-out allowed','heldout_allow_rate'),('Code-switched recall','codeswitched_strict_recall')]
seed_table=table('DistilBERT reruns (\\%): seeds 42--44 use the same pinned checkpoint and recorded environment. Mean and sample SD (percentage points) exclude the original seed-42 run.','tab:seeds','lrrrr',
    ['Metric','42','43','44','Mean $\\pm$ SD'],
    [[name]+[pct(r[key]) for r in Q]+[matched(key)] for name,key in seed_metrics])
(R/'table_seeds.tex').write_text(seed_table)
OUT.write_text(OUT.read_text()+'\n'+seed_table)
