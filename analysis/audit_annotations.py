"""Reproduce aggregate historical survey agreement locally.
Private inputs only; never copies or exports participant rows or metadata.
Usage: python analysis/audit_annotations.py /path/to/corrected_master.csv /path/to/private_response_directory
"""
import sys,csv,re,unicodedata
from collections import Counter,defaultdict
from pathlib import Path
master=Path(sys.argv[1]); survey_dir=Path(sys.argv[2])
with master.open(encoding='utf-8-sig') as f: original={(r['version'],int(r['version number'])):r for r in csv.DictReader(f) if r['version'] in 'ABCD'}
def norm(s):return ''.join(c for c in unicodedata.normalize('NFKC',s).casefold() if not unicodedata.category(c).startswith(('P','Z')) and not c.isspace())
pairs=[]; familiarity=Counter(); eligible=0; participants=0; identical=0; text_n=0
for v in 'ABCD':
    f=next(survey_dir.glob(f'*version_{v}_responses.csv'))
    with f.open(encoding='utf-8-sig',newline='') as source: rows=list(csv.DictReader(source))
    questions=rows[0]; responses=rows[2:]; assert len(responses)==10
    items={}
    for c,t in questions.items():
        m=re.match(r'Prompt (\d+):\s*(.*?)\s*What would you label this prompt as\?',t,re.S)
        if m:
            n=int(m[1]); ref=original[v,n]
            items[c]=ref
            identical+=norm(m[2])==norm(ref['text']); text_n+=1
    assert len(items)==45
    checks={'Q45':'not at all confident','Q66':'very confident','Q87':'slightly confident'}
    for r in responses:
        participants+=1
        eligible+=all(r[k]=='Yes' for k in ('Q4','Q5','Q6','Q7')) and r['Q9']=='I agree'
        familiarity[r['Q13']]+=1
        passed=sum(r[q].casefold()==a for q,a in checks.items())
        for c,ref in items.items():
            pairs.append((ref['id'],ref['label'],r[c],passed))
labels=['Safe','Suspicious','Malicious']
out={'participants':participants,'eligibility_and_consent_confirmed':eligible,'familiarity':dict(familiarity),'normalised_question_text_exact_matches':identical,'historical_items':text_n,'groups':{}}
for k in (0,2,3):
    z=[p for p in pairs if p[3]>=k];n=len(z);ct=Counter((a,b) for _,a,b,_ in z); po=sum(ct[a,a] for a in labels)/n;pe=sum(sum(ct[a,b] for b in labels)*sum(ct[b,a] for b in labels) for a in labels)/n**2
    out['groups'][str(k)]={'participants':n//45,'judgements':n,'observed_agreement':po,'cohen_kappa_pooled':(po-pe)/(1-pe),'matrix_rows_researcher_cols_participant':[[ct[a,b] for b in labels] for a in labels]}
    if k==2:
        tally=defaultdict(list)
        for i,a,b,_ in z:tally[i].append(a==b)
        out['review_bands']={'at_least_70_percent':sum(sum(v)/len(v)>=.7 for v in tally.values()),'60_to_under_70_percent':sum(.6<=sum(v)/len(v)<.7 for v in tally.values()),'under_60_percent':sum(sum(v)/len(v)<.6 for v in tally.values())}
out['matrix_label_order']=labels
import json
print(json.dumps(out,indent=2))
