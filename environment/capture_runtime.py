"""Run in the original live Colab runtime if it still exists, or on each new run.
Output describes the executing runtime, not necessarily the archived run.
"""
from pathlib import Path
import json,platform,subprocess,sys,os
from importlib import metadata as md
out=Path('runtime_capture');out.mkdir(exist_ok=True)
pkg=['pandas','scikit-learn','torch','transformers','sentence-transformers','accelerate','huggingface-hub','numpy']
info={'python':platform.python_version(),'platform':platform.platform(),'packages':{}}
for p in pkg:
    try:info['packages'][p]=md.version(p)
    except md.PackageNotFoundError:info['packages'][p]=None
try:
    import torch
    info['torch_cuda']=torch.version.cuda
    info['gpu']=torch.cuda.get_device_name(0) if torch.cuda.is_available() else None
except ImportError:pass
cache=Path(os.environ.get('HF_HUB_CACHE',Path(os.environ.get('HF_HOME',Path.home()/'.cache/huggingface'))/'hub'))
info['cached_revision_candidates']={}
for d in cache.glob('models--*'):
    if 'paraphrase-multilingual-minilm-l12-v2' in d.name.lower() or 'distilbert-base-multilingual-cased' in d.name.lower():
        info['cached_revision_candidates'][d.name]=[p.name for p in (d/'snapshots').glob('*') if p.is_dir()]
(out/'runtime.json').write_text(json.dumps(info,indent=2))
(out/'pip-freeze.txt').write_text(subprocess.check_output([sys.executable,'-m','pip','freeze'],text=True))
print(json.dumps(info,indent=2))
print('Cache snapshots are candidates, not proof of the original checkpoint used.')
