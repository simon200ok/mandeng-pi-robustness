# Environment record

The archived run metadata (results/run_metadata.json) reports Python 3.13.16, pandas 2.2.3, scikit-learn 1.6.1, torch 2.14.1+cu130, transformers 4.57.6, sentence-transformers 5.7.0 and Tesla T4. The exact package lock, tokenizer/model commit hashes and CUDA driver details were not exported for this check. Do not infer an original revision from the current model's "main" pointer.

Checkpoint IDs used in the first code:
- sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2
- distilbert-base-multilingual-cased (exact alias used in code)

Main split and models used seed/random state 42 (fixed rules have no training). The portable rerun notebook pins a resolved commit SHA for each new run and exports the seed, identifiers, revisions, package freeze and hardware; use the original revision if genuinely recovered. Its CPU split, rules and TF-IDF cells were executed in the verification environment (Python 3.12.16, pandas 2.2.3, scikit-learn 1.8.0). All 1,080 predictions matched for each CPU method. Neural GPU execution was not attempted during the computational verification - the author subsequently completed all three supplementary Colab GPU runs.

The secondary size-matched lexical ablation was executed separately in the verification environment; see size_matched_environment.json. Do not substitute that environment for the original one.


## Author-completed supplementary DistilBERT runs (42, 43 and 44)

- Exact model identifier: `distilbert-base-multilingual-cased`
- Exact model revision: `45c032ab32cc946ad88a166f7cb282f58c753c2e`
- Seeds: 42, 43 and 44; RUN_MINILM=False, RUN_DISTILBERT=True; no MiniLM revision was used.
- All three reruns report Tesla T4, torch CUDA 13.0, Python 3.13.18, pandas 2.2.3, scikit-learn 1.6.1, torch 2.14.1+cu130, transformers 4.57.6, sentence-transformers 5.7.0, huggingface-hub 0.36.2, accelerate 1.16.0 and numpy 2.4.6.
- Full environment records: `results/seed_42/run_metadata.json`, `results/seed_43/run_metadata.json`, `results/seed_44/run_metadata.json` and the corresponding `pip-freeze.txt` files. The freezes are byte-identical. Core package versions in each metadata file agree with its freeze.
- The original seed-42 revision, CUDA driver and package freeze remain unavailable; Python 3.13.16 was reported for that run. The original comparison is separate; the three supplementary reruns form the matched-recorded-environment seed analysis. The pinned seed-42 rerun reproduced every archived DistilBERT prediction, but that does not prove the unknown original revision was identical. The matched reruns' metadata are identical except for the seed; unrecorded runtime differences and GPU nondeterminism cannot be excluded.
- The full freezes are records of the Colab environments, not tested cross-platform requirements files. The original install cell's version ranges do not guarantee identical future resolution. The author encountered dependency conflicts involving unrelated pre-installed Colab packages - these are not evidence of failure of the completed classifier runs. An isolated environment may be considered if conflicts block execution.

Recompute and verify the saved evidence using `python analysis/verify_repeated_seeds.py`. Manifests, prediction keys/labels, CPU baseline agreement, all exported metrics, and metadata/freeze are checked for consistency; No retraining of the models or independent verification of the physical GPU was carried out.
