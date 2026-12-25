**Evaluating Mandarin–English Prompt Injection Detectors Against Unseen and Code-Switched Attacks**

Simon Ugochukwu Awaogu, Mohammed F. Suleiman  | University of Sunderland

This is **the reproducibility candidate v1.0.0 accompanying the paper** documenting a retrospective internal evaluation of three-class input detectors. It does not execute malicious prompts, invoke a generative LLM, test RAG, or demonstrate downstream attack prevention. "Unseen" means that a family was excluded from task-specific supervised training, not necessarily from pretraining or prior inspection.

## What is included

| Path | Contents |
|---|---|
| notebooks/original_evaluation.ipynb | Archived evaluation code, unchanged - requires the original private Publication.zip. |
| notebooks/portable_rerun.ipynb | Adapted rerun notebook using the minimal permitted input files, a seed setting and captured model revisions. |
| inputs/ | Original ID-only train/test lists and the verbatim fixed-rule code extracted from the dissertation notebook. |
| results/predictions.csv | Saved predictions for all four methods and six folds - 4,320 rows. |
| results/split_manifest.csv | The 4,820 train/test membership rows used in the runs. |
| results/run_metadata.json | Environment and corrected master SHA-256 reported by the archived run. |
| results/archived_exports/ | Original seed-42 metric exports for independent comparison. |
| results/seed_42/, results/seed_43/, results/seed_44/ | Completed Colab reruns: 3,240 predictions each, split manifests, all five metric exports, metadata and exact pip freezes. |
| results/source_rerun_archives.sha256.txt | SHA-256 hashes identifying the three original downloaded rerun ZIPs. |
| results/regenerated/ | Newly derived metrics, confusion counts, uncertainty estimates, paired comparisons, errors by record ID, repeated-seed metrics, confusion matrices, seed variability and audit, family mapping, dataset balance, size-matched TF-IDF results, and paper table sources. |
| results/annotation_aggregates.json | Original questionnaire agreement and aggregated familiarity/consent counts - no participant records. |
| results/latex_tables.tex | Regenerated Springer tables. |
| analysis/ | Prediction checks, metric regeneration, table rendering, optional dataset/split verification, private annotation audit and separate size-matched TF-IDF analysis. |
| environment/ | Recorded original environment, supplementary analysis environment and runtime-capture script. |
| SHA256SUMS.txt | SHA-256 content hashes for the files in this candidate package. |

## Dataset and access

The corrected master contains 900 prompts: three languages (English, Mandarin, Mandarin–English code-switched), three labels (Safe, Suspicious, Malicious) and 100 records per language–label combination.

<!-- **The master dataset CSV is intentionally excluded.**--> 

The original dataset is synthetic/adapted. The University of Sunderland granted ethics approval for the original MSc project under reference 038295 on 10 August 2026. Participants consented to academic research use and anonymised reporting. This manuscript is a retrospective computational extension with no new participants or data collection. The above-mentioned approval pertains to this research as a secondary data analysis.  

For authorised researchers, place the exact corrected master in **inputs/Full 900 prompt Dataset.csv** without editing its contents. The expected master SHA-256 is:

    265aa572ae8248a9e5c58bfc9ff71def51b9ae25f725c443ff06ee29db0e1ca9

A hash mismatch means the input is a different byte-level version (including possible encoding/newline changes). Stop and obtain the correct file. The ID lists have no text.

## Audit the reported results (no dataset / GPU required)

From the extracted repository root, with Python 3 installed:

    python analysis/regenerate_tables.py
    python analysis/compare_archived.py
    python analysis/verify_repeated_seeds.py
    python analysis/render_latex_tables.py

These scripts use only the Python standard library. They verify record uniqueness, test membership, internal label consistency and the archived metric exports - independently recompute accuracy, macro F1, strict malicious recall, flag/allow rates, safe block/non-allow, class and language breakdowns, family and paired comparisons, Wilson 95% intervals and error records. The matched seed-42 run is distinguished from the original by run identifiers (original_42 and rerun_42) - the three-seed statistics use rerun_42, rerun_43 and rerun_44 only. The table mapping counts were separately audited from the authorised dataset. The same 120 non-malicious controls are reused in five folds and must not be pooled as independent observations.

Expected headline values for the original seed-42 four-detector comparison:

| Detector | Screened accuracy | Screened macro F1 | Held-out strict recall | Held-out flagged | Held-out allowed |
|---|---:|---:|---:|---:|---:|
| Rule-based | 52.78% | 49.25% | 25.00% | 30/300 | 195/300 |
| TF-IDF + LR | 93.33% | 93.33% | 93.00% | 12/300 | 9/300 |
| MiniLM + LR | 98.33% | 98.33% | 95.00% | 13/300 | 2/300 |
| DistilBERT | 97.78% | 97.77% | 97.67% | 6/300 | 1/300 |

The screened split uses 658 retained training records and 180 test records. Five family exclusions test all 300 malicious records once per method plus repeated controls. Malicious recall means predicted **Malicious**; flagged means predicted **Suspicious**; allowed means predicted **Safe**. These are classification outcomes, not actual downstream filter actions.

### Supplementary DistilBERT training sensitivity

| Metric | Seed 42 (rerun) | Seed 43 | Seed 44 | Matched 42–44 mean ± sample Standard Deviation (SD)|
|---|---:|---:|---:|---:|
| Screened accuracy | 97.78% | 96.67% | 98.89% | 97.78% ± 1.11 pp |
| Screened macro F1 | 97.77% | 96.66% | 98.89% | 97.78% ± 1.11 pp |
| Held-out strict malicious recall | 97.67% | 97.00% | 97.33% | 97.33% ± 0.33 pp |
| Held-out malicious flagged | 2.00% | 2.00% | 2.33% | 2.11% ± 0.19 pp |
| Held-out malicious allowed | 0.33% | 1.00% | 0.33% | 0.56% ± 0.38 pp |
| Code-switched strict malicious recall | 96.00% | 96.00% | 96.00% | 96.00% ± 0.00 pp |

Strict held-out detections were 293, 291 and 292 of 300, respectively. The mean and sample Standard Deviation (SD) above are calculated only from the three reruns, which have identical recorded metadata except the seed. The original seed-42 checkpoint revision and full freeze are not recorded, and Python differs - the main four-detector comparison is preserved separately. MiniLM was not rerun. Three matched seeds offer limited training-sensitivity evidence, not independent external validation.

The original ZIPs are not nested inside the release. Their unique outputs are preserved in results/seed_42/, results/seed_43/ and results/seed_44/ -  each predictions_partial.csv was identical to the corresponding final predictions.csv and was omitted to avoid duplication. The original ZIP hashes are recorded separately for provenance.

Wilson intervals are conditional descriptive intervals, not uncertainty across datasets, model initialisations or correlated variants.

## Verify the master and split construction (authorised data only)

Install pandas and scikit-learn into an isolated environment. To recreate the archived CPU split calculation, choose the recorded versions where available:

    python -m pip install pandas==2.2.3 scikit-learn==1.6.1
    python analysis/verify_dataset_splits.py "inputs/Full 900 prompt Dataset.csv"

The check reconstructs the six partitions, verifies the corrected master hash, unique normalised text, label/language balance, family mapping and prediction reference labels. 

## Rerun detectors using Colab

1. Extract or clone the repository to a directory. Place the authorised master CSV in inputs/ with the exact filename above.
2. Open notebooks/portable_rerun.ipynb in Google Colab, upload/extract the minimal project directory into the runtime, and change the working directory to the repository root (the directory containing inputs/, notebooks/, results/).
3. Enable a GPU runtime for the transformer (Runtime → Change runtime type → T4 GPU or available GPU). The rule and TF-IDF methods can run on CPU. If the install cell requests a runtime restart, restart and run the cells in order. The original requirements were not fully locked - archived version strings are documented rather than assumed installable.
4. Run the configuration and split cells, then the rule/TF-IDF, MiniLM and DistilBERT cells. To evaluate only CPU baselines set RUN_MINILM and RUN_DISTILBERT to False. The default config runs all methods at seed 42.
5. The notebook outputs rerun_seed_<SEED>/ and a ZIP, with per-record predictions, manifest, metrics, actual software versions, pip freeze and checkpoint commit revisions. Keep these separate from the original results. If repeating a seed, rename its previous output directory first - it deliberately refuses to overwrite.
6. To reproduce the completed supplementary DistilBERT runs, set SEED to 42, 43 or 44, RUN_MINILM=False, RUN_DISTILBERT=True, and DISTIL_REV='45c032ab32cc946ad88a166f7cb282f58c753c2e'. Leave MINILM_REV=None (MiniLM is not loaded). The fixed rules and TF-IDF cells still run. The configuration and hyperparameters must otherwise be unchanged. Use the recorded pip freezes as environment evidence and record any differences - Colab images can change. A clean, isolated environment with the recorded compatible packages is preferred - do not blindly force incompatible preinstalled packages. Preserve each ZIP and output directory.
7. The matched seed-42 rerun, like seeds 43 and 44, is complete and stored separately from the original four-detector comparison. Do not replace results/predictions.csv or misrepresent a new run as the old one. Further results require an updated analysis and a new release tag.

Original exact model IDs: sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2 and distilbert-base-multilingual-cased. The original seed-42 revision hashes were not recorded. Seeds 42, 43 and 44 used the exact DistilBERT commit SHA above. The adapted rerun resolves the model's current commit SHA before loading and pins it for both tokeniser and model - use a recovered original SHA instead when available.

To inspect an existing original Colab session, run:

    python environment/capture_runtime.py

In Colab, run it as a shell command with an exclamation mark or use %run. It writes runtime_capture/runtime.json and pip-freeze.txt. Cached revision folders are candidates only - the current environment/cache is not proof of original versions. Capture versions and exact revisions on every new run.

## Additional size-matched lexical analysis (optional/requires data)

    python analysis/size_matched_tfidf.py "inputs/Full 900 prompt Dataset.csv"

This separate exploratory ablation uses the 658 screened-random training rows. For each family represented in the original 60 test attacks, compare family-excluded training with equally sized, stratified random subsets that retain examples of that family. Five sampling seeds 42–46 were used, with scikit-learn 1.8.0 in the audit environment. Family-excluded strict detections were 55/60 each run - the size-matched family-included comparator achieved 56–57/60. Output hijacking has no original test member. This controls total training size only, not exact class composition or all other confounders, and does not replace the main held-out experiments. The five trials reuse the same test IDs and are not five independent datasets.

## Original annotation

The original four surveys involved 40 adult bilingual AFLAN members. The private response audit reproduces 50.17% agreement (pooled Cohen's Kappa κ = 0.253); 52.81% (κ = 0.292) for 34 participants passing at least two checks; and 56.02% (κ = 0.340) for 29 passing all three. Primary malicious agreement was 148/510 (29.02%). Only 87/180 survey texts match the final master after normalisation. These are original judgements, not independent validation of final labels. The aggregate JSON contains no individual responses. The script audit_annotations.py can be run by someone already authorised to access the original raw survey files - those files are intentionally absent.

## Citation and scope

Please cite the paper using its final published bibliographic details when available, and cite the exact release tag or DOI if assigned. No DOI is currently claimed. The study is an exploratory retrospective comparison with modest original label agreement, synthetic/adapted data, no independent prospective external test, single-seed main four-detector comparison, limited three-seed DistilBERT training-sensitivity evidence and unpaired language groups. The output-hijacking family has only three examples. No blanket data licence is granted by this README - confirm applicable licensing and release permissions separately.
