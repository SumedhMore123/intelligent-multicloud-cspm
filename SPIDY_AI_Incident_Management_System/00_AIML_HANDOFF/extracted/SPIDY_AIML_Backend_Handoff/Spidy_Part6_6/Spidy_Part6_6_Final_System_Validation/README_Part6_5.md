# SPIDY Part 6.5 — Performance and Evaluation Testing

## Included
- Existing Part 3/4/5 modules and four trained sklearn pipelines from Part 6.4.
- Original CSPM classification, contextual-risk, IAM training datasets.
- Original structured remediation KB JSONL.
- `spidy_part6_5_evaluation.py` and `run_part6_5_isolated.py`.

## Evaluation
1. CSPM binary classifier: accuracy, balanced accuracy, precision, recall,
   specificity, macro-F1, MCC, ROC-AUC, average precision, Brier score,
   confusion matrix and majority-class baseline.
2. CSPM category classifier: accuracy, balanced accuracy, macro/weighted F1,
   confusion matrix and per-class report.
3. Contextual risk regressor: MAE, RMSE, R2, median absolute error, residual bias,
   and fraction within five/ten points.
4. IAM classifier: same binary metrics, with exact reproducible stratified
   70/15/15 split, random_state=42, matching training.
5. RAG: provider/category-stratified held-out KB queries, TF-IDF retrieval,
   proxy Precision@5/Recall@5/MRR and retrieval latency. Proxy relevance means
   same provider/category/resource_type; not human judgment.
6. Runtime: single-row latency p50/p95, batch throughput, model file sizes,
   local prompt-construction latency. Actual live LLM and cloud API latency
   are explicitly not measured.

## Colab execution
Open `SPIDY_Part6_5_Performance_Evaluation.ipynb`. Upload exactly
`Spidy_Part6_5_Performance_Evaluation.zip` if prompted and run the six cells
in order. The notebook uses a separate Python process with scikit-learn 1.8.0;
it does not restart the active Colab kernel.

## Important
All labeled datasets and risk scores are synthetic/scenario-defined. Metrics
are development benchmarks only, not proof of real-world cloud-security
accuracy. No live LLM/cloud API is called and no cloud changes/rollbacks occur.
