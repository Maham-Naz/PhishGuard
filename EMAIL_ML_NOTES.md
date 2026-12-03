# Email ML model notes

- Algorithm: scikit-learn Pipeline with TF-IDF word unigrams/bigrams and Logistic Regression.
- Labels: 0 = legitimate, 1 = phishing.
- Starter corpus: 480 synthetic template-based rows created for this project (balanced 240/240); exact-text deduplication leaves 188 unique rows for the current model training run.
- Artifact: `models/email_model.joblib`.
- Training command: `python train_email_model.py`.
- Hybrid score: 65% forensic rule score + 35% ML phishing probability.

## Important limitation
The starter corpus is synthetic and small. It allows the project to demonstrate a real ML training/inference workflow, but it is not evidence of reliable detection on unseen real-world email campaigns. Use a properly licensed, deduplicated, representative email dataset and an independent, source-separated test set before making performance claims or deploying beyond education.
