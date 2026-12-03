"""Train the PhishGuard email text classifier.

The included starter CSV is synthetic educational data. Replace/augment it with
properly licensed, reviewed real email corpora before making performance claims.
"""
from pathlib import Path
import argparse
import json
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / 'dataset' / 'email_training_data.csv'
MODEL_PATH = BASE_DIR / 'models' / 'email_model.joblib'
METRICS_PATH = BASE_DIR / 'models' / 'email_training_metrics.json'

def main():
    parser = argparse.ArgumentParser(description='Train PhishGuard email phishing classifier')
    parser.add_argument('--data', default=str(DATA_PATH), help='CSV with text,label columns (0=legitimate, 1=phishing)')
    args = parser.parse_args()
    data = pd.read_csv(args.data)
    if not {'text', 'label'}.issubset(data.columns):
        raise SystemExit('Dataset must contain text and label columns.')
    data = data[['text', 'label']].dropna()
    data['text'] = data['text'].astype(str).str.strip()
    data['label'] = pd.to_numeric(data['label'], errors='coerce')
    data = data.dropna()
    data = data[(data.text.str.len() > 10) & data.label.isin([0, 1])].drop_duplicates('text')
    counts = data.label.value_counts()
    if len(counts) != 2 or counts.min() < 10:
        raise SystemExit('Need at least 10 unique examples for each label (0 and 1).')
    X_train, X_test, y_train, y_test = train_test_split(
        data.text, data.label.astype(int), test_size=0.2, random_state=42, stratify=data.label.astype(int))
    model = Pipeline([
        ('tfidf', TfidfVectorizer(ngram_range=(1, 2), analyzer='word', min_df=2,
                                  max_features=50000, sublinear_tf=True,
                                  strip_accents='unicode')),
        ('classifier', LogisticRegression(max_iter=1500, class_weight='balanced',
                                          solver='liblinear', random_state=42))
    ])
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)
    report = classification_report(y_test, predictions, target_names=['legitimate', 'phishing'], output_dict=True, zero_division=0)
    metrics = {
        'dataset_rows_after_cleaning': int(len(data)),
        'class_counts': {str(k): int(v) for k, v in counts.items()},
        'train_rows': int(len(X_train)), 'test_rows': int(len(X_test)),
        'classification_report': report,
        'confusion_matrix': confusion_matrix(y_test, predictions).tolist(),
        'note': 'Starter dataset is synthetic/template-based. Random split metrics are a smoke test only, not real-world generalization evidence.'
    }
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding='utf-8')
    print(f'Trained on {len(X_train)} rows; held out {len(X_test)} rows.')
    print(classification_report(y_test, predictions, target_names=['legitimate', 'phishing'], zero_division=0))
    print(f'Model saved: {MODEL_PATH}')
    print(f'Metrics saved: {METRICS_PATH}')

if __name__ == '__main__':
    main()
