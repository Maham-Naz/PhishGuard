"""Inference helpers for the trained PhishGuard email text model."""
from pathlib import Path
import joblib

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / 'models' / 'email_model.joblib'
_model = None
_load_error = None

def load_email_model(force_reload=False):
    global _model, _load_error
    if force_reload:
        _model = None
        _load_error = None
    if _model is None and _load_error is None:
        try:
            if not MODEL_PATH.exists():
                raise FileNotFoundError(f'Email model not found: {MODEL_PATH}')
            _model = joblib.load(MODEL_PATH)
        except Exception as exc:
            _load_error = str(exc)
    return _model

def predict_email(text):
    """Return phishing probability (0..1), predicted label and availability."""
    model = load_email_model()
    if model is None:
        return {'available': False, 'phishing_probability': None,
                'prediction': None, 'error': _load_error}
    probabilities = model.predict_proba([str(text)])
    classes = list(model.classes_)
    phishing_index = classes.index(1)
    probability = float(probabilities[0][phishing_index])
    return {'available': True, 'phishing_probability': probability,
            'prediction': 'phishing' if probability >= 0.5 else 'legitimate'}
