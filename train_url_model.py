"""
CyberGuard Threat Intelligence Dashboard
Module 1: URL Threat Model Training (train_url_model.py)
Author: Member 1 - URL Threat Engine (Tabular ML)

Builds a comprehensive training dataset of legitimate and phishing URLs,
extracts 20 lexical features, trains a Random Forest classifier with
cross-validation, evaluates on holdout data, and exports 'url_model.pkl'.

Dataset: 100 Legit + 100 Phishing = 200 URLs
Cross-Validation: 5-Fold StratifiedKFold
Test Split: 20% Stratified Holdout
"""

import os
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier
from sklearn.metrics import (classification_report, accuracy_score, precision_score,
                              recall_score, f1_score, roc_auc_score, confusion_matrix)

from url_features import extract_features, FEATURE_COLUMNS, explain_url_features

# =========================================================
#  LEGITIMATE URLS (Label = 0)
#  Diverse: news, tech, banking, gov, edu, ecommerce, cloud
# =========================================================
LEGITIMATE_URLS = [
    # Major search & web
    "https://www.google.com",
    "https://www.google.com/search?q=machine+learning+tutorial",
    "https://accounts.google.com/login",
    "https://www.bing.com/search?q=python",
    "https://duckduckgo.com/?q=phishing+detection",

    # Developer platforms
    "https://github.com/torvalds/linux",
    "https://github.com/scikit-learn/scikit-learn",
    "https://gitlab.com/explore",
    "https://bitbucket.org/product",
    "https://stackoverflow.com/questions/tagged/python",
    "https://docs.python.org/3/library/re.html",
    "https://pypi.org/project/scikit-learn/",
    "https://npmjs.com/package/express",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP",

    # Cloud & productivity
    "https://portal.azure.com/",
    "https://console.aws.amazon.com/",
    "https://cloud.google.com/products",
    "https://app.netlify.com/sites",
    "https://vercel.com/dashboard",
    "https://heroku.com/platform",
    "https://docker.com/products/docker-desktop",
    "https://kubernetes.io/docs/home/",

    # Shopping & commerce
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.ebay.com/sch/i.html?_nkw=laptop",
    "https://www.walmart.com/electronics",
    "https://www.target.com/c/electronics",
    "https://www.bestbuy.com/laptops",
    "https://www.etsy.com/shop/handmade",

    # Banking & finance (legitimate)
    "https://www.paypal.com/us/home",
    "https://chase.com/personal/banking",
    "https://bankofamerica.com/online-banking",
    "https://wellsfargo.com/mortgage/",
    "https://citibank.com/credit-cards",
    "https://stripe.com/docs/api",
    "https://www.coinbase.com/dashboard",

    # Social & media
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.reddit.com/r/cybersecurity/",
    "https://www.linkedin.com/feed/",
    "https://twitter.com/elonmusk",
    "https://www.instagram.com/explore/",
    "https://www.facebook.com/groups/python",
    "https://medium.com/topic/artificial-intelligence",

    # News & media
    "https://www.bbc.com/news/world",
    "https://www.cnn.com/world",
    "https://www.nytimes.com/section/technology",
    "https://www.reuters.com/technology",
    "https://www.theguardian.com/technology",
    "https://news.ycombinator.com/",
    "https://www.bbcnews.com/technology",

    # Education
    "https://en.wikipedia.org/wiki/Phishing",
    "https://en.wikipedia.org/wiki/Machine_learning",
    "https://mit.edu/research",
    "https://stanford.edu/academics",
    "https://harvard.edu/admissions",
    "https://coursera.org/browse",
    "https://edx.org/course/computer-science",
    "https://www.khanacademy.org/computing",

    # AI / ML platforms
    "https://openai.com/research",
    "https://huggingface.co/models",
    "https://anthropic.com/claude",
    "https://www.kaggle.com/datasets",
    "https://scikit-learn.org/stable/modules/ensemble.html",
    "https://flask.palletsprojects.com/en/latest/",

    # Microsoft & Apple ecosystem
    "https://www.microsoft.com/en-us/windows",
    "https://learn.microsoft.com/en-us/azure/",
    "https://www.apple.com/macbook-pro/",
    "https://support.apple.com/iphone",
    "https://office.microsoft.com/en-us",

    # Streaming & entertainment
    "https://www.netflix.com/browse",
    "https://www.spotify.com/us/premium",
    "https://www.twitch.tv/directory",
    "https://www.hulu.com/series",

    # Tools & utilities
    "https://dropbox.com/home",
    "https://slack.com/help",
    "https://zoom.us/pricing",
    "https://trello.com/b/boards",
    "https://notion.so/workspace",
    "https://www.figma.com/files/recent",

    # Cybersecurity (legit)
    "https://www.virustotal.com/gui/home",
    "https://haveibeenpwned.com/",
    "https://shodan.io/explore",
    "https://www.cloudflare.com/learning/security/what-is-ddos/",

    # Archive & reference
    "https://archive.org/web/",
    "https://www.w3schools.com/python/",

    # Pakistan / regional legit
    "https://www.pta.gov.pk/",
    "https://www.hec.gov.pk/",
    "https://www.dawn.com/",
    "https://geo.tv/latest-news",
    "https://ubldigital.com/",
    "https://www.habibmetro.com/",
    "https://www.jazzcash.com.pk/",
    "https://easypaisa.com.pk/",
    "https://www.daraz.pk/catalog/",
    "https://www.foodpanda.pk/",
]

# =========================================================
#  PHISHING / MALICIOUS URLS (Label = 1)
#  Diverse: brand spoof, IP hosting, bad TLD, HTTPS phish,
#           custom domains, homograph, typosquatting, etc.
# =========================================================
PHISHING_URLS = [
    # IP-based hosting (classic phishing)
    "http://192.168.1.105/paypal/login.php?cmd=verify_account",
    "http://142.250.190.46/signin.html?session=893278912389",
    "http://104.244.42.1/twitter-badge-verification/login",
    "http://185.220.101.45/admin/panel.php",
    "http://10.0.0.1/bank/account-login.html",

    # Suspicious TLD (.xyz, .top, .buzz, .club, .tk etc.)
    "http://secure-paypal-account-update.xyz/login.php",
    "http://apple-id-verify-locked.top/security/update-credentials",
    "http://netflix-billing-update.buzz/account/login?token=398129",
    "http://microsoft-office365-verify.club/signin.aspx?auth=8849",
    "http://chase-bank-verify-security.tk/online/access.php",
    "http://wellsfargo-banking-alert.ml/verification/step1",
    "http://bankofamerica-customer-support.ga/secure/login",
    "http://amazon-prize-winner-claim.gq/claim?user=victim",
    "http://google-drive-shared-invoice.cf/view?doc=992834",
    "http://secure-login-netflix-verify.top/billing",
    "http://paypal-verification-portal.xyz/confirm-account",
    "http://amazon-prime-prize-winner.buzz/survey",

    # Long hyphenated brand spoof domains
    "http://www.paypal.com.account-verification-service.xyz/cgi-bin/webscr",
    "http://secure.login.apple.com.credential-harvest.top/auth/id",
    "http://login-verify-account.bank-secure-support.buzz/portal",
    "http://secure-chase-online-login.link/banking/signin",
    "http://secure-chase-online-login.link/banking/account-verification",
    "http://www.netflix.com.billing-update.xyz/renew-subscription",
    "http://paypal-account-verify.xyz/update?auth=992834",

    # HTTPS phishing with custom spoof domains (no bad TLD - most dangerous)
    "https://login.microsoft-secure.com/verify",
    "https://my.bank-update-required.com/account",
    "https://secure.paypal-login.com/account/verify",
    "https://signin.apple-id-verify.com/auth",
    "https://accounts.google-login-verify.com/oauth2",
    "https://www.amazon-account-locked.com/secure/login",
    "https://microsoft365-portal.com/login?redirect=/onedrive",
    "https://netflix-subscription.com/billing-update",
    "https://facebook-security-review.com/checkpoint",
    "https://instagram-verify-account.com/copyright/appeal",
    "https://support.paypal-service.com/resolution-center",
    "https://login.wellsfargo-secure.com/online-banking",
    "https://my.bankofamerica-secure.com/account-access",
    "https://portal.chase-banking.com/sign-in",

    # Credential/auth in URL path
    "http://user:password@malicious-phish-domain.xyz/login",
    "http://account-recovery-security-reset.ga/verify.php?u=victim",
    "http://unauthorized-activity-detected-alert.ml/resolve",

    # Crypto / wallet phishing
    "http://update-wallet-crypto-metamask.top/connect-wallet?auth=1",
    "http://binance-secure-verification.xyz/kyc/update",
    "http://coinbase-pro-security-lockout.icu/restore-access",
    "http://kraken-exchange-kyc-compliance.club/verify-now",
    "http://ledger-live-hardware-recovery-seed.top/restore",
    "http://trezor-bridge-firmware-update.xyz/update-wallet",
    "https://metamask-airdrop-verify.com/claim?wallet=connect",
    "https://binance-gift-card.com/redeem?code=9823",

    # Gov/tax phishing
    "http://irs-tax-refund-claim-portal.click/refund.php?id=992384",
    "http://covid19-relief-stimulus-payment.top/stimulus/apply",
    "https://irs-gov-refund.com/file?year=2024",
    "https://stimulus-check-portal.com/apply-now",

    # Shipping / delivery phishing
    "http://fedex-package-tracking-reschedule.top/track?pkg=99283",
    "http://dhl-express-customs-fee-pay.buzz/payment/checkout",
    "http://usps-delivery-redirection-service.club/redeliver",
    "http://dhl-package-delayed-customs-duty.xyz/pay-invoice",
    "https://fedex-delivery-portal.com/reschedule?ref=98234",
    "https://usps-tracking-update.com/redelivery-fee",

    # Gaming / social platform lures
    "http://steam-community-free-skins-trade.xyz/trade?offer=883",
    "http://discord-nitro-free-gift.top/claim/nitro?code=9823",
    "http://whatsapp-web-login-session.buzz/scan-qr-code",
    "https://discord-gift-code.com/redeem?code=FREENTR0",
    "https://free-robux-roblox.com/claim?user=victim",

    # Social media account takeover
    "http://instagram-copyright-infringement-appeal.xyz/appeal",
    "http://facebook-security-checkpoint-confirm.top/identity",
    "http://linkedin-job-application-portal.cf/apply?resume=hack",
    "https://facebook-login-secure.com/checkpoint/verify",
    "https://instagram-appeals-team.com/disabled-account",

    # Document / e-sign phishing
    "http://adobe-document-cloud-sign.gq/pdf/invoice-payment",
    "http://docusign-envelope-review-sign.work/docusign/login",
    "https://docusign-review.com/document/sign?id=883821",
    "https://adobe-sign-portal.com/request/signature",

    # Telecom phishing
    "http://att-yahoo-mail-login-expired.ml/webmail/relogin",
    "http://comcast-xfinity-service-restoration.ga/pay-bill",
    "http://spectrum-bill-discount-center.cf/claim-discount",
    "http://t-mobile-account-security-pin.gq/verify-pin",
    "http://verizon-wireless-free-upgrade.xyz/device-upgrade",

    # Retail phishing
    "http://walmart-giftcard-survey-winner.buzz/survey?win=500",
    "http://target-blackfriday-coupons-download.top/deal",
    "https://amazon-winners-lucky-draw.com/claim?ref=23994",

    # Punycode / homograph
    "http://xn--ggle-0nd.com/login-account-verify",
    "http://xn--pple-43d.com/id/verify-credentials",

    # DGA (high entropy random domain)
    "http://suspicious-domain-dga99823478912.xyz/drop/payload.exe",
    "http://xk3lm92pqr7nt.top/cmd/shell?session=0x9f8a",

    # Pakistan-specific identity lures
    "http://cnic.sims.pk/verify-sim-owner",
    "http://paksim-database-cnic-tracker.top/search.php",
    "https://nadra-cnic-verify.com/check?cnic=12345-6789012-3",
    "https://sims-pk-tracker.com/owner?number=03001234567",
    "http://cnic-database-search.xyz/lookup.php",

    # Typosquatting
    "https://www.faceb00k.com/login",
    "https://www.twltter.com/account",
    "https://www.amaz0n.com/security-alert",
    "https://www.paypall.com/signin",
    "https://www.googgle.com/account/verify",

    # Redirect / URL shortener abuse
    "http://bit.ly/3fakelink?redirect=http://steal.xyz/creds",
    "http://tinyurl.com/phish9823?next=http://harvest.top/pass",
]


def create_training_dataset():
    """Generates feature matrices and labels from the curated URL corpus."""
    rows = []
    labels = []

    for url in LEGITIMATE_URLS:
        feats = extract_features(url)
        rows.append(feats)
        labels.append(0)

    for url in PHISHING_URLS:
        feats = extract_features(url)
        rows.append(feats)
        labels.append(1)

    df = pd.DataFrame(rows)
    df['label'] = labels
    return df


def train_model(output_path='url_model.pkl'):
    """
    Trains the URL threat classifier with cross-validation.
    Uses an ensemble of Random Forest + Gradient Boosting (soft voting).
    Evaluates on a 20% stratified holdout split.
    """
    print(f"[*] Building training corpus: {len(LEGITIMATE_URLS)} legitimate + {len(PHISHING_URLS)} phishing URLs")
    df = create_training_dataset()
    X = df[FEATURE_COLUMNS]
    y = df['label']

    print(f"[*] Total samples: {len(df)} | Features: {len(FEATURE_COLUMNS)}")
    print(f"[*] Class distribution — Safe: {sum(y==0)} | Phishing: {sum(y==1)}")

    # 80/20 Stratified Train-Test Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    print(f"[*] Train: {len(X_train)} samples | Test (holdout): {len(X_test)} samples")

    # Random Forest (primary classifier)
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,
        min_samples_split=4,
        min_samples_leaf=2,
        max_features='sqrt',
        class_weight='balanced',
        random_state=42
    )

    # Gradient Boosting (secondary -- catches subtle patterns)
    gb = GradientBoostingClassifier(
        n_estimators=100,
        max_depth=4,
        learning_rate=0.08,
        subsample=0.85,
        random_state=42
    )

    # Soft Voting Ensemble (averages probabilities)
    clf = VotingClassifier(
        estimators=[('rf', rf), ('gb', gb)],
        voting='soft',
        weights=[2, 1]  # RF gets 2x weight
    )

    # 5-Fold Cross Validation on training set
    print("\n[*] Running 5-Fold Stratified Cross-Validation...")
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_acc = cross_val_score(clf, X_train, y_train, cv=skf, scoring='accuracy')
    cv_f1  = cross_val_score(clf, X_train, y_train, cv=skf, scoring='f1')
    cv_auc = cross_val_score(clf, X_train, y_train, cv=skf, scoring='roc_auc')

    print(f"  CV Accuracy : {cv_acc.mean()*100:.2f}% +/- {cv_acc.std()*100:.2f}%")
    print(f"  CV F1-Score : {cv_f1.mean()*100:.2f}% +/- {cv_f1.std()*100:.2f}%")
    print(f"  CV ROC-AUC  : {cv_auc.mean():.4f} +/- {cv_auc.std():.4f}")

    # Train final model on full training set
    print("\n[*] Training final ensemble on full training split...")
    clf.fit(X_train, y_train)

    # Evaluate on holdout test set (UNSEEN data)
    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)[:, 1]

    acc  = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec  = recall_score(y_test, y_pred, zero_division=0)
    f1   = f1_score(y_test, y_pred, zero_division=0)
    auc  = roc_auc_score(y_test, y_prob)
    cm   = confusion_matrix(y_test, y_pred)

    print("\n--- Holdout Test Set Evaluation (Unseen Data) ---")
    print(f"  Accuracy  : {acc * 100:.2f}%")
    print(f"  Precision : {prec * 100:.2f}%")
    print(f"  Recall    : {rec * 100:.2f}%")
    print(f"  F1-Score  : {f1 * 100:.2f}%")
    print(f"  ROC-AUC   : {auc:.4f}")
    print(f"\n  Confusion Matrix:")
    print(f"               Pred Safe  Pred Phishing")
    print(f"  Actual Safe   : {cm[0][0]:4d}        {cm[0][1]:4d}")
    print(f"  Actual Phish  : {cm[1][0]:4d}        {cm[1][1]:4d}")
    print("\nClassification Report:\n", classification_report(y_test, y_pred, target_names=['Safe', 'Phishing']))

    # Feature importance (from RF sub-estimator only)
    rf_fitted = clf.estimators_[0]
    importances = rf_fitted.feature_importances_
    feat_importance_dict = dict(zip(FEATURE_COLUMNS, [round(float(v), 4) for v in importances]))
    sorted_features = sorted(feat_importance_dict.items(), key=lambda x: x[1], reverse=True)
    print("Top 7 Most Informative Features:")
    for feat, imp in sorted_features[:7]:
        print(f"  - {feat}: {imp:.4f}")

    # Save model bundle
    bundle = {
        'model': clf,
        'model_type': 'VotingEnsemble(RF+GB)',
        'feature_columns': FEATURE_COLUMNS,
        'feature_importances': feat_importance_dict,
        'metrics': {
            'accuracy': round(acc, 4),
            'precision': round(prec, 4),
            'recall': round(rec, 4),
            'f1_score': round(f1, 4),
            'roc_auc': round(auc, 4),
            'cv_accuracy_mean': round(float(cv_acc.mean()), 4),
            'cv_f1_mean': round(float(cv_f1.mean()), 4),
            'train_samples': len(X_train),
            'test_samples': len(X_test),
        }
    }

    joblib.dump(bundle, output_path)
    print(f"\n[OK] Model bundle saved to: {output_path}")
    return bundle


def predict_url(raw_url: str, model_path='url_model.pkl') -> dict:
    """
    Inference: assess threat score and risk level for any URL.
    Uses ensemble probability + heuristic rule booster.
    """
    if not os.path.exists(model_path):
        train_model(output_path=model_path)

    bundle = joblib.load(model_path)
    model = bundle['model']

    features = extract_features(raw_url)
    df_features = pd.DataFrame([features])[FEATURE_COLUMNS]

    from url_features import is_trusted_domain
    from urllib.parse import urlparse
    temp_target = raw_url if raw_url.startswith(('http://', 'https://')) else 'http://' + raw_url
    try:
        parsed_host = urlparse(temp_target).hostname or ''
    except Exception:
        parsed_host = ''

    flags = explain_url_features(features, raw_url)

    # Shortened URLs conceal their final destination. Do not call them phishing
    # automatically, but never report them as clean without resolving the target.
    shortener_domains = {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at",
        "lnkd.in", "youtu.be", "trib.al", "s.id"
    }
    normalized_host = parsed_host.lower().rstrip(".")
    is_shortener = normalized_host in shortener_domains
    if is_shortener and not any(f.get("rule") == "URL shortener detected" for f in flags):
        flags.append({
            "rule": "URL shortener detected",
            "severity": "medium",
            "description": "This shortened URL hides its final destination. The link is unverified; inspect the expanded destination before treating it as safe."
        })

    # Whitelist bypass for verified trusted domains
    if is_trusted_domain(parsed_host):
        return {
            'url': raw_url,
            'risk_score': 2.0,
            'risk_level': "Safe",
            'phishing_probability': 0.02,
            'features': features,
            'flags': flags
        }

    # ML ensemble probability
    probs = model.predict_proba(df_features)[0]
    phish_prob = float(probs[1])

    # Heuristic penalty booster (adds up to ~40 pts for critical flags)
    heuristic_penalty = sum(
        18 if f['severity'] == 'high' else
        10 if f['severity'] == 'medium' else 3
        for f in flags
    )

    # Calibrated composite risk score
    raw_risk = (phish_prob * 100) + (heuristic_penalty * 0.45)
    # A shortener alone is not proof of phishing. Use a moderate-risk floor
    # so the UI reports it as Suspicious/Unverified rather than Safe.
    if is_shortener:
        raw_risk = max(raw_risk, 40)
    risk_score = min(100, max(0, round(raw_risk, 1)))

    if risk_score >= 65:
        risk_level = "High Risk"
    elif risk_score >= 35:
        risk_level = "Suspicious"
    else:
        risk_level = "Safe"

    return {
        'url': raw_url,
        'risk_score': risk_score,
        'risk_level': risk_level,
        'phishing_probability': round(phish_prob, 4),
        'features': features,
        'flags': flags
    }


if __name__ == '__main__':
    train_model()
    print("\n--- Live Prediction Test ---")
    test_urls = [
        "https://github.com/explore",
        "http://paypal-account-verify.xyz/update?auth=992834",
        "http://192.168.0.1/admin-login.html",
        "https://login.microsoft-secure.com/verify",
        "https://cnic.sims.pk/",
    ]
    for u in test_urls:
        res = predict_url(u)
        print(f"\nURL: {res['url']}")
        print(f"Risk Score: {res['risk_score']}% [{res['risk_level']}] | ML Prob: {res['phishing_probability']}")
        print(f"Flags: {[f['rule'] for f in res['flags']]}")
