import os
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import cross_val_score
from feature_extractor import extract_features

# ════════════════════════════════════════════════════════════════════════════
# DATASET  (0 = légitime, 1 = phishing)
# ════════════════════════════════════════════════════════════════════════════

# ── URLs légitimes ──────────────────────────────────────────────────────────
LEGIT = [
    # Grands sites
    "https://google.com",
    "https://www.google.fr/search?q=meteo",
    "https://facebook.com",
    "https://www.facebook.com/login",
    "https://github.com",
    "https://github.com/torvalds/linux",
    "https://amazon.com",
    "https://www.amazon.fr/dp/B08N5WRWNW",
    "https://wikipedia.org",
    "https://en.wikipedia.org/wiki/Python_(programming_language)",
    "https://microsoft.com",
    "https://login.microsoftonline.com",
    "https://apple.com",
    "https://www.apple.com/iphone",
    "https://youtube.com",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://twitter.com",
    "https://linkedin.com",
    "https://www.linkedin.com/in/example",
    "https://netflix.com",
    "https://instagram.com",
    "https://www.instagram.com/accounts/login",
    # Banques / institutions légitimes
    "https://www.paypal.com/signin",
    "https://www.paypal.com/fr/webapps/mpp/home",
    "https://www.ebay.com/signin",
    "https://www.ebay.fr",
    # Gouv / éducation
    "https://impots.gouv.fr",
    "https://www.service-public.fr",
    "https://education.gouv.fr",
    "https://ameli.fr",
    "https://caf.fr",
    # Médias / tech
    "https://lemonde.fr",
    "https://bbc.co.uk",
    "https://stackoverflow.com",
    "https://docs.python.org/3/library/re.html",
    "https://developer.mozilla.org/fr/docs/Web/JavaScript",
    "https://aws.amazon.com/console",
    "https://cloud.google.com",
    "https://portal.azure.com",
]

# ── URLs de phishing ────────────────────────────────────────────────────────
PHISHING = [
    # Classiques avec IP
    "http://192.168.0.1/login",
    "http://192.168.1.254/bank/login",
    "http://10.0.0.1/paypal/signin",
    "http://185.220.101.45/verify-account",
    # TLDs suspects
    "http://paypal-secure-login.tk",
    "http://secure-paypal-confirm.tk",
    "http://amazon-prize.ml",
    "http://facebook-account-verify.ga",
    "http://microsoft-alert.xyz",
    "http://apple-id-verify.top",
    "http://netflix-billing-update.icu",
    "http://ebay-login-verify.cf",
    # Sous-domaines leurres
    "http://paypal.com.evil-login.ru/signin",
    "http://login.facebook.com.evil.tk/verify",
    "http://secure.amazon.com.phish.xyz/account",
    "http://account.apple.com.id-verify.cc/signin",
    "http://signin.microsoft.com.login-alert.top",
    # Mots-clés d'action
    "http://bank-update-security.com/verify-now",
    "http://verify-account-now.com/login",
    "http://update-your-password-now.com",
    "http://confirm-your-account.com/secure/login",
    "http://urgent-account-verify.com/password/reset",
    "http://secure-login-alert.com/credentials/update",
    # Longs avec beaucoup de paramètres
    "http://paypal-secure-login.verify-now.tk/account?redirect=login&token=xyz&session=abc",
    "http://amazon-order-confirm.com/order?id=12345&verify=true&login=required&urgent=1",
    "http://ebay-login-verify.com/account?user=victim&action=confirm&secure=update",
    # Typosquatting
    "http://g00gle-login.com/signin",
    "http://amaz0n-offers.com/free-prize",
    "http://paypa1-secure.com/login",
    "http://faceb00k-verify.com/account",
    "http://app1e-id-update.com/signin",
    # Domaines générés automatiquement (entropie élevée)
    "http://xkzpqmwv.com/login",
    "http://rtbnvxkzm.xyz/verify",
    "http://qzxvbmprn.top/secure",
    # Usurpation avec port non standard
    "http://paypal.com:8080/login",
    "http://bankofamerica-secure.com:9090/verify",
    # @ dans l'URL
    "http://secure@paypal-login.com",
    "http://user:password@fake-bank.com/login",
    # Double slash / path redirect
    "http://phishing.com//redirect?url=https://paypal.com",
    # Chemin très long
    "http://malicious-domain.com/secure/login/verify/account/password/confirm/update/now",
]

data = [(url, 0) for url in LEGIT] + [(url, 1) for url in PHISHING]

# ════════════════════════════════════════════════════════════════════════════
# ENTRAÎNEMENT
# ════════════════════════════════════════════════════════════════════════════

print(f"Dataset : {len(LEGIT)} légitimes, {len(PHISHING)} phishing = {len(data)} total\n")

X = [extract_features(url) for url, _ in data]
y = [label for _, label in data]

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=None,
    min_samples_split=2,
    class_weight="balanced",   # compense les déséquilibres de classes
    random_state=42,
)
model.fit(X, y)

# Validation croisée rapide
cv_scores = cross_val_score(model, X, y, cv=5, scoring="f1")
print(f"F1 cross-val (5 folds) : {cv_scores.round(3)}  →  moyenne {cv_scores.mean():.3f}\n")

os.makedirs("model", exist_ok=True)
joblib.dump(model, "model/model.pkl")
print("✓ Modèle entraîné et sauvegardé dans model/model.pkl")