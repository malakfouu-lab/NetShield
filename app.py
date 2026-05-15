from flask import Flask, render_template, request, jsonify
import joblib
import platform
from feature_extractor import (
    extract_features, get_url_trust_score, decompose_url,
)
from password_analyzer import analyze_password, generate_from_info, generate_random
from wifi_scanner import run_scan

app   = Flask(__name__)
model = joblib.load("model/model.pkl")

SYSTEM = platform.system()


@app.route("/")
def home():
    return render_template("index.html", active_tab="url")


@app.route("/predict", methods=["POST"])
def predict():
    url        = request.form["url"]
    features   = extract_features(url)
    prediction = model.predict([features])[0]
    proba      = model.predict_proba([features])[0][1]
    trust      = get_url_trust_score(url, prediction, proba)
    decomp     = decompose_url(url)
    result     = "Phishing détecté !" if prediction == 1 else "URL légitime"

    feature_names = [
        "Longueur URL", "Longueur domaine", "Longueur path", "Sous-domaines",
        "Présence @", "Tirets", "Points", "Double slash", "HTTPS", "IP dans URL",
        "Mots suspects", "Entropie", "Ratio consonnes", "TLD suspect",
        "Nb paramètres", "Port non standard", "Usurpation marque", "Typosquatting",
        "Sous-domaine max", "Chiffres domaine", "Long. domaine enregistré", "Tirets domaine",
    ]
    features_analysis = [
        {"name": feature_names[i], "value": features[i]}
        for i in range(len(features))
    ]

    return render_template(
        "index.html",
        prediction        = result,
        url               = url,
        is_phishing       = (prediction == 1),
        trust             = trust,
        decomp            = decomp,
        features_raw      = features,
        features_analysis = features_analysis,
        trust_score       = trust["score"],
        signals           = trust["signals"],
        phishing_proba    = round(proba * 100, 1),
        active_tab        = "url",
    )


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(force=True)
    url  = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "URL manquante"}), 400

    features   = extract_features(url)
    prediction = int(model.predict([features])[0])
    proba      = float(model.predict_proba([features])[0][1])
    trust      = get_url_trust_score(url, prediction, proba)
    decomp     = decompose_url(url)

    return jsonify({
        "url":        url,
        "prediction": prediction,
        "proba":      round(proba, 4),
        "trust":      trust,
        "decomp":     decomp,
        "features":   features,
    })


@app.route("/wifi")
def wifi():
    result = run_scan()
    return render_template(
        "index.html",
        networks   = result["networks"],
        alerts     = result["alerts"],
        dangerous  = result["dangerous"],
        wifi_stats = result["stats"],
        active_tab = "wifi",
    )


@app.route("/wifi/scan-json")
def wifi_scan_json():
    return jsonify(run_scan())


@app.route("/password")
def password():
    return render_template("index.html", active_tab="password")


@app.route("/password/analyze", methods=["POST"])
def password_analyze():
    pwd    = request.form.get("password", "")
    result = analyze_password(pwd)
    return render_template("index.html", active_tab="password",
                           pwd_result=result, pwd_input=pwd)


@app.route("/password/generate", methods=["POST"])
def password_generate():
    name    = request.form.get("name", "")
    surname = request.form.get("surname", "")
    age     = request.form.get("age", "")
    keyword = request.form.get("keyword", "")
    pet     = request.form.get("pet", "")
    city    = request.form.get("city", "")
    length  = max(12, min(32, int(request.form.get("length", 16))))

    if any([name, surname, age, keyword, pet, city]):
        gen = generate_from_info(name, surname, age, keyword, pet, city, length)
    else:
        gen = generate_random(3, length)

    return render_template("index.html", active_tab="password", gen_result=gen)


if __name__ == "__main__":
    app.run(debug=True)