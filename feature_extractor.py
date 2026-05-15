import re
import math
import socket
from urllib.parse import urlparse, parse_qs

# ─── TLDs suspects (gratuits / très utilisés en phishing) ───────────────────
SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq",   # Freenom gratuits
    ".xyz", ".top", ".club", ".online",
    ".site", ".fun", ".buzz", ".icu",
    ".pw", ".cc", ".su", ".ru",
}

# ─── Marques fréquemment usurpées ───────────────────────────────────────────
BRAND_KEYWORDS = [
    "paypal", "amazon", "facebook", "instagram", "netflix",
    "apple", "microsoft", "google", "ebay", "twitter",
    "linkedin", "whatsapp", "snapchat", "tiktok", "youtube",
    "bankofamerica", "wellsfargo", "chase", "citibank",
    "dhl", "fedex", "ups", "usps", "laposte",
    "impots", "ameli", "caf", "pole-emploi",
]

# ─── Vrais domaines des marques (pour détecter l'usurpation) ────────────────
LEGIT_BRAND_DOMAINS = {
    "paypal":     ["paypal.com"],
    "amazon":     ["amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de"],
    "facebook":   ["facebook.com", "fb.com"],
    "instagram":  ["instagram.com"],
    "netflix":    ["netflix.com"],
    "apple":      ["apple.com", "icloud.com"],
    "microsoft":  ["microsoft.com", "live.com", "outlook.com"],
    "google":     ["google.com", "google.fr", "googleapis.com", "gmail.com"],
    "ebay":       ["ebay.com", "ebay.fr"],
    "twitter":    ["twitter.com", "x.com"],
    "linkedin":   ["linkedin.com"],
    "whatsapp":   ["whatsapp.com"],
    "dhl":        ["dhl.com", "dhl.fr"],
    "fedex":      ["fedex.com"],
    "ups":        ["ups.com"],
    "impots":     ["impots.gouv.fr"],
    "ameli":      ["ameli.fr"],
    "caf":        ["caf.fr"],
}

# ─── Mots d'action suspects ─────────────────────────────────────────────────
ACTION_WORDS = [
    "login", "signin", "sign-in", "log-in",
    "verify", "verification", "validate",
    "secure", "security", "alert",
    "update", "upgrade",
    "account", "password", "passwd", "credential",
    "confirm", "confirmation",
    "bank", "billing", "payment", "pay",
    "free", "prize", "winner", "claim", "reward",
    "urgent", "important", "limited",
    "click", "here", "now",
]

# ─── Typosquatting : variantes connues ─────────────────────────────────────
TYPO_PATTERNS = [
    (r"go+gle",        "google"),
    (r"am[a4]z[o0]n",  "amazon"),
    (r"p[a4]yp[a4]l",  "paypal"),
    (r"f[a4]c[e3]book","facebook"),
    (r"[mn]icrosoft",  "microsoft"),
    (r"app1e",         "apple"),
    (r"twitt?er",      "twitter"),
    (r"netfl[i1]x",    "netflix"),
    (r"ins[t7]agram",  "instagram"),
    (r"[li1]inked[il1]n","linkedin"),
]


# ════════════════════════════════════════════════════════════════════════════
# UTILITAIRES
# ════════════════════════════════════════════════════════════════════════════

def get_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    n = len(text)
    for f in freq.values():
        p = f / n
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def get_tld(domain: str) -> str:
    """Extrait le TLD (ex: .com, .co.uk, .tk)."""
    parts = domain.lower().split(".")
    if len(parts) >= 2:
        # Gère les double-TLD courants comme .co.uk
        if parts[-2] in ("co", "com", "org", "net", "gov", "edu") and len(parts) >= 3:
            return f".{parts[-2]}.{parts[-1]}"
        return f".{parts[-1]}"
    return ""


def get_registered_domain(domain: str) -> str:
    """Retourne le domaine enregistré (ex: paypal-secure.com → paypal-secure.com)."""
    parts = domain.lower().split(".")
    if len(parts) >= 2:
        if parts[-2] in ("co", "com", "org", "net", "gov", "edu") and len(parts) >= 3:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])
    return domain


def consonant_ratio(s: str) -> float:
    """Ratio de consonnes : élevé si domaine généré algorithmiquement."""
    s = re.sub(r'[^a-z]', '', s.lower())
    if not s:
        return 0.0
    vowels = sum(1 for c in s if c in "aeiouy")
    return round((len(s) - vowels) / len(s), 3)


def detect_brand_impersonation(url: str, domain: str):
    """
    Retourne (brand_found: bool, is_impersonation: bool, brand_name: str).
    brand_found = une marque connue apparaît dans l'URL.
    is_impersonation = cette marque apparaît mais le domaine enregistré n'est pas le vrai.
    """
    url_lower = url.lower()
    reg_domain = get_registered_domain(domain)

    for brand, legit_domains in LEGIT_BRAND_DOMAINS.items():
        if brand in url_lower:
            # La marque est mentionnée — est-on sur le vrai domaine ?
            if any(reg_domain == ld for ld in legit_domains):
                return True, False, brand   # Légitime
            return True, True, brand         # Usurpation

    # Marques sans domaine de référence connu
    for brand in BRAND_KEYWORDS:
        if brand not in LEGIT_BRAND_DOMAINS and brand in url_lower:
            return True, True, brand

    return False, False, ""


def detect_typosquatting(domain: str):
    """Retourne (is_typo: bool, targeted_brand: str)."""
    d = domain.lower()
    for pattern, brand in TYPO_PATTERNS:
        if re.search(pattern, d):
            return True, brand
    return False, ""


# ════════════════════════════════════════════════════════════════════════════
# EXTRACTION DE FEATURES (pour le modèle ML)
# ════════════════════════════════════════════════════════════════════════════

def extract_features(url: str) -> list:
    """Retourne un vecteur de 22 features numériques."""
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    reg_domain = get_registered_domain(domain)
    tld = get_tld(domain)
    path = parsed.path
    query = parsed.query
    subdomains = domain.split(".")[:-2]

    features = []

    # ── Longueur ────────────────────────────────────────────────────────────
    features.append(len(url))                            # 1. Longueur totale
    features.append(len(domain))                         # 2. Longueur domaine
    features.append(len(path))                          # 3. Longueur path

    # ── Structure ───────────────────────────────────────────────────────────
    features.append(max(0, len(domain.split(".")) - 2)) # 4. Nb sous-domaines
    features.append(1 if "@" in url else 0)             # 5. Présence @
    features.append(url.count("-"))                      # 6. Nb tirets
    features.append(url.count("."))                      # 7. Nb points
    features.append(1 if "//" in path else 0)           # 8. Double slash dans path
    features.append(1 if url.startswith("https") else 0) # 9. HTTPS

    # ── Contenu domaine ─────────────────────────────────────────────────────
    ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    features.append(1 if re.search(ip_pattern, domain) else 0)  # 10. IP dans URL

    action_hits = sum(w in url.lower() for w in ACTION_WORDS)
    features.append(min(action_hits, 10))               # 11. Mots d'action suspects

    features.append(get_entropy(domain))                # 12. Entropie domaine
    features.append(consonant_ratio(reg_domain.split(".")[0]))  # 13. Ratio consonnes

    # ── TLD ─────────────────────────────────────────────────────────────────
    features.append(1 if tld in SUSPICIOUS_TLDS else 0) # 14. TLD suspect

    # ── Paramètres ──────────────────────────────────────────────────────────
    features.append(len(parse_qs(query)))               # 15. Nb paramètres GET
    port = parsed.port
    features.append(1 if port and port not in [80, 443] else 0)  # 16. Port non standard

    # ── Marque / typo ───────────────────────────────────────────────────────
    _, is_impersonation, _ = detect_brand_impersonation(url, domain)
    features.append(1 if is_impersonation else 0)       # 17. Usurpation de marque

    is_typo, _ = detect_typosquatting(domain)
    features.append(1 if is_typo else 0)                # 18. Typosquatting

    # ── Sous-domaine long ou complexe ───────────────────────────────────────
    longest_sub = max((len(s) for s in subdomains), default=0)
    features.append(longest_sub)                        # 19. Longueur max sous-domaine

    # ── Chiffres dans le domaine ────────────────────────────────────────────
    features.append(sum(c.isdigit() for c in reg_domain))  # 20. Chiffres dans domaine

    # ── Longueur du domaine enregistré ──────────────────────────────────────
    features.append(len(reg_domain))                    # 21. Longueur domaine enregistré

    # ── Tirets dans le domaine enregistré ───────────────────────────────────
    features.append(reg_domain.count("-"))              # 22. Tirets dans domaine enregistré

    return features


# ════════════════════════════════════════════════════════════════════════════
# TRUST SCORE (pour l'affichage)
# ════════════════════════════════════════════════════════════════════════════

def get_url_trust_score(url: str, prediction: int, proba: float) -> dict:
    """
    Retourne un dict avec : score (0-100), level, color, signals (liste d'indicateurs).
    """
    score = 100
    signals = []          # [(label, severity)]  severity: "low"|"medium"|"high"
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    reg_domain = get_registered_domain(domain)
    tld = get_tld(domain)

    # ── Probabilité modèle ──────────────────────────────────────────────────
    model_penalty = int(proba * 55)
    score -= model_penalty

    # ── HTTPS ───────────────────────────────────────────────────────────────
    if not url.startswith("https"):
        score -= 15
        signals.append(("Pas de HTTPS", "high"))

    # ── Adresse IP ──────────────────────────────────────────────────────────
    if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', domain):
        score -= 15
        signals.append(("IP brute au lieu d'un domaine", "high"))

    # ── @ dans l'URL ────────────────────────────────────────────────────────
    if "@" in url:
        score -= 10
        signals.append(("Caractère @ dans l'URL", "high"))

    # ── TLD suspect ─────────────────────────────────────────────────────────
    if tld in SUSPICIOUS_TLDS:
        score -= 12
        signals.append((f"TLD suspect : {tld}", "high"))

    # ── Marque usurpée ──────────────────────────────────────────────────────
    brand_found, is_impersonation, brand_name = detect_brand_impersonation(url, domain)
    if is_impersonation:
        score -= 20
        signals.append((f"Marque usurpée : « {brand_name} »", "high"))

    # ── Typosquatting ───────────────────────────────────────────────────────
    is_typo, typo_brand = detect_typosquatting(domain)
    if is_typo:
        score -= 15
        signals.append((f"Typosquatting de « {typo_brand} »", "high"))

    # ── Mots d'action ───────────────────────────────────────────────────────
    for w in ACTION_WORDS:
        if w in url.lower():
            score -= 4
            signals.append((f'Mot-clé suspect : "{w}"', "medium"))
            if len([s for s in signals if "Mot-clé" in s[0]]) >= 3:
                break  # Plafonner les signaux de mots-clés

    # ── Nombre de sous-domaines ─────────────────────────────────────────────
    nb_sub = len(domain.split(".")) - 2
    if nb_sub >= 3:
        score -= 8
        signals.append((f"{nb_sub} niveaux de sous-domaines", "medium"))
    elif nb_sub == 2:
        score -= 3
        signals.append(("Double sous-domaine", "low"))

    # ── URL très longue ─────────────────────────────────────────────────────
    if len(url) > 100:
        score -= 8
        signals.append((f"URL très longue ({len(url)} cars)", "medium"))
    elif len(url) > 60:
        score -= 3
        signals.append((f"URL longue ({len(url)} cars)", "low"))

    # ── Entropie élevée ─────────────────────────────────────────────────────
    entropy = get_entropy(domain)
    if entropy > 4.0:
        score -= 8
        signals.append((f"Entropie élevée : {entropy}", "medium"))
    elif entropy > 3.5:
        score -= 3
        signals.append((f"Entropie modérée : {entropy}", "low"))

    # ── Ratio consonnes élevé (domaine généré) ──────────────────────────────
    cr = consonant_ratio(reg_domain.split(".")[0])
    if cr > 0.80:
        score -= 8
        signals.append((f"Domaine à consonantes élevées ({int(cr*100)}%)", "medium"))

    # ── Tirets dans le domaine ──────────────────────────────────────────────
    dashes = reg_domain.count("-")
    if dashes >= 2:
        score -= 6
        signals.append((f"{dashes} tirets dans le domaine", "medium"))
    elif dashes == 1:
        score -= 2

    # ── Port non standard ───────────────────────────────────────────────────
    if parsed.port and parsed.port not in [80, 443]:
        score -= 8
        signals.append((f"Port non standard : {parsed.port}", "medium"))

    # ── Clamp ───────────────────────────────────────────────────────────────
    score = max(0, min(100, score))

    if score >= 70:
        level, color = "Sûr",       "green"
    elif score >= 45:
        level, color = "Suspect",   "orange"
    else:
        level, color = "Dangereux", "red"

    return {
        "score":   score,
        "level":   level,
        "color":   color,
        "signals": signals,
    }


# ════════════════════════════════════════════════════════════════════════════
# DÉCOMPOSITION VISUELLE DE L'URL
# ════════════════════════════════════════════════════════════════════════════

def decompose_url(url: str) -> dict:
    """
    Retourne la décomposition annotée de l'URL pour l'affichage.
    Chaque segment a : text, label, color, tooltip.
    """
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    reg_domain = get_registered_domain(domain)
    tld = get_tld(domain)
    subdomains_parts = domain.replace(reg_domain, "").rstrip(".")

    _, is_impersonation, brand_name = detect_brand_impersonation(url, domain)
    is_typo, typo_brand = detect_typosquatting(domain)

    segments = []

    # Schéma
    scheme = parsed.scheme + "://"
    if parsed.scheme == "https":
        segments.append({"text": scheme, "label": "HTTPS", "color": "green",
                         "tooltip": "Connexion chiffrée"})
    else:
        segments.append({"text": scheme, "label": "HTTP non sécurisé", "color": "red",
                         "tooltip": "Trafic non chiffré — données interceptables"})

    # Sous-domaines
    if subdomains_parts:
        sub_color = "orange" if is_impersonation else "yellow"
        sub_tip = f"Usurpe la marque « {brand_name} »" if is_impersonation else "Sous-domaine"
        segments.append({"text": subdomains_parts + ".", "label": "sous-domaine",
                         "color": sub_color, "tooltip": sub_tip})

    # Domaine enregistré
    dom_label = "domaine suspect"
    dom_color = "red"
    dom_tip = ""
    if is_impersonation:
        dom_tip = f"Domaine frauduleux usurpant « {brand_name} »"
    elif is_typo:
        dom_tip = f"Typosquatting de « {typo_brand} »"
    elif tld in SUSPICIOUS_TLDS:
        dom_tip = f"TLD gratuit/suspect : {tld}"
    else:
        dom_label = "domaine"
        dom_color = "neutral"
        dom_tip = "Domaine enregistré"
    segments.append({"text": reg_domain, "label": dom_label, "color": dom_color,
                     "tooltip": dom_tip})

    # Port
    if parsed.port and parsed.port not in [80, 443]:
        segments.append({"text": f":{parsed.port}", "label": "port non standard",
                         "color": "orange", "tooltip": f"Port {parsed.port} inhabituel"})

    # Path
    if parsed.path and parsed.path != "/":
        path_color = "neutral"
        path_label = "chemin"
        action_in_path = [w for w in ACTION_WORDS if w in parsed.path.lower()]
        if action_in_path:
            path_color = "orange"
            path_label = f"chemin suspect ({action_in_path[0]})"
        segments.append({"text": parsed.path, "label": path_label,
                         "color": path_color, "tooltip": "Chemin de la ressource"})

    # Query
    if parsed.query:
        segments.append({"text": "?" + parsed.query, "label": "paramètres",
                         "color": "yellow", "tooltip": "Paramètres GET"})

    return {
        "segments": segments,
        "registered_domain": reg_domain,
        "tld": tld,
        "is_impersonation": is_impersonation,
        "brand_name": brand_name,
        "is_typosquatting": is_typo,
        "typo_target": typo_brand,
        "subdomains": subdomains_parts,
        "entropy": get_entropy(domain),
        "consonant_ratio": consonant_ratio(reg_domain.split(".")[0]),
    }