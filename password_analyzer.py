import re
import math
import random
import string

# ─── Listes noires ───────────────────────────────────────────────────────────
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "qwerty", "abc123", "111111", "123123", "admin", "letmein",
    "welcome", "monkey", "dragon", "master", "sunshine", "princess",
    "azerty", "0000", "1234", "motdepasse", "soleil", "bonjour",
}

KEYBOARD_PATTERNS = [
    "qwerty", "azerty", "qwertz", "asdfgh", "zxcvbn",
    "123456", "654321", "111111", "000000", "abcdef",
    "qweasd", "123qwe", "azertyui",
]

# ─── Substitutions leet speak pour génération ────────────────────────────────
LEET = {
    'a': '@', 'e': '3', 'i': '!', 'o': '0',
    's': '$', 't': '7', 'b': '8', 'g': '9',
    'l': '1', 'z': '2',
}

SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?"


# ════════════════════════════════════════════════════════════════════════════
# ANALYSE DU MOT DE PASSE
# ════════════════════════════════════════════════════════════════════════════

def get_entropy(password: str) -> float:
    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'[0-9]', password): charset += 10
    if re.search(r'[^a-zA-Z0-9]', password): charset += 32
    if charset == 0:
        return 0.0
    return round(len(password) * math.log2(charset), 2)


def check_patterns(password: str) -> list:
    issues = []
    p = password.lower()

    for pattern in KEYBOARD_PATTERNS:
        if pattern in p:
            issues.append(f"Séquence clavier détectée : '{pattern}'")

    if re.search(r'(.)\1{2,}', password):
        issues.append("Caractères répétés (ex: aaa, 111)")

    if re.search(r'(012|123|234|345|456|567|678|789|890)', password):
        issues.append("Séquence numérique croissante")

    if re.search(r'(987|876|765|654|543|432|321|210)', password):
        issues.append("Séquence numérique décroissante")

    if re.search(r'(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)', p):
        issues.append("Séquence alphabétique détectée")

    return issues


def analyze_password(password: str) -> dict:
    if not password:
        return {"score": 0, "level": "Vide", "color": "gray", "issues": [], "suggestions": [], "entropy": 0, "corrections": []}

    score = 0
    issues = []
    suggestions = []
    corrections = []

    # ── Longueur ────────────────────────────────────────────────────────────
    length = len(password)
    if length >= 16:
        score += 30
    elif length >= 12:
        score += 22
    elif length >= 8:
        score += 12
    else:
        score += 4
        issues.append(f"Trop court ({length} caractères)")
        suggestions.append("Utilisez au moins 12 caractères")

    # ── Types de caractères ──────────────────────────────────────────────────
    has_lower   = bool(re.search(r'[a-z]', password))
    has_upper   = bool(re.search(r'[A-Z]', password))
    has_digit   = bool(re.search(r'[0-9]', password))
    has_special = bool(re.search(r'[^a-zA-Z0-9]', password))

    char_types = sum([has_lower, has_upper, has_digit, has_special])
    score += char_types * 10

    if not has_lower:
        issues.append("Aucune minuscule")
        suggestions.append("Ajoutez des lettres minuscules")
        corrections.append(("Ajouter une minuscule", "a"))
    if not has_upper:
        issues.append("Aucune majuscule")
        suggestions.append("Ajoutez des lettres majuscules")
        corrections.append(("Mettre une lettre en majuscule", password[0].upper() + password[1:]))
    if not has_digit:
        issues.append("Aucun chiffre")
        suggestions.append("Ajoutez des chiffres")
        corrections.append(("Ajouter des chiffres", password + "42"))
    if not has_special:
        issues.append("Aucun caractère spécial")
        suggestions.append("Ajoutez des caractères spéciaux (!@#$...)")
        corrections.append(("Ajouter un caractère spécial", password + "!"))

    # ── Mot de passe commun ─────────────────────────────────────────────────
    if password.lower() in COMMON_PASSWORDS:
        score = max(0, score - 40)
        issues.append("Mot de passe extrêmement courant")
        suggestions.append("Évitez les mots de passe communs")

    # ── Patterns ────────────────────────────────────────────────────────────
    pattern_issues = check_patterns(password)
    if pattern_issues:
        score = max(0, score - len(pattern_issues) * 8)
        issues.extend(pattern_issues)
        suggestions.append("Évitez les séquences prévisibles")

    # ── Entropie ────────────────────────────────────────────────────────────
    entropy = get_entropy(password)
    if entropy >= 60:
        score += 20
    elif entropy >= 40:
        score += 10
    elif entropy < 25:
        score -= 10
        issues.append(f"Entropie faible ({entropy} bits)")

    # ── Clamp ───────────────────────────────────────────────────────────────
    score = max(0, min(100, score))

    if   score >= 80: level, color = "Très fort",  "green"
    elif score >= 60: level, color = "Fort",        "blue"
    elif score >= 40: level, color = "Moyen",       "orange"
    elif score >= 20: level, color = "Faible",      "red"
    else:             level, color = "Très faible", "red"

    # ── Correction automatique ──────────────────────────────────────────────
    improved = auto_improve(password)

    return {
        "score":        score,
        "level":        level,
        "color":        color,
        "entropy":      entropy,
        "length":       length,
        "has_lower":    has_lower,
        "has_upper":    has_upper,
        "has_digit":    has_digit,
        "has_special":  has_special,
        "issues":       issues,
        "suggestions":  suggestions,
        "improved":     improved,
    }


def auto_improve(password: str) -> str:
    """Améliore automatiquement le mot de passe en gardant sa base."""
    p = list(password)

    # Leet speak sur quelques caractères
    leet_count = 0
    for i, c in enumerate(p):
        if c.lower() in LEET and random.random() > 0.5 and leet_count < 3:
            p[i] = LEET[c.lower()]
            leet_count += 1

    # Majuscule aléatoire
    for i, c in enumerate(p):
        if c.isalpha() and random.random() > 0.6:
            p[i] = c.upper()
            break

    # Ajouter chiffres si manquants
    if not any(c.isdigit() for c in p):
        p.insert(random.randint(0, len(p)), str(random.randint(10, 99)))

    # Ajouter spécial si manquant
    if not any(c in SPECIAL_CHARS for c in p):
        p.insert(random.randint(0, len(p)), random.choice("!@#$%&*"))

    # Allonger si trop court
    while len(p) < 12:
        p.append(random.choice(string.ascii_letters + string.digits + "!@#$"))

    return "".join(p)


# ════════════════════════════════════════════════════════════════════════════
# GÉNÉRATION PERSONNALISÉE
# ════════════════════════════════════════════════════════════════════════════

def generate_from_info(
    name: str = "",
    surname: str = "",
    age: str = "",
    keyword: str = "",
    pet: str = "",
    city: str = "",
    length: int = 16,
) -> dict:
    """
    Génère 3 mots de passe forts basés sur les infos utilisateur.
    Les infos sont transformées, jamais utilisées brutes.
    """
    parts = []

    # Collecter les fragments
    fragments = []
    for info in [name, surname, keyword, pet, city]:
        info = info.strip()
        if info and len(info) >= 2:
            fragments.append(info.lower())

    if age.strip().isdigit():
        fragments.append(age.strip())

    if not fragments:
        return generate_random(3, length)

    passwords = []
    for _ in range(3):
        random.shuffle(fragments)
        base_parts = []

        for frag in fragments[:3]:
            transformed = _transform_fragment(frag)
            base_parts.append(transformed)

        # Assembler avec séparateurs
        separators = random.choice(["-", ".", "_", "@", "!"])
        base = separators.join(base_parts)

        # Compléter jusqu'à la longueur voulue
        while len(base) < length:
            base += random.choice(string.ascii_letters + string.digits + "!@#$%&*")

        # Tronquer si trop long
        base = base[:length]

        # Garantir la diversité
        base = _ensure_diversity(base)
        passwords.append(base)

    return {"passwords": passwords, "based_on": fragments}


def _transform_fragment(frag: str) -> str:
    """Transforme un fragment de façon non triviale."""
    frag = list(frag)
    result = []

    for i, c in enumerate(frag):
        r = random.random()
        if r < 0.3 and c in LEET:
            result.append(LEET[c])
        elif r < 0.5 and c.isalpha():
            result.append(c.upper())
        else:
            result.append(c)

    # Inverser parfois
    if random.random() > 0.5:
        result = result[::-1]

    # Insérer un chiffre ou spécial
    pos = random.randint(0, len(result))
    if random.random() > 0.5:
        result.insert(pos, str(random.randint(0, 9)))
    else:
        result.insert(pos, random.choice("!@#$%&*"))

    return "".join(result)


def _ensure_diversity(password: str) -> str:
    """Garantit la présence des 4 types de caractères."""
    p = list(password)

    if not any(c.isupper() for c in p):
        idx = next((i for i, c in enumerate(p) if c.isalpha()), 0)
        p[idx] = p[idx].upper()

    if not any(c.isdigit() for c in p):
        p[random.randint(0, len(p)-1)] = str(random.randint(1, 9))

    if not any(c in SPECIAL_CHARS for c in p):
        p[random.randint(0, len(p)-1)] = random.choice("!@#$%&*")

    if not any(c.islower() for c in p):
        idx = next((i for i, c in enumerate(p) if c.isalpha()), 0)
        p[idx] = p[idx].lower()

    return "".join(p)


def generate_random(count: int = 3, length: int = 16) -> dict:
    """Génère des mots de passe aléatoires forts."""
    passwords = []
    for _ in range(count):
        chars = (
            random.choices(string.ascii_lowercase, k=length // 4) +
            random.choices(string.ascii_uppercase, k=length // 4) +
            random.choices(string.digits,          k=length // 4) +
            random.choices(SPECIAL_CHARS,          k=length - 3 * (length // 4))
        )
        random.shuffle(chars)
        passwords.append("".join(chars))
    return {"passwords": passwords, "based_on": []}