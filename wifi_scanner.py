import re
import subprocess
import platform
import os
import json
from pathlib import Path

SYSTEM = platform.system()

# ── Fichier de simulation (injecté par wifi_simulator.py) ───────────────────
SIM_FILE = Path(__file__).parent / "wifi_sim_data.json"

# ── SSID leurres classiques ─────────────────────────────────────────────────
HONEYPOT_SSIDS = [
    "free wifi", "freewifi", "free-wifi", "public wifi", "public-wifi",
    "airport wifi", "airport-wifi", "hotel wifi", "hotel-wifi",
    "guest wifi", "guest-wifi", "wifi gratuit", "free internet",
    "open wifi", "wifi libre", "connexion gratuite",
    "starbucks", "mcdonalds wifi", "burger king wifi",
]

# ── Opérateurs connus (pour détecter les imitations) ────────────────────────
KNOWN_OPERATORS = [
    "orange", "sfr", "bouygues", "free", "freebox", "livebox",
    "bbox", "maroctelecom", "inwi", "meditel", "att", "verizon",
    "comcast", "xfinity", "tmobile", "spectrum", "bt", "sky",
    "virgin", "vodafone", "o2", "three", "telenet", "proximus",
]

# ── Fabricants BSSID connus (OUI prefix) ────────────────────────────────────
# Un BSSID dont le préfixe n'est dans aucune base connue = potentiellement forgé
KNOWN_OUI_PREFIXES = {
    "00:50:f2", "00:1a:11", "fc:ec:da", "d8:07:b6", "a4:c3:f0",
    "00:14:bf", "00:18:e7", "00:1c:10", "00:22:55", "00:25:9c",
    "b0:be:76", "c8:3a:35", "e4:f4:c6", "f8:1a:67", "18:d6:c7",
    "44:94:fc", "50:c7:bf", "ac:84:c9", "dc:a6:32", "e8:65:d4",
}


# ════════════════════════════════════════════════════════════════════════════
# SCAN WINDOWS
# ════════════════════════════════════════════════════════════════════════════

def _scan_windows() -> list[dict]:
    networks = []
    try:
        # Double scan pour maximiser la détection
        subprocess.run(
            ["netsh", "wlan", "show", "networks"],
            capture_output=True, timeout=5
        )
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True, text=True,
            encoding="utf-8", errors="ignore", timeout=15,
        )
        current = None
        for line in result.stdout.split("\n"):
            ls = line.strip()

            m = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", ls)
            if m:
                if current:
                    networks.append(current)
                current = {
                    "ssid": m.group(1).strip(),
                    "bssids": [], "security": "Unknown",
                    "signal": 0, "channel": "", "radio_type": "",
                }
                continue

            if current is None:
                continue

            bm = re.match(
                r"^BSSID\s+\d+\s*:\s*"
                r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:"
                r"[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})$", ls)
            if bm:
                current["bssids"].append(bm.group(1).upper())
                continue

            sm = re.match(r"^Signal\s*:\s*(\d+)%", ls)
            if sm and current["signal"] == 0:
                current["signal"] = int(sm.group(1))
                continue

            if re.match(r"^(Authentification|Authentication)\s*:", ls):
                current["security"] = ls.split(":", 1)[-1].strip()
                continue

            cm = re.match(r"^(Canal|Channel)\s*:\s*(\S+)", ls)
            if cm:
                current["channel"] = cm.group(2)
                continue

            rm = re.match(r"^(Type de radio|Radio type)\s*:\s*(.+)", ls)
            if rm:
                current["radio_type"] = rm.group(2).strip()
                continue

        if current:
            networks.append(current)

    except Exception as e:
        print(f"[wifi_scanner] Erreur Windows : {e}")
    return networks


# ════════════════════════════════════════════════════════════════════════════
# SCAN LINUX
# ════════════════════════════════════════════════════════════════════════════

def _scan_linux() -> list[dict]:
    networks = []
    try:
        result = subprocess.run(
            ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,SECURITY",
             "device", "wifi", "list"],
            capture_output=True, text=True, timeout=10,
        )
        for line in result.stdout.strip().split("\n"):
            parts = line.split(":")
            if len(parts) >= 4:
                networks.append({
                    "ssid": parts[0],
                    "bssids": [":".join(parts[1:7]).upper()],
                    "signal": int(parts[7]) if len(parts) > 7 and parts[7].lstrip("-").isdigit() else 0,
                    "security": parts[-1] if parts[-1] else "OPEN",
                    "channel": "", "radio_type": "",
                })
    except Exception as e:
        print(f"[wifi_scanner] Erreur Linux : {e}")
    return networks


# ════════════════════════════════════════════════════════════════════════════
# SIMULATION (injecte des réseaux fictifs pour les tests)
# ════════════════════════════════════════════════════════════════════════════

def _load_simulated() -> list[dict]:
    if SIM_FILE.exists():
        try:
            with open(SIM_FILE, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return []


# ════════════════════════════════════════════════════════════════════════════
# LOGIQUE D'ANALYSE
# ════════════════════════════════════════════════════════════════════════════

def _is_same_router(b1: str, b2: str) -> bool:
    """Deux BSSIDs du même routeur physique (AP multi-bandes) ?"""
    try:
        p1 = [int(x, 16) for x in b1.split(":")]
        p2 = [int(x, 16) for x in b2.split(":")]
        if p1[:4] != p2[:4]:
            return False
        diff = abs(p1[4] * 256 + p1[5] - p2[4] * 256 - p2[5])
        return diff <= 4
    except Exception:
        return False


def _detect_evil_twins(networks: list[dict]) -> dict[str, bool]:
    ssid_bssids: dict[str, list] = {}
    for net in networks:
        ssid = net.get("ssid", "")
        for bssid in net.get("bssids", []):
            ssid_bssids.setdefault(ssid, []).append(bssid)

    result = {}
    for ssid, bssids in ssid_bssids.items():
        unique = list(set(bssids))
        if len(unique) <= 1:
            result[ssid] = False
            continue
        twin = any(
            not _is_same_router(unique[i], unique[j])
            for i in range(len(unique))
            for j in range(i + 1, len(unique))
        )
        result[ssid] = twin
    return result


def _oui_is_suspicious(bssid: str) -> bool:
    """BSSID dont le préfixe OUI est inconnu (potentiellement forgé)."""
    prefix = ":".join(bssid.lower().split(":")[:3])
    return prefix not in KNOWN_OUI_PREFIXES


def _assess_network(net: dict, evil_twin_map: dict) -> dict:
    issues   = []   # liste courte pour l'affichage badge
    explains = []   # cartes explicatives détaillées
    risk     = 0

    ssid      = net.get("ssid", "").strip()
    security  = net.get("security", "").upper()
    signal    = net.get("signal", 0)
    bssids    = net.get("bssids", [])
    channel   = net.get("channel", "")
    radio     = net.get("radio_type", "")
    simulated = net.get("_simulated", False)

    # ── 1. Chiffrement ──────────────────────────────────────────────────────
    sec_clean = re.sub(r"[^A-Z0-9]", "", security)

    if any(x in sec_clean for x in ["OPEN", "NONE", "OUVERT"]) or sec_clean in ["", "UNKNOWN"]:
        issues.append("Réseau ouvert")
        risk += 35
        explains.append({
            "icon": "fa-lock-open", "severity": "critical",
            "title": "Réseau sans chiffrement",
            "detail": (
                "Tout le trafic circule en clair. Un attaquant à portée peut "
                "capturer vos mots de passe, cookies, messages avec Wireshark "
                "ou tcpdump sans aucun outil spécialisé."
            ),
            "advice": "N'utilisez jamais ce réseau sans VPN actif.",
        })
    elif "WEP" in sec_clean:
        issues.append("WEP obsolète")
        risk += 25
        explains.append({
            "icon": "fa-shield-halved", "severity": "high",
            "title": "Chiffrement WEP (cassable en < 5 min)",
            "detail": (
                "WEP (1997) est cryptographiquement cassé depuis 2001. "
                "L'outil aircrack-ng peut déchiffrer la clé en quelques minutes "
                "avec 40 000 paquets capturés."
            ),
            "advice": "Équivalent à un réseau ouvert. Évitez ou utilisez un VPN.",
        })
    elif "WPA3" in sec_clean:
        explains.append({
            "icon": "fa-shield", "severity": "safe",
            "title": "WPA3 — Chiffrement moderne",
            "detail": "SAE (Dragonfly) résiste aux attaques par dictionnaire hors-ligne.",
            "advice": "",
        })
    elif "WPA2" in sec_clean:
        explains.append({
            "icon": "fa-shield", "severity": "safe",
            "title": "WPA2 — Chiffrement solide",
            "detail": "Solide si le mot de passe est long (>12 cars). Vulnérable aux attaques PMKID si le mot de passe est faible.",
            "advice": "",
        })
    elif "WPA" in sec_clean:
        risk += 5
        explains.append({
            "icon": "fa-shield-halved", "severity": "low",
            "title": "WPA — Vieillissant",
            "detail": "Vulnérable au TKIP MIC attack. Préférez WPA2 ou WPA3.",
            "advice": "Acceptable si mot de passe fort, mais mettez le routeur à jour.",
        })

    # ── 2. SSID honeypot ────────────────────────────────────────────────────
    ssid_lower = ssid.lower()
    for trap in HONEYPOT_SSIDS:
        if trap in ssid_lower:
            issues.append("SSID honeypot")
            risk += 30
            explains.append({
                "icon": "fa-fish", "severity": "high",
                "title": "Nom de réseau leurre (honeypot)",
                "detail": (
                    f"« {ssid} » est un nom classiquement utilisé pour attirer "
                    "des victimes. L'attaquant compte sur le fait que les gens "
                    "se connectent automatiquement à des réseaux au nom accrocheur."
                ),
                "advice": "Ne vous connectez jamais à ce réseau.",
            })
            break

    # ── 3. Evil Twin ────────────────────────────────────────────────────────
    if evil_twin_map.get(ssid, False):
        issues.append("Evil Twin !")
        risk += 80
        explains.append({
            "icon": "fa-user-secret", "severity": "critical",
            "title": "Attaque Evil Twin détectée",
            "detail": (
                f"Plusieurs points d'accès DIFFÉRENTS diffusent le SSID « {ssid} ». "
                "C'est la signature d'une attaque Evil Twin : un attaquant imite "
                "le réseau légitime pour intercepter tout votre trafic (MITM). "
                "Vos credentials, sessions bancaires, emails sont en danger."
            ),
            "advice": "DANGER IMMÉDIAT. Déconnectez-vous. N'entrez aucun mot de passe.",
        })

    # ── 4. Signal fort + réseau non sécurisé ────────────────────────────────
    if signal > 80 and risk >= 30:
        issues.append("Signal anormal")
        risk += 20
        explains.append({
            "icon": "fa-tower-broadcast", "severity": "high",
            "title": "Signal anormalement fort sur réseau suspect",
            "detail": (
                f"Signal de {signal}% sur un réseau problématique. "
                "Un AP malveillant placé près de vous émet souvent à pleine puissance "
                "pour que votre appareil s'y connecte préférentiellement."
            ),
            "advice": "Méfiez-vous des réseaux très forts que vous n'avez jamais vus.",
        })

    # ── 5. SSID caché ────────────────────────────────────────────────────────
    if not ssid or ssid == "--":
        issues.append("SSID caché")
        risk += 15
        explains.append({
            "icon": "fa-eye-slash", "severity": "medium",
            "title": "SSID masqué",
            "detail": (
                "Ce réseau ne diffuse pas son nom. Cacher le SSID est souvent "
                "perçu comme une sécurité, mais les outils comme airodump-ng "
                "le révèlent instantanément. Cela peut aussi indiquer un AP de test malveillant."
            ),
            "advice": "Connectez-vous uniquement si vous connaissez le propriétaire.",
        })

    # ── 6. Imitation d'opérateur ─────────────────────────────────────────────
    matched_op = next((op for op in KNOWN_OPERATORS if op in ssid_lower), None)
    if matched_op and not evil_twin_map.get(ssid, False):
        # N'alerter que si réseau ouvert ou signal fort
        if "OPEN" in sec_clean or signal > 65:
            issues.append(f"Imite {matched_op}")
            risk += 20
            explains.append({
                "icon": "fa-building", "severity": "medium",
                "title": f"Imite l'opérateur « {matched_op} »",
                "detail": (
                    f"Ce réseau contient le nom d'un opérateur connu (« {matched_op} ») "
                    "avec un signal fort ou sans chiffrement. "
                    "Les faux hotspots d'opérateurs sont courants dans les lieux publics."
                ),
                "advice": "Vérifiez auprès de votre opérateur si ce réseau est officiel.",
            })

    # ── 7. BSSID forgé (OUI inconnu) ─────────────────────────────────────────
    suspicious_bssids = [b for b in bssids if _oui_is_suspicious(b)]
    if suspicious_bssids and len(bssids) > 0:
        pct = len(suspicious_bssids) / len(bssids)
        if pct > 0.5:
            issues.append("MAC suspect")
            risk += 15
            explains.append({
                "icon": "fa-microchip", "severity": "medium",
                "title": "Adresse MAC (BSSID) suspecte",
                "detail": (
                    f"L'adresse MAC {suspicious_bssids[0]} ne correspond à aucun "
                    "fabricant connu. Les attaquants utilisent souvent des adresses MAC "
                    "aléatoires ou forgées pour masquer leur équipement réel."
                ),
                "advice": "Signe possible d'un équipement malveillant ou d'un AP virtuel (hostapd).",
            })

    # ── 8. Canal 1/6/11 sur réseau ouvert ────────────────────────────────────
    # Les canaux 1, 6, 11 sont les plus courants — un AP malveillant sur un canal rare
    # évite la détection passive
    if channel and channel not in ["1", "6", "11", "36", "40", "44", "48"]:
        if risk >= 20:
            issues.append(f"Canal inhabituel ({channel})")
            risk += 5
            explains.append({
                "icon": "fa-wave-square", "severity": "low",
                "title": f"Canal WiFi inhabituel : {channel}",
                "detail": (
                    f"Ce réseau utilise le canal {channel}, peu commun pour un AP légitime. "
                    "Certains AP malveillants choisissent des canaux rares pour éviter "
                    "la détection par les scanners passifs."
                ),
                "advice": "Indicateur mineur — à considérer en combinaison avec d'autres alertes.",
            })

    # ── 9. Réseau simulé (badge pour les tests) ──────────────────────────────
    if simulated:
        explains.append({
            "icon": "fa-flask", "severity": "info",
            "title": "Réseau SIMULÉ (test)",
            "detail": "Ce réseau a été injecté par wifi_simulator.py à des fins de test.",
            "advice": "",
        })

    # ── 10. Réseau sain ───────────────────────────────────────────────────────
    if risk == 0:
        explains.append({
            "icon": "fa-circle-check", "severity": "safe",
            "title": "Aucune menace détectée",
            "detail": "Chiffrement à jour, SSID non suspect, BSSID unique et connu.",
            "advice": "",
        })

    risk  = min(risk, 100)
    trust = max(0, 100 - risk)

    if   risk >= 70: level = "CRITICAL"
    elif risk >= 45: level = "HIGH"
    elif risk >= 20: level = "MEDIUM"
    elif risk >= 10: level = "LOW"
    else:            level = "SAFE"

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "safe": 5}
    explains.sort(key=lambda x: severity_order.get(x["severity"], 99))

    return {
        "ssid":         ssid or "(caché)",
        "bssids":       bssids,
        "security":     net.get("security", ""),
        "signal":       signal,
        "channel":      channel,
        "radio_type":   radio,
        "trust_score":  trust,
        "risk_score":   risk,
        "level":        level,
        "issues":       issues,
        "explains":     explains,
        "is_evil_twin": evil_twin_map.get(ssid, False),
        "simulated":    simulated,
    }


# ════════════════════════════════════════════════════════════════════════════
# POINT D'ENTRÉE PUBLIC
# ════════════════════════════════════════════════════════════════════════════

def run_scan() -> dict:
    """
    Lance le scan + charge les simulations.
    Retourne :
        {
          "networks": [...],   ← tous les réseaux évalués
          "alerts":   [...],   ← evil twins
          "dangerous":[...],   ← HIGH/CRITICAL
          "stats": {...}
        }
    """
    raw = []
    if SYSTEM == "Windows":
        raw = _scan_windows()
    elif SYSTEM == "Linux":
        raw = _scan_linux()

    # Ajoute les réseaux simulés
    simulated = _load_simulated()
    for s in simulated:
        s["_simulated"] = True
    raw += simulated

    evil_map = _detect_evil_twins(raw)
    networks = [_assess_network(n, evil_map) for n in raw]

    # Déduplique par SSID (garde le plus risqué)
    seen: dict[str, dict] = {}
    for net in networks:
        ssid = net["ssid"]
        if ssid not in seen or net["risk_score"] > seen[ssid]["risk_score"]:
            seen[ssid] = net
    networks = list(seen.values())
    networks.sort(key=lambda n: -n["risk_score"])

    alerts    = [n for n in networks if n["is_evil_twin"]]
    dangerous = [n for n in networks if n["level"] in ("HIGH", "CRITICAL")]

    stats = {
        "total":     len(networks),
        "safe":      sum(1 for n in networks if n["level"] == "SAFE"),
        "medium":    sum(1 for n in networks if n["level"] in ("LOW", "MEDIUM")),
        "dangerous": len(dangerous),
        "evil_twin": len(alerts),
        "simulated": len(simulated),
    }

    return {"networks": networks, "alerts": alerts, "dangerous": dangerous, "stats": stats}