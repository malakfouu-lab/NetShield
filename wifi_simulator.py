import json
import argparse
import sys
from pathlib import Path

SIM_FILE = Path(__file__).parent / "wifi_sim_data.json"

# ════════════════════════════════════════════════════════════════════════════
# BIBLIOTHÈQUE DE SCÉNARIOS D'ATTAQUE
# ════════════════════════════════════════════════════════════════════════════

SCENARIOS: dict[str, dict] = {

    # ── 1. Evil Twin ─────────────────────────────────────────────────────────
    "evil_twin": {
        "name": "Evil Twin Attack",
        "description": (
            "Simule un AP malveillant qui usurpe le SSID d'un réseau légitime. "
            "Deux BSSIDs différents (OUI distincts) portent le même nom."
        ),
        "networks": [
            {
                "ssid": "Orange-WiFi-5G",
                "bssids": ["F8:1A:67:AA:BB:CC"],   # AP légitime Orange
                "security": "WPA2",
                "signal": 55,
                "channel": "36",
                "radio_type": "802.11ac",
            },
            {
                "ssid": "Orange-WiFi-5G",           # Même SSID
                "bssids": ["00:11:22:33:44:55"],    # OUI inconnu = AP malveillant
                "security": "OPEN",                  # Souvent ouvert
                "signal": 90,                        # Signal plus fort pour attirer
                "channel": "6",
                "radio_type": "802.11n",
            },
        ],
    },

    # ── 2. Honeypot ouvert ───────────────────────────────────────────────────
    "honeypot": {
        "name": "Honeypot (réseau leurre ouvert)",
        "description": (
            "AP ouvert avec un SSID attractif. "
            "L'attaquant attend que des victimes s'y connectent."
        ),
        "networks": [
            {
                "ssid": "Free WiFi",
                "bssids": ["AA:BB:CC:11:22:33"],
                "security": "OPEN",
                "signal": 75,
                "channel": "6",
                "radio_type": "802.11n",
            },
            {
                "ssid": "Airport WiFi",
                "bssids": ["AA:BB:CC:44:55:66"],
                "security": "OPEN",
                "signal": 82,
                "channel": "1",
                "radio_type": "802.11n",
            },
        ],
    },

    # ── 3. Réseau WEP (chiffrement cassable) ─────────────────────────────────
    "wep": {
        "name": "Réseau WEP (chiffrement obsolète)",
        "description": "AP avec chiffrement WEP — cassable en < 5 minutes avec aircrack-ng.",
        "networks": [
            {
                "ssid": "Routeur_Vieux",
                "bssids": ["00:25:9C:AB:CD:EF"],
                "security": "WEP",
                "signal": 60,
                "channel": "11",
                "radio_type": "802.11g",
            },
        ],
    },

    # ── 4. BSSID forgé (MAC aléatoire) ───────────────────────────────────────
    "fake_mac": {
        "name": "AP avec BSSID forgé (MAC aléatoire)",
        "description": (
            "Un AP malveillant (ex: hostapd sur Kali) génère souvent "
            "une adresse MAC aléatoire non associée à aucun fabricant connu."
        ),
        "networks": [
            {
                "ssid": "BBOX-SECURE",
                "bssids": ["DE:AD:BE:EF:00:01"],   # Pas dans KNOWN_OUI_PREFIXES
                "security": "WPA2",
                "signal": 88,
                "channel": "6",
                "radio_type": "802.11n",
            },
        ],
    },

    # ── 5. SSID qui imite un opérateur (signal fort + ouvert) ────────────────
    "operator_spoof": {
        "name": "Faux réseau d'opérateur",
        "description": (
            "AP ouvert avec le nom d'un opérateur connu. "
            "Courant dans les cafés, hôtels, aéroports."
        ),
        "networks": [
            {
                "ssid": "SFR-WiFi-Public",
                "bssids": ["B0:BE:76:12:34:56"],
                "security": "OPEN",
                "signal": 78,
                "channel": "1",
                "radio_type": "802.11n",
            },
            {
                "ssid": "Maroctelecom-Free",
                "bssids": ["CC:DD:EE:FF:00:11"],
                "security": "OPEN",
                "signal": 70,
                "channel": "6",
                "radio_type": "802.11n",
            },
        ],
    },

    # ── 6. Multi-attaque (scénario réaliste complet) ──────────────────────────
    "full_attack": {
        "name": "Scénario complet (Evil Twin + Honeypot + WEP)",
        "description": (
            "Simule un environnement hostile réaliste avec plusieurs types d'attaque "
            "simultanées — idéal pour tester la détection complète."
        ),
        "networks": [
            # Evil twin du réseau de la cafétéria
            {
                "ssid": "Cafeteria-WiFi",
                "bssids": ["AC:84:C9:10:20:30"],    # AP légitime
                "security": "WPA2",
                "signal": 50,
                "channel": "6",
                "radio_type": "802.11ac",
            },
            {
                "ssid": "Cafeteria-WiFi",            # Evil twin
                "bssids": ["00:AA:BB:CC:DD:EE"],    # MAC forgée
                "security": "OPEN",
                "signal": 95,
                "channel": "6",
                "radio_type": "802.11n",
            },
            # Honeypot
            {
                "ssid": "Free Internet",
                "bssids": ["11:22:33:44:55:66"],
                "security": "OPEN",
                "signal": 85,
                "channel": "11",
                "radio_type": "802.11n",
            },
            # WEP
            {
                "ssid": "OldRouter_2G",
                "bssids": ["00:14:BF:AA:BB:CC"],
                "security": "WEP",
                "signal": 45,
                "channel": "1",
                "radio_type": "802.11g",
            },
            # Réseau sain (pour contraste)
            {
                "ssid": "Bureau-Securise",
                "bssids": ["E4:F4:C6:12:34:56"],
                "security": "WPA3",
                "signal": 70,
                "channel": "36",
                "radio_type": "802.11ax",
            },
        ],
    },
}


# ════════════════════════════════════════════════════════════════════════════
# GESTION DU FICHIER DE SIMULATION
# ════════════════════════════════════════════════════════════════════════════

def load_sim() -> list:
    if SIM_FILE.exists():
        try:
            with open(SIM_FILE, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return []


def save_sim(data: list):
    with open(SIM_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"✓ Simulation sauvegardée → {SIM_FILE}")


def add_scenario(key: str):
    if key == "all":
        current = []
        total   = 0
        for k, sc in SCENARIOS.items():
            for net in sc["networks"]:
                current.append(net)
                total += 1
        save_sim(current)
        print(f"✓ {total} réseaux simulés ({len(SCENARIOS)} scénarios) injectés.")
        return

    if key not in SCENARIOS:
        print(f"✗ Scénario inconnu : « {key} »")
        print(f"  Disponibles : {', '.join(SCENARIOS.keys())}, all")
        return

    current = load_sim()
    sc      = SCENARIOS[key]

    # Retire les anciens réseaux du même scénario (par SSID)
    existing_ssids = {n["ssid"] for n in sc["networks"]}
    current = [n for n in current if n.get("ssid") not in existing_ssids]

    current.extend(sc["networks"])
    save_sim(current)
    print(f"✓ Scénario « {sc['name']} » → {len(sc['networks'])} réseau(x) injecté(s).")
    print(f"  {sc['description']}")


def clear_sim():
    save_sim([])
    print("✓ Simulation effacée. Le scanner ne verra plus de réseaux fictifs.")


def list_scenarios():
    print("\n╔══════════════════════════════════════════════════════════╗")
    print("║         SCÉNARIOS D'ATTAQUE WiFi DISPONIBLES             ║")
    print("╠══════════════════════════════════════════════════════════╣")
    for key, sc in SCENARIOS.items():
        nb = len(sc["networks"])
        print(f"║  {key:<20} │ {nb} réseau(x) │ {sc['name'][:28]}")
    print("╠══════════════════════════════════════════════════════════╣")
    print("║  all                  │ Tous les scénarios simultanément  ║")
    print("╚══════════════════════════════════════════════════════════╝\n")
    current = load_sim()
    if current:
        print(f"⚡ Simulation ACTIVE : {len(current)} réseau(x) injecté(s) actuellement.")
    else:
        print("✓ Aucune simulation active.")


def interactive_menu():
    print("\n" + "═" * 58)
    print("   WiFi Attack Simulator — Phishing Detector")
    print("═" * 58)

    while True:
        print("\nOptions :")
        for i, (key, sc) in enumerate(SCENARIOS.items(), 1):
            print(f"  {i}. {sc['name']}")
        print(f"  {len(SCENARIOS)+1}. Injecter TOUS les scénarios")
        print(f"  {len(SCENARIOS)+2}. Effacer la simulation")
        print(f"  {len(SCENARIOS)+3}. Quitter")

        try:
            choice = int(input("\nChoix : ").strip())
        except (ValueError, EOFError):
            continue

        keys = list(SCENARIOS.keys())
        if 1 <= choice <= len(keys):
            add_scenario(keys[choice - 1])
        elif choice == len(SCENARIOS) + 1:
            add_scenario("all")
        elif choice == len(SCENARIOS) + 2:
            clear_sim()
        elif choice == len(SCENARIOS) + 3:
            print("Au revoir.")
            break
        else:
            print("Choix invalide.")


# ════════════════════════════════════════════════════════════════════════════
# POINT D'ENTRÉE
# ════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Simulateur d'attaques WiFi pour tester le scanner.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("--list",  action="store_true", help="Liste les scénarios disponibles")
    parser.add_argument("--clear", action="store_true", help="Efface toutes les simulations")
    parser.add_argument("--add",   metavar="SCENARIO",
                        help="Injecte un scénario (nom ou 'all')")
    parser.add_argument("--status", action="store_true",
                        help="Affiche l'état actuel de la simulation")

    args = parser.parse_args()

    if args.list:
        list_scenarios()
    elif args.clear:
        clear_sim()
    elif args.add:
        add_scenario(args.add)
    elif args.status:
        current = load_sim()
        if current:
            print(f"⚡ Simulation ACTIVE — {len(current)} réseau(x) injectés :")
            for n in current:
                print(f"   • {n['ssid']} | {n['security']} | signal {n.get('signal',0)}%")
        else:
            print("✓ Aucune simulation active.")
    else:
        # Menu interactif si aucun argument
        interactive_menu()