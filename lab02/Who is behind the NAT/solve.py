import re
from statistics import median
from scapy.all import IP, Raw, TCP, rdpcap

# 1. Charger la capture réseau
paquets = rdpcap("capture-7.pcap")
connexions = {}

for pkt in paquets:
    if IP in pkt and TCP in pkt and pkt[IP].src == "198.51.100.7":
        port_source = pkt[TCP].sport
        if port_source not in connexions:
            connexions[port_source] = {"signature": None, "tsval": None, "texte": ""}

        options = dict(pkt[TCP].options)
        if "Timestamp" in options and connexions[port_source]["tsval"] is None:
            connexions[port_source]["tsval"] = (float(pkt.time), options["Timestamp"][0])

        # Signature SYN complète (TTL, Window, MSS, Window Scale, ordre des options)
        if pkt[TCP].flags == "S":
            connexions[port_source]["signature"] = (
                pkt[IP].ttl,
                pkt[TCP].window,
                options.get("MSS"),
                options.get("WScale"),
                list(options.keys()),
            )

        if Raw in pkt:
            connexions[port_source]["texte"] += pkt[Raw].load.decode("latin-1", errors="ignore")

# 2. Trouver la connexion de l'administrateur (POST /admin/login)
admin = None
for info in connexions.values():
    if "POST /admin/login" in info["texte"]:
        admin = info
        break

t_admin, ts_admin = admin["tsval"]
print("Signature Admin :", admin["signature"])

# 3. Calculer la vraie vitesse d'horloge (médiane des pentes plausibles)
pentes = []
for info in connexions.values():
    if info["signature"] == admin["signature"] and info["tsval"]:
        t, ts = info["tsval"]
        if abs(t - t_admin) > 60:
            pente = (ts - ts_admin) / (t - t_admin)
            if 50 < pente < 2000:
                pentes.append(pente)

vitesse_horloge = median(pentes) if pentes else 1000.0
print(f"Vitesse d'horloge estimée : {vitesse_horloge:.2f} Hz")

# 4. Récupérer les 8 morceaux X-Trace du PC admin
morceaux = {}
for info in connexions.values():
    if info["signature"] == admin["signature"] and info["tsval"]:
        t, ts = info["tsval"]
        ts_attendu = ts_admin + vitesse_horloge * (t - t_admin)

        if abs(ts - ts_attendu) < 5 * vitesse_horloge:
            for num, code in re.findall(r"X-Trace:\s*([1-8])-([0-9a-fA-F]{6})", info["texte"]):
                morceaux[int(num)] = code

# 5. Afficher le résultat final
flag = "".join(morceaux[i] for i in sorted(morceaux))
print(f"Morceaux trouvés : {len(morceaux)}/8")
print(f"FLAG : netsec{{{flag}}}")
