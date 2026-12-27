import re
from scapy.all import Dot11, Dot11CCMP, rdpcap

PCAP_FILE = "capture-7.pcap"
KNOWN_FILE = "expense-form.txt"

def xor_bytes(b1, b2):
    length = min(len(b1), len(b2))
    return bytes(a ^ b for a, b in zip(b1[:length], b2[:length]))

# 1. Load the known file uploaded before the KRACK attack (P1)
with open(KNOWN_FILE, "rb") as f:
    known_text = f.read()

# 2. Read the 802.11 capture with Scapy and group by (Transmitter Address, Packet Number)
packets = rdpcap(PCAP_FILE)
packets_by_pn = {}

for idx, pkt in enumerate(packets, start=1):
    if pkt.haslayer(Dot11) and pkt.haslayer(Dot11CCMP):
        fc = pkt[Dot11].FCfield
        is_protected = bool(fc & 0x40)
        is_retry = bool(fc & 0x08)

        if is_protected and not is_retry and pkt[Dot11].addr2:
            ta = pkt[Dot11].addr2.lower()
            ccmp = pkt[Dot11CCMP]
            pn = (ccmp.PN5, ccmp.PN4, ccmp.PN3, ccmp.PN2, ccmp.PN1, ccmp.PN0)
            # Strip the trailing 8-byte CCMP MIC to keep only the ciphertext
            ciphertext = bytes(ccmp.data)[:-8]
            packets_by_pn.setdefault((ta, pn), []).append((idx, ciphertext))

print(f"[+] Loaded {len(packets_by_pn)} unique (TA, PN) entries via Scapy.")

# 3. Detect PN reuse and recover P2 = C1 ^ C2 ^ P1
for (ta, pn), frames in packets_by_pn.items():
    if len(frames) < 2:
        continue

    for i in range(len(frames)):
        for j in range(i + 1, len(frames)):
            f1, c1 = frames[i]
            f2, c2 = frames[j]
            p1_xor_p2 = xor_bytes(c1, c2)

            # Slide known_text across p1_xor_p2 to align the HTTP payload
            for offset in range(0, min(len(p1_xor_p2), 600)):
                recovered = xor_bytes(p1_xor_p2[offset:], known_text)
                text = recovered.decode("latin-1", errors="ignore")
                match = re.search(r"netsec\{[^\}\s]+\}", text)
                if match:
                    print(f"\n[SUCCESS] Keystream reuse found for TA={ta}, PN={pn} (Frames #{f1} & #{f2})!")
                    print(f"[SUCCESS] FLAG: {match.group(0)}\n")
                    print("--- Recovered HTTP Payload ---")
                    print(text[:400])
                    exit(0)
