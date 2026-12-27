import re
import struct
import uuid
from scapy.all import ATT_Hdr, BTLE, BTLE_ADV_IND, BTLE_CONNECT_REQ, rdpcap

PCAP_FILE = "capture-7.pcap"
TARGET_NAME = b"ENV-MeetingRoom"
# En BLE, un UUID 128-bit est transmis complètement inversé (little-endian sur 16 octets)
TARGET_UUID_LE = uuid.UUID("6e400001-b5a3-f393-e0a9-e50e24dc4179").bytes[::-1]

packets = rdpcap(PCAP_FILE)

# 1. Trouver l'adresse AdvA du capteur "ENV-MeetingRoom"
target_adva = None
for pkt in packets:
    if pkt.haslayer(BTLE_ADV_IND) and TARGET_NAME in bytes(pkt):
        target_adva = pkt[BTLE_ADV_IND].AdvA.lower()
        break

print(f"[+] Sensor '{TARGET_NAME.decode()}' AdvA: {target_adva}")

# 2. Trouver le CONNECT_IND vers ce capteur et récupérer l'Access Address (AA)
target_aa = None
for pkt in packets:
    if pkt.haslayer(BTLE_CONNECT_REQ) and pkt[BTLE_CONNECT_REQ].AdvA.lower() == target_adva:
        target_aa = pkt[BTLE_CONNECT_REQ].AA
        break

print(f"[+] Connection Access Address: 0x{target_aa:08x}")

# 3. Trouver le Handle de la caractéristique Log Data (UUID 6e400001-...)
log_handle = None
for pkt in packets:
    if pkt.haslayer(BTLE) and pkt[BTLE].access_addr == target_aa and pkt.haslayer(ATT_Hdr):
        att_bytes = bytes(pkt[ATT_Hdr])
        # Opcode 0x09 = Read By Type Response
        if att_bytes[0] == 0x09 and TARGET_UUID_LE in att_bytes:
            idx = att_bytes.index(TARGET_UUID_LE)
            log_handle = struct.unpack("<H", att_bytes[idx - 2 : idx])[0]
            break

print(f"[+] Log Data Characteristic Handle: 0x{log_handle:04x}")

# 4. Collecter les notifications (opcode 0x1b), dédoublonner et trier par seq
chunks = {}
for pkt in packets:
    if pkt.haslayer(BTLE) and pkt[BTLE].access_addr == target_aa and pkt.haslayer(ATT_Hdr):
        att_bytes = bytes(pkt[ATT_Hdr])
        # Opcode 0x1b = Handle Value Notification
        if len(att_bytes) >= 5 and att_bytes[0] == 0x1B:
            handle = struct.unpack("<H", att_bytes[1:3])[0]
            if handle == log_handle:
                seq = struct.unpack("<H", att_bytes[3:5])[0]
                text = att_bytes[5:].decode("utf-8", errors="replace")
                chunks[seq] = text

print(f"[+] Reassembled {len(chunks)} unique notification chunks:\n")

full_log = "".join(chunks[s] for s in sorted(chunks))
print(full_log)

match = re.search(r"netsec\{[^\}\s]+\}", full_log)
if match:
    print(f"\n[SUCCESS] FLAG: {match.group(0)}")
