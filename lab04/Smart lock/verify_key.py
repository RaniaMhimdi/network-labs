import struct
import zlib
from scapy.all import ATT_Hdr, BTLE, BTLE_CONNECT_REQ, rdpcap

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

packets = rdpcap("capture-7.pcap")
sessions = []
cur = {}

for pkt in packets:
    if pkt.haslayer(BTLE_CONNECT_REQ):
        if cur:
            sessions.append(cur)
        cur = {}
    elif pkt.haslayer(BTLE) and pkt.haslayer(ATT_Hdr):
        att = bytes(pkt[ATT_Hdr])
        op = att[0]
        if op == 0x0B:
            cur["counter_read"] = struct.unpack("<H", att[1:3])[0]
        elif op == 0x1B and len(att) >= 3:
            h = struct.unpack("<H", att[1:3])[0]
            if h == 0x0030:
                cur["challenge"] = att[3:]
            elif h == 0x0035:
                cur["status_enc"] = att[3:]
        elif op == 0x12 and len(att) >= 3:
            h = struct.unpack("<H", att[1:3])[0]
            if h == 0x0033:
                cur["cmd_enc"] = att[3:]
if cur:
    sessions.append(cur)

# Retrouver la clé XOR de 11 octets à partir de la session 0
s0 = sessions[0]
cnt0 = s0["counter_read"] + 1
plain_status0_head = struct.pack("<BH", 0x00, cnt0) + s0["challenge"]
crc0 = struct.pack("<I", zlib.crc32(plain_status0_head) & 0xFFFFFFFF)
plain_status0 = plain_status0_head + crc0

KEY = xor_bytes(s0["status_enc"], plain_status0)
print(f"[+] Recovered 11-byte XOR KEY: {KEY.hex()}\n")

# Déchiffrer toutes les sessions pour vérifier et voir les opcodes
for idx, s in enumerate(sessions, start=1):
    cmd_plain = xor_bytes(s["cmd_enc"], KEY)
    st_plain = xor_bytes(s["status_enc"], KEY)
    op_cmd, cnt_cmd = struct.unpack("<BH", cmd_plain[:3])
    crc_ok = (struct.pack("<I", zlib.crc32(cmd_plain[:7]) & 0xFFFFFFFF) == cmd_plain[7:])
    print(f"Session #{idx}: read_cnt=0x{s['counter_read']:04x} | cmd_opcode=0x{op_cmd:02x} | cmd_cnt=0x{cnt_cmd:04x} | CRC_valid={crc_ok} | status=0x{st_plain[0]:02x}")
