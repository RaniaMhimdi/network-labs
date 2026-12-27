import struct
from scapy.all import ATT_Hdr, BTLE, BTLE_CONNECT_REQ, rdpcap

packets = rdpcap("capture-7.pcap")

OPCODES = {
    0x0A: "READ_REQ",
    0x0B: "READ_RSP",
    0x12: "WRITE_REQ",
    0x52: "WRITE_CMD",
    0x1B: "NOTIFY",
}

session = 0
for pkt in packets:
    if pkt.haslayer(BTLE_CONNECT_REQ):
        session += 1
        print(f"\n=== Connection #{session} (AA=0x{pkt[BTLE_CONNECT_REQ].AA:08x}) ===")
    elif pkt.haslayer(BTLE) and pkt.haslayer(ATT_Hdr):
        att = bytes(pkt[ATT_Hdr])
        op = att[0]
        if op in OPCODES:
            name = OPCODES[op]
            if op == 0x0B:  # Read Response (pas de handle, juste la valeur lue)
                print(f"  {name:10s} | val={att[1:].hex()}")
            elif len(att) >= 3:
                handle = struct.unpack("<H", att[1:3])[0]
                val = att[3:].hex()
                print(f"  {name:10s} | handle=0x{handle:04x} | val={val} (len={len(att[3:])})")
