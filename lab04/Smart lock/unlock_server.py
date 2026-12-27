import socket
import struct
import zlib
from scapy.all import ATT_Hdr, BTLE, BTLE_CONNECT_REQ, rdpcap

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# 1. Extraire la clé XOR de 11 octets depuis capture-7.pcap
def recover_key():
    packets = rdpcap("capture-7.pcap")
    cnt_read, challenge, status_enc = None, None, None
    for pkt in packets:
        if pkt.haslayer(BTLE) and pkt.haslayer(ATT_Hdr):
            att = bytes(pkt[ATT_Hdr])
            if att[0] == 0x0B:
                cnt_read = struct.unpack("<H", att[1:3])[0]
            elif att[0] == 0x1B and len(att) >= 3:
                h = struct.unpack("<H", att[1:3])[0]
                if h == 0x0030:
                    challenge = att[3:]
                elif h == 0x0035:
                    status_enc = att[3:]
                    break
    plain_head = struct.pack("<BH", 0x00, cnt_read + 1) + challenge
    plain_status = plain_head + struct.pack("<I", zlib.crc32(plain_head) & 0xFFFFFFFF)
    return xor_bytes(status_enc, plain_status)

KEY = recover_key()
print(f"[+] Key loaded: {KEY.hex()}", flush=True)

# 2. Serveur TCP sur le port 9101 (BLE over TCP bridge)
counter = 0x0300  # Strictement supérieur au dernier compteur vu (0x02e2)
UNLOCK_OPCODE = 0x01

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", 9101))
server.listen(5)
print("[*] Listening on 0.0.0.0:9101... Click 'Run test' on the platform!", flush=True)

while True:
    conn, addr = server.accept()
    with conn:
        line = conn.recv(1024).decode().strip()
        print(f"[<] Received from {addr}: {line}", flush=True)
        # Format attendu: NOTIFY 0x0030 <8 hex digits>
        parts = line.split()
        if len(parts) == 3 and parts[0] == "NOTIFY":
            challenge = bytes.fromhex(parts[2])
            counter += 1
            plain_head = struct.pack("<BH", UNLOCK_OPCODE, counter) + challenge
            crc = struct.pack("<I", zlib.crc32(plain_head) & 0xFFFFFFFF)
            encrypted_frame = xor_bytes(plain_head + crc, KEY)

            reply = f"WRITE 0x0033 {encrypted_frame.hex()}\n"
            conn.sendall(reply.encode())
            print(f"[>] Sent: {reply.strip()} (counter=0x{counter:04x})", flush=True)

            # Lire la réponse de statut de la serrure
            resp = conn.recv(1024).decode().strip()
            print(f"[<] Lock status response: {resp}\n", flush=True)
