Lab 04 - Challenge 2: Smart lock
================================
Objective:
Reverse-engineer the proprietary 11-byte XOR-encrypted BLE command protocol from capture-7.pcap, recover the static XOR key (5f8fa92578f255e2aafe0c), and run a live TCP bridge on port 9101 to unlock the door twice.

Files:
- inspect_lock.py : Scapy script dumping ATT Read, Write, and Notify transactions per BLE connection.
- verify_key.py : Known-plaintext XOR key recovery and CRC-32 verification across all 7 captured sessions.
- unlock_server.py : Live TCP server listening on port 9101 that forges valid UNLOCK frames (opcode 0x01) for incoming challenges.

How to run:
1. Inspect capture: python inspect_lock.py
2. Verify key & opcodes: python verify_key.py
3. Start live bridge: python unlock_server.py
