Lab 03 - Challenge 2: Key reinstallation (KRACK)
================================================
Objective:
Exploit AES-CCMP Packet Number (PN) reuse caused by a WPA2 Key Reinstallation Attack in capture-7.pcap to recover the employee's HTTP login password using known plaintext (expense-form.txt).

Files:
- solve_krack.py : Scapy script grouping protected CCMP frames by (TA, PN) and performing XOR keystream recovery (P2 = C1 ^ C2 ^ P1).

How to run:
python solve_krack.py
