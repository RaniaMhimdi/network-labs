Lab 03 - Challenge 1: Crack the office Wi-Fi
============================================
Objective:
Recover the WPA2-PSK passphrase (Acme + 6 digits) for Acme-WiFi from capture-7.pcap, decrypt the 802.11 CCMP frames in Wireshark, and retrieve the flag from HTTP traffic.

Files:
- crack_wifi.py : Multi-processed Python script deriving PMK (PBKDF2-HMAC-SHA1) and PTK/KCK to verify the EAPOL 4-way handshake MIC.

How to run:
1. Run: python -u crack_wifi.py  -> Passphrase: Acme676196
2. In Wireshark (Edit -> Preferences -> Protocols -> IEEE 802.11), add wpa-pwd key: Acme676196:Acme-WiFi
3. Filter with http.request to read the flag in packet #1201.
