# Network Security Labs

This repository contains my solutions, server implementations, and forensic analysis scripts for the **Network Security** practical labs, covering secure protocol engineering (TCP, HTTP, TLS/mTLS, HTTP/3 QUIC, Tor), encrypted traffic forensics, wireless auditing (WPA2-PSK, KRACK), and Bluetooth Low Energy (BLE) IoT reverse-engineering.

---

## Repository Structure

### Lab 01 — Building & Securing Network Services

| Challenge | Folder | Description |
| :--- | :--- | :--- |
| **1. TCP: Line-Based Server** | `lab01/tcp-server/` | Multi-threaded line-based TCP server (`port 8080`) handling framed text commands (`PING`, `ECHO`, `UPPER`, `ADD`, `QUIT`). |
| **2. HTTP: Mini API** | `lab01/http-server/` | HTTP/1.1 RESTful JSON API (`port 8080`) supporting CRUD operations, status codes, and in-memory state. |
| **3. HTTPS: TLS, Session & mTLS** | `lab01/HTTPS TLS, session and mTLS/` | HTTPS server (`port 8443`) using a SAN X.509 certificate, `Secure`/`HttpOnly` session cookies, and mutual TLS (mTLS) client certificate verification. |
| **4. HTTP/3: QUIC** | `lab01/HTTP3 QUIC/` | Asynchronous HTTP/3 server over QUIC (`UDP port 8443`) built with `aioquic`, supporting multiplexed streams and QPACK header compression. |
| **5. Onion: Hidden Service** | `lab01/Onion hidden service/` | Tor v3 Onion Service exposing a local HTTP backend (`port 8090`) with x25519 client authorization (`netsec.auth`). |

---

### Lab 02 — Network Forensics & Encrypted Traffic Analysis

| Challenge | Folder | Description |
| :--- | :--- | :--- |
| **1. Who is behind the NAT?** | `lab02/Who is behind the NAT/` | Scapy forensic script isolating administrator HTTP traffic behind a NAT gateway using passive TCP `SYN` fingerprinting and `TSval` clock skew tracking. |
| **2. Which app is calling home?** | `lab02/Which app is calling home/` | TLS `ClientHello` fingerprinting (JA4) in Wireshark/TShark to identify malware C2/DGA sessions and reconstruct the flag from SNI labels. |

---

### Lab 03 — Wireless Security (IEEE 802.11 / WPA2)

| Challenge | Folder | Description |
| :--- | :--- | :--- |
| **1. Crack the office Wi-Fi** | `lab03/Crack the office Wi-Fi/` | Multi-processed Python cryptanalysis (`PBKDF2-HMAC-SHA1` + `PTK`/`MIC` verification) to recover the `Acme-WiFi` WPA2-PSK passphrase (`Acme676196`) and decrypt CCMP frames in Wireshark. |
| **2. Key reinstallation (KRACK)** | `lab03/Key reinstallation/` | Scapy script detecting AES-CCMP Packet Number (`PN`) reuse after a WPA2 Key Reinstallation Attack and performing known-plaintext XOR recovery (`P2 = C1 ^ C2 ^ P1`). |

---

### Lab 04 — Bluetooth Low Energy (BLE) & IoT Security

| Challenge | Folder | Description |
| :--- | :--- | :--- |
| **1. GATT log** | `lab04/GATT log/` | Scapy BLE dissector tracking `ADV_IND` -> `CONNECT_IND` (`Access Address`) -> GATT characteristic handles and reassembling out-of-order `ATT Handle Value Notifications`. |
| **2. Smart lock** | `lab04/Smart lock/` | Reverse-engineering of a proprietary 11-byte XOR-encrypted BLE lock protocol (with CRC-32), static key recovery, and a live TCP bridge (`port 9101`) to unlock the door remotely. |

---

## Technologies & Tools Used
* **Languages & Libraries:** Python 3.12, `scapy`, `cryptography`, `aioquic`, `socket`, `struct`, `zlib`
* **Network & Protocol Analysis:** Wireshark, TShark, Tor, OpenSSL
