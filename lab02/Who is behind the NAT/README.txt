Lab 02 - Challenge 1: Who is behind the NAT?
============================================
Objective:
Isolate HTTP traffic from the administrator workstation (POST /admin/login) behind NAT IP 198.51.100.7 in capture-7.pcap and reconstruct the 8-part X-Trace flag.

Files:
- solve.py : Scapy forensic script combining passive TCP SYN fingerprinting and TCP Timestamp (TSval) clock skew tracking.

How to run:
python solve.py
