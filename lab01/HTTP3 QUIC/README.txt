Lab 01 - Challenge 4: HTTP/3 QUIC
=================================
Objective:
Deploy an HTTP/3 server over QUIC (UDP port 8443) supporting multiplexed streams, QPACK header compression, and token-based authentication.

Files:
- server.py : Asynchronous HTTP/3 QUIC server built with aioquic.
- cert.pem / key.pem : TLS 1.3 certificate and private key required for QUIC transport.

How to run:
python server.py
