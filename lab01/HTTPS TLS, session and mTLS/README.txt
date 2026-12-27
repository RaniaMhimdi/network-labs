Lab 01 - Challenge 3: HTTPS TLS, session and mTLS
=================================================
Objective:
Secure the HTTP API with TLS (port 8443) using a SAN certificate, implement authenticated sessions via Secure/HttpOnly cookies, and enforce mutual TLS (mTLS) client certificate verification on protected endpoints.

Files:
- server.py : HTTPS/mTLS server with session cookie management and client certificate validation.
- cert.pem / key.pem : Server certificate (with VPN IP SAN) and private key.
- ca.crt : Course Certificate Authority used to verify client certificates.

How to run:
python server.py
