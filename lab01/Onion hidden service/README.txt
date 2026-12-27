Lab 01 - Challenge 5: Onion hidden service
==========================================
Objective:
Expose a local HTTP server (0.0.0.0:8090) as a private Tor v3 Onion Service restricted via client authorization (netsec.auth).

Files:
- server.py : Multi-threaded HTTP server handling GET /, POST /claim, and GET /claim.
- torrc : Tor daemon configuration pointing HiddenServicePort 80 to 127.0.0.1:8090.
- hidden_service/hostname : Generated v3 .onion address.
- hidden_service/authorized_clients/netsec.auth : Authorized public key for the course checker.

How to run:
1. Start Tor: ./tor/tor.exe -f torrc
2. Start backend: python server.py
