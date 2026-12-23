# Lab 02 - Challenge 2: Which app is calling home?

## Summary
Analyzed `capture-7.pcap` in Wireshark to identify the malware TLS client contacting `syncbridge.example` and extract its 8 C2/DGA domains using JA4 fingerprinting.

## Steps in Wireshark
1. Found the anchor connection (`c6e77c.syncbridge.example`, packet #1815) using the filter:
   ```text
   tls contains "syncbridge"
   ```
2. Extracted the malware's JA4 fingerprint from the TLS `ClientHello`:
   `t13d1516h2_8daaf6152771_9829734ff3cf`
3. Filtered all 8 chronological connections from this TLS client:
   ```text
   tls.handshake.ja4 == "t13d1516h2_8daaf6152771_9829734ff3cf"
   ```
4. Concatenated the first 6 characters of each SNI in capture order (`f4003e`, `07f2e0`, `469d43`, `c6e77c`, `faf1d1`, `8c4ac6`, `c150a4`, `c10e8c`) to reconstruct the flag.
