Lab 04 - Challenge 1: GATT log
==============================
Objective:
Isolate the BLE connection for sensor ENV-MeetingRoom in capture-7.pcap, find the handle for the Log Data characteristic (UUID 6e400001-b5a3-f393-e0a9-e50e24dc4179), and reassemble out-of-order/duplicated ATT Handle Value Notifications (opcode 0x1b).

Files:
- solve_gatt.py : Scapy BLE dissection script resolving AdvA -> Access Address -> Characteristic Handle -> sorted notification chunks.

How to run:
python solve_gatt.py
