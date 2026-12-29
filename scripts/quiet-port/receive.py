"""Server side of the quiet-port probe: records the arrival time of every datagram.

    python3 receive.py PORT SECONDS OUTPUT.csv
"""
import socket
import struct
import sys
import time

port, seconds, path = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
sock.bind(("0.0.0.0", port))
sock.settimeout(0.5)
end = time.time() + seconds
with open(path, "w") as out:
    out.write("arrival_unix_ns,pattern,flow,trial,datagram,bytes\n")
    while time.time() < end:
        try:
            data, sender = sock.recvfrom(2048)
        except socket.timeout:
            continue
        now = time.time_ns()
        pattern, flow, trial, datagram, replies = struct.unpack("!BBHBB", data[:6])
        out.write(f"{now},{pattern},{flow},{trial},{datagram},{len(data)}\n")
        for _ in range(replies):
            sock.sendto(data[:6] + bytes(1194), sender)
