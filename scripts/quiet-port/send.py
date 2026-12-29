"""Client side of the quiet-port probe: every flow has its own socket, stays quiet, then sends its pattern.

    python3 send.py HOST PORT SECONDS FLOWS_PER_PATTERN
"""
import heapq
import random
import socket
import struct
import sys
import time

from patterns import PATTERNS

host, port, seconds, flows = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
random.seed(5)
queue, start, order = [], time.time(), 0
for pattern, (_, quiet, _) in PATTERNS.items():
    for flow in range(flows):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        heapq.heappush(queue, (start + 0.2 + random.random() * quiet, order, sock, pattern, flow, 0, 0))
        order += 1
end, latest = start + seconds, 0.0
while queue:
    due, _, sock, pattern, flow, trial, i = heapq.heappop(queue)
    wait = due - time.time()
    if wait > 0:
        time.sleep(wait)
    else:
        latest = max(latest, -wait)
    _, quiet, events = PATTERNS[pattern]
    if i == 0 and due > end:
        continue
    while True:
        _, size, replies = events[i]
        try:
            sock.sendto(struct.pack("!BBHBB", pattern, flow, trial, i, replies) + bytes(size - 6), (host, port))
        except BlockingIOError:
            pass
        i += 1
        if i == len(events) or events[i][0] > 0:
            break
    try:
        while True:
            sock.recvfrom(2048)
    except BlockingIOError:
        pass
    order += 1
    if i == len(events):
        heapq.heappush(queue, (time.time() + quiet + random.random() * 0.4, order, sock, pattern, flow, trial + 1, 0))
    else:
        heapq.heappush(queue, (time.time() + events[i][0] / 1e3, order, sock, pattern, flow, trial, i))
print(f"latest wake-up {latest * 1e3:.1f} ms")
