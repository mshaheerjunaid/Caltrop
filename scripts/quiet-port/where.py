"""Find out where on the path a quiet port's second pair of datagrams changes places.

The script sends the shape of a TLS 1.3 client's side of a handshake, two
datagrams at once and two more 110 ms later, after eight quiet seconds, to
three places at the same time: the home router's own DNS service and two
public STUN servers. Each place answers every datagram, and the order of the
answers shows whether the second pair changed places on the way there or back.

    python3 where.py ROUTER_IP SECONDS OUT.csv

Every line of OUT.csv is one trial: time, place, flow, trial, order of answers.
"""
import collections
import heapq
import os
import random
import socket
import struct
import sys
import time

FLOWS, QUIET = 10, 8.0
NAME = b"".join(bytes([len(x)]) + x for x in (b"www", b"google", b"com")) + b"\0\0\1\0\1"
DNS = b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + NAME


def request(place, flow, trial, k):
    if place == 0:
        return struct.pack(">H", (trial << 3) | k) + DNS
    return struct.pack("!HHI", 1, 0, 0x2112A442) + b"CLTP" + struct.pack("!BBHBxxx", place, flow, trial, k)


def answer(place, data):
    """The trial and the datagram that an answer belongs to."""
    if place == 0:
        i = struct.unpack(">H", data[:2])[0]
        return i >> 3, i & 7
    if data[8:12] != b"CLTP":
        return None
    _, _, trial, k = struct.unpack("!BBHB", data[12:17])
    return trial, k


def main():
    router, seconds, path = sys.argv[1], float(sys.argv[2]), sys.argv[3]
    places = [("router", (router, 53)),
              ("google", (socket.gethostbyname("stun.l.google.com"), 19302)),
              ("cloudflare", (socket.gethostbyname("stun.cloudflare.com"), 3478))]
    end, start, order = time.time() + seconds, time.time() + 0.5, 0
    socks, queue, answers = {}, [], collections.defaultdict(list)
    for p in range(len(places)):
        for f in range(FLOWS):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setblocking(False)
            socks[(p, f)] = s
            heapq.heappush(queue, (start + random.random() * QUIET, order, p, f, 0, 0))
            order += 1

    def drain():
        for (p, f), s in socks.items():
            try:
                while True:
                    a = answer(p, s.recv(4096))
                    if a:
                        answers[(p, f, a[0])].append(a[1])
            except BlockingIOError:
                pass

    new = not os.path.exists(path)
    totals = collections.defaultdict(lambda: [0, 0])
    with open(path, "a", encoding="utf-8", newline="\n") as out:
        if new:
            out.write("unix_ms,place,flow,trial,answers\n")
        while queue:
            due, _, p, f, trial, k = heapq.heappop(queue)
            if k == 0 and due > end:
                continue
            while (wait := due - time.time()) > 0:
                if wait > 0.004:
                    drain()
                time.sleep(max(0.0, min(wait, 0.004)))
            if k == 0:
                old = answers.pop((p, f, trial - 1), None)
                if old is not None:
                    out.write(f"{int((time.time() - QUIET) * 1000)},{places[p][0]},{f},{trial - 1},{''.join(map(str, old))}\n")
                    if 2 in old and 3 in old:
                        totals[p][0] += old.index(3) < old.index(2)
                        totals[p][1] += 1
            for i in (k, k + 1):
                socks[(p, f)].sendto(request(p, f, trial, i), places[p][1])
            order += 1
            if k == 0:
                heapq.heappush(queue, (due + 0.11, order, p, f, trial, 2))
            else:
                heapq.heappush(queue, (due - 0.11 + QUIET, order, p, f, trial + 1, 0))
    for p, (name, _) in enumerate(places):
        print(f"{name:<11}second pair changed places in {totals[p][0]} of {totals[p][1]} trials")


if __name__ == "__main__":
    main()
