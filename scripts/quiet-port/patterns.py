"""Datagram patterns for the quiet-port probe: (name, seconds of quiet, [(delay ms, bytes, replies wanted)])."""
BIG, SMALL = 1200, 90


def second_group(delay, quiet=6, first=BIG, second=SMALL):
    """Two datagrams, then a pair `delay` ms later, the shape of a TLS 1.3 client's side of a handshake."""
    return quiet, [(0, BIG, 0), (0, BIG, 4), (delay, first, 0), (0, second, 0)]


def longer_first_group(count, delay):
    return 6, [(0, BIG, 0)] * (count - 1) + [(0, BIG, 4), (delay, BIG, 0), (0, SMALL, 0)]


def train(pairs=31, gap=20):
    events = []
    for k in range(pairs):
        events += [(gap if k else 0, BIG, 0 if k else 4), (0, SMALL, 0)]
    return 6, events


PATTERNS = {}


def add(name, pattern):
    PATTERNS[len(PATTERNS) + 1] = (name, *pattern)


for ms in (20, 60, 110, 170, 230, 300, 400, 600, 1000, 2000):
    add(f"pair {ms} ms after start", second_group(ms))
for count, ms in ((6, 110), (20, 110), (20, 300)):
    add(f"{count} first, pair {ms} ms", longer_first_group(count, ms))
for quiet in (3, 4, 4.5, 5, 5.5, 8):
    add(f"quiet {quiet} s, pair 110 ms", second_group(110, quiet))
add("big+big 110 ms", second_group(110, 6, BIG, BIG))
add("small+small 110 ms", second_group(110, 6, SMALL, SMALL))
add("small+big 110 ms", second_group(110, 6, SMALL, BIG))
add("pair train every 20 ms", train())
