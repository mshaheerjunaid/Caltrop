"""A loopback UDP proxy with a fixed one-way delay that lets one packet overtake another.

Datagrams from the client that carry a Handshake packet are held back for
HOLD_MS longer than the rest, so a request sent right behind the last of them
reaches the server first, as it does on the measured path.

    python3 swap_proxy.py LISTEN_PORT SERVER_PORT ONE_WAY_MS HOLD_MS
"""

import asyncio
import sys

# Types of long-header packets (RFC 9000, section 17.2).
INITIAL, HANDSHAKE = 0, 2


def varint(data, at):
    """The variable-length integer at `at` and the position behind it."""
    size = 1 << (data[at] >> 6)
    value = int.from_bytes(data[at : at + size], "big")
    return value & ((1 << (8 * size - 2)) - 1), at + size


def carries_handshake(datagram):
    """Whether any packet of the datagram is a Handshake packet."""
    at = 0
    while at < len(datagram) and datagram[at] & 0x80:
        kind = datagram[at] >> 4 & 3
        if kind == HANDSHAKE:
            return True
        at += 5  # first byte and version
        at += 1 + datagram[at]  # destination connection ID
        at += 1 + datagram[at]  # source connection ID
        if kind == INITIAL:
            token, at = varint(datagram, at)
            at += token
        length, at = varint(datagram, at)
        at += length
    return False


class Upstream(asyncio.DatagramProtocol):
    """The socket that stands for one client towards the server."""

    def __init__(self, proxy, client):
        self.proxy = proxy
        self.client = client

    def datagram_received(self, data, _):
        asyncio.get_running_loop().call_later(
            self.proxy.delay, self.proxy.transport.sendto, data, self.client
        )


class Proxy(asyncio.DatagramProtocol):
    def __init__(self, server, delay, hold):
        self.server = server
        self.delay = delay
        self.hold = hold
        self.upstreams = {}

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, client):
        loop = asyncio.get_running_loop()
        if client not in self.upstreams:
            self.upstreams[client] = loop.create_task(
                loop.create_datagram_endpoint(
                    lambda: Upstream(self, client), remote_addr=self.server
                )
            )
        hold = self.hold if carries_handshake(data) else 0
        loop.call_later(self.delay + hold, self.forward, client, data)

    def forward(self, client, data):
        # The socket has been open since the client's first datagram arrived,
        # one delay ago.
        transport, _ = self.upstreams[client].result()
        transport.sendto(data)


async def main():
    listen, server = int(sys.argv[1]), int(sys.argv[2])
    delay, hold = float(sys.argv[3]) / 1000, float(sys.argv[4]) / 1000
    await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: Proxy(("127.0.0.1", server), delay, hold), local_addr=("127.0.0.1", listen)
    )
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
