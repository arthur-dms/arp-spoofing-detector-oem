"""AF_PACKET raw socket restricted to ARP frames via BPF filter."""
from __future__ import annotations

import socket
import struct
from contextlib import contextmanager
from typing import Generator

# BPF program: accept only EtherType 0x0806 (ARP)
# Compiled from: tcpdump -dd arp
#
# Each instruction is (opcode, jt, jf, k):
#   ldh  [12]          load ethertype
#   jeq  0x0806, pass  if ARP → accept
#   ret  0             else drop
#   ret  0xffff        accept (max bytes)
_BPF_ARP_FILTER = [
    (0x28, 0, 0, 0x0000000C),  # ldh  [12]
    (0x15, 0, 1, 0x00000806),  # jeq  0x0806
    (0x06, 0, 0, 0x00000000),  # ret  0
    (0x06, 0, 0, 0x0000FFFF),  # ret  65535
]

# SO_ATTACH_FILTER = 26 on Linux
_SO_ATTACH_FILTER = 26


def _build_bpf_program(instructions: list[tuple[int, int, int, int]]) -> bytes:
    # struct sock_fprog { __u16 len; struct sock_filter *filter; }
    # struct sock_filter { __u16 code; __u8 jt; __u8 jf; __u32 k; }
    n = len(instructions)
    filter_array = struct.pack(f"{'HBBI' * n}", *[x for insn in instructions for x in insn])
    # sock_fprog: len (H), padding (H, needed for alignment on 32-bit), pointer (P)
    # On 64-bit Linux we use ctypes to get the correct layout
    import ctypes
    buf = (ctypes.c_uint8 * len(filter_array))(*filter_array)
    prog = struct.pack("HP", n, ctypes.addressof(buf))
    return prog, buf  # buf must stay alive while setsockopt is called


@contextmanager
def open_arp_socket(interface: str) -> Generator[socket.socket, None, None]:
    """Open an AF_PACKET socket bound to interface, filtered to ARP only.

    Requires CAP_NET_RAW. Caller receives raw Ethernet frames.
    Socket is closed on context exit.

    Example:
        with open_arp_socket('ens33') as sock:
            frame = sock.recv(65535)
    """
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    try:
        sock.bind((interface, 0))
        # ETH_P_ARP (0x0806) passed to htons already restricts to ARP at kernel level.
        # The BPF filter adds an explicit second gate — defence in depth.
        prog, buf = _build_bpf_program(_BPF_ARP_FILTER)
        sock.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, prog)
        _ = buf  # keep alive until setsockopt returns
        sock.settimeout(1.0)  # allows periodic check for shutdown signal
        yield sock
    finally:
        sock.close()
