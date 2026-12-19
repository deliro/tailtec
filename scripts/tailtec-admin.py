#!/usr/bin/env python3
"""Send one authenticated administration command to a Tailtec XIAO node."""

import argparse
from contextlib import contextmanager
import getpass
from ipaddress import IPv4Address, IPv4Network
import json
import os
import re
import select
import selectors
import socket
import subprocess
import sys
import time
import warnings


PORT = 1081
TIMEOUT = 8
MAX_REPLY = 160
REPLY_PREFIX = b"TAILTEC ADMIN "
TAILNET = IPv4Network("100.64.0.0/10")
STATUS = re.compile(
    rb"OK status uptime_s=[0-9]+ wifi=(?:up|down) socks_active=[0-9]+ socks_limit=[0-9]+"
    rb" profile=(?:idle|pending|saved|failed)"
)
MEMORY = re.compile(
    rb"OK memory cpu0_stack_untouched=[0-9]+ cpu0_stack_painted=[0-9]+"
    rb" internal_heap_free=[0-9]+ internal_block_upper_bound=[0-9]+"
)
ACTION_REPLIES = {"reboot": b"OK reboot", "wifi-set": b"OK wifi-set pending"}
ERROR_REPLIES = {b"ERR busy", b"ERR command", b"ERR denied", b"ERR frame", b"ERR profile", b"ERR unavailable"}


def read_secret(use_stdin, prompt, limit):
    if use_stdin:
        return sys.stdin.readline(limit + 3).removesuffix("\n").removesuffix("\r")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def owner_token(use_stdin):
    token = read_secret(use_stdin, "Tailtec owner token: ", 64)
    if re.fullmatch(r"[0-9a-fA-F]{64}", token) is None:
        raise ValueError("owner token must contain 64 hexadecimal digits")
    return token.encode("ascii")


def wifi_fields(ssid, use_stdin):
    ssid = ssid.encode("utf-8")
    if not 1 <= len(ssid) <= 32 or b"\0" in ssid:
        raise ValueError("SSID must contain 1–32 UTF-8 bytes without NUL")
    password = read_secret(use_stdin, "Wi-Fi password: ", 64).encode("utf-8")
    if not (8 <= len(password) <= 63 and b"\0" not in password or re.fullmatch(rb"[a-fA-F0-9]{64}", password)):
        raise ValueError("Wi-Fi password must contain 8–63 UTF-8 bytes without NUL or 64 hexadecimal digits")
    return ssid.hex().encode("ascii") + b" " + password.hex().encode("ascii")


def time_left(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Tailtec connection timed out")
    return remaining


def command_output(argv, limit):
    deadline = time.monotonic() + TIMEOUT
    env = dict(os.environ, TAILSCALE_BE_CLI="1")
    with subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as command:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(command.stdout, selectors.EVENT_READ)
                data = bytearray()
                while selector.select(time_left(deadline)):
                    chunk = os.read(command.stdout.fileno(), min(limit + 1 - len(data), 8192))
                    if not chunk:
                        if command.wait(time_left(deadline)) == 0:
                            return data
                        raise RuntimeError(f"{argv[0]} could not verify the local Tailscale client")
                    data.extend(chunk)
                    if len(data) > limit:
                        raise RuntimeError(f"{argv[0]} returned too much data")
            raise TimeoutError(f"{argv[0]} did not respond")
        finally:
            if command.poll() is None:
                command.kill()


def local_tailnet_ip(status, remote, expected_node_id):
    if not isinstance(status, dict) or status.get("BackendState") != "Running":
        raise RuntimeError("The local Tailscale client must be running")
    local = status.get("Self")
    local_ips = local.get("TailscaleIPs") if isinstance(local, dict) else None
    if not isinstance(local_ips, list) or remote in local_ips:
        raise RuntimeError("The target must be a remote Tailscale peer")
    addresses = [ip for ip in local_ips if isinstance(ip, str) and re.fullmatch(r"[0-9.]+", ip)
                 and IPv4Address(ip) in TAILNET]
    peers = status.get("Peer")
    matches = [] if not isinstance(peers, dict) else [
        peer for peer in peers.values()
        if isinstance(peer, dict) and peer.get("InNetworkMap") is True and not peer.get("Expired")
        and isinstance(peer.get("TailscaleIPs"), list) and remote in peer["TailscaleIPs"]
    ]
    if len(addresses) != 1 or len(matches) != 1:
        raise RuntimeError("The local Tailscale status must identify the local address and a current remote peer")
    if not expected_node_id or matches[0].get("ID") != expected_node_id:
        raise RuntimeError("The target Tailscale IPv4 does not match the expected stable node ID")
    return addresses[0]


def verified_local_tailnet_ip(remote, expected_node_id):
    status = json.loads(command_output(["tailscale", "status", "--json"], 2 * 1024 * 1024))
    return local_tailnet_ip(status, remote, expected_node_id)


def tailnet_interface(local, platform):
    matches = []
    if platform == "darwin":
        output = command_output(["/sbin/ifconfig", "-a"], 128 * 1024).decode("ascii")
        for block in re.split(r"\n(?=[^\s])", output):
            name, _, details = block.partition(":")
            if re.search(rf"(?m)^\s+inet {re.escape(local)}\s", details):
                matches.append((name, bool(re.match(r" flags=[0-9A-Fa-f]+<[^>]*\bPOINTOPOINT\b", details))))
        valid = len(matches) == 1 and re.fullmatch(r"utun[0-9]+", matches[0][0]) and matches[0][1]
    else:
        output = json.loads(command_output(["ip", "-j", "-d", "-4", "address", "show"], 128 * 1024))
        for interface in output:
            if any(address.get("local") == local for address in interface.get("addr_info", [])):
                matches.append((interface.get("ifname"), interface.get("linkinfo", {}).get("info_kind") == "tun"))
        valid = matches == [("tailscale0", True)]
    if not valid:
        raise RuntimeError("The local Tailscale IPv4 must be on one supported kernel tunnel interface")
    return matches[0][0]


def from_tailnet(address, expected_node_id, request):
    if sys.platform not in ("darwin", "linux"):
        raise RuntimeError("Remote administration requires a kernel Tailscale tunnel on macOS or Linux")
    remote = str(address)
    local = verified_local_tailnet_ip(remote, expected_node_id)
    interface = tailnet_interface(local, sys.platform)
    deadline = time.monotonic() + TIMEOUT
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        if sys.platform == "darwin":
            # Darwin defines IP_BOUND_IF as 25 in netinet/in.h.
            connection.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_BOUND_IF", 25),
                                  socket.if_nametoindex(interface))
        else:
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode("ascii") + b"\0")
        connection.bind((local, 0))
        connection.settimeout(time_left(deadline))
        connection.connect((remote, PORT))
        if connection.getsockname()[0] != local:
            raise RuntimeError("TCP did not bind to the local Tailscale address")
        if verified_local_tailnet_ip(remote, expected_node_id) != local:
            raise RuntimeError("The local Tailscale IPv4 changed while connecting")
        connection.settimeout(time_left(deadline))
        connection.sendall(request)
        reply = bytearray()
        while len(reply) < MAX_REPLY + 1:
            connection.settimeout(time_left(deadline))
            chunk = connection.recv(MAX_REPLY + 1 - len(reply))
            if not chunk:
                break
            reply.extend(chunk)
            line, newline, _ = reply.partition(b"\n")
            if newline:
                return bytes(line + newline)
        return b""


def action_reply(reply, command):
    if not reply.startswith(REPLY_PREFIX) or not reply.endswith(b"\n"):
        return None
    payload = reply.removeprefix(REPLY_PREFIX).removesuffix(b"\n").removesuffix(b"\r")
    if payload in ERROR_REPLIES:
        return payload
    if command == "status" and STATUS.fullmatch(payload):
        return payload
    if command == "memory" and MEMORY.fullmatch(payload):
        return payload
    if command in ACTION_REPLIES and payload == ACTION_REPLIES[command]:
        return payload
    return None


def usb_reply(connection, deadline, command):
    line = bytearray()
    while time.monotonic() < deadline:
        byte = connection.read(1)
        if byte == b"\n":
            reply = bytes(line) + b"\n"
            if len(reply) <= MAX_REPLY + 1 and action_reply(reply, command) is not None:
                return reply
            line.clear()
        elif byte and len(line) <= MAX_REPLY:
            line.extend(byte)
    return b""


class UsbPort:
    def __init__(self, fd):
        self.fd = fd

    def read(self, size):
        if not select.select([self.fd], [], [], 0.25)[0]:
            return b""
        try:
            return os.read(self.fd, size)
        except BlockingIOError:
            return b""

    def write(self, data):
        remaining = memoryview(data)
        deadline = time.monotonic() + 2
        while remaining:
            if not select.select([], [self.fd], [], time_left(deadline))[1]:
                raise TimeoutError("Tailtec USB write timed out")
            try:
                remaining = remaining[os.write(self.fd, remaining):]
            except BlockingIOError:
                continue


@contextmanager
def open_usb(device):
    if sys.platform not in ("darwin", "linux"):
        raise RuntimeError("USB administration requires a POSIX serial port on macOS or Linux")
    import termios

    # Setting modem control lines at open or hangup can reset USB Serial/JTAG.
    fd = os.open(device, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] &= ~(termios.CSIZE | termios.PARENB | termios.CSTOPB | termios.HUPCL | getattr(termios, "CRTSCTS", 0))
        attrs[2] |= termios.CS8 | termios.CLOCAL | termios.CREAD
        attrs[3] = 0
        attrs[4] = attrs[5] = termios.B115200
        attrs[6][termios.VMIN] = attrs[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIFLUSH)
        yield UsbPort(fd)
    finally:
        os.close(fd)


def from_usb(device, request, token, command):
    with open_usb(device) as connection:
        deadline = time.monotonic() + TIMEOUT
        probe = b"@" + token + b" status\n"
        # Probe readiness after an actual reset. Only status is retried.
        while time.monotonic() < deadline:
            connection.write(probe)
            result = usb_reply(connection, min(deadline, time.monotonic() + 2), "status")
            if not result:
                continue
            if request == probe or not result.startswith(REPLY_PREFIX + b"OK status "):
                return result
            connection.write(request)
            return usb_reply(connection, time.monotonic() + TIMEOUT, command)
    return b""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--usb", metavar="DEVICE")
    target.add_argument("--tailnet", metavar="IPV4", type=IPv4Address)
    parser.add_argument("--node-id", metavar="ID", help="expected Tailscale stable node ID for --tailnet")
    parser.add_argument("--token-stdin", action="store_true", help="read the token from standard input")
    parser.add_argument("--ssid", help="Wi-Fi network name for wifi-set")
    parser.add_argument("--password-stdin", action="store_true", help="read the Wi-Fi password from standard input")
    parser.add_argument("command", choices=("status", "memory", "reboot", "wifi-set"))
    args = parser.parse_args()

    if args.tailnet is not None:
        if args.tailnet not in TAILNET:
            parser.error("--tailnet must be the node's Tailscale IPv4 address")
        if args.node_id is None or re.fullmatch(r"[!-~]+", args.node_id) is None:
            parser.error("--tailnet requires --node-id with the expected Tailscale stable node ID")
    elif args.node_id is not None:
        parser.error("--node-id applies to --tailnet")
    if args.command == "wifi-set" and args.ssid is None:
        parser.error("wifi-set requires --ssid")
    if args.command != "wifi-set" and (args.ssid is not None or args.password_stdin):
        parser.error("--ssid and --password-stdin apply to wifi-set")
    try:
        token = owner_token(args.token_stdin)
        command = args.command.encode("ascii")
        if args.command == "wifi-set":
            command += b" " + wifi_fields(args.ssid, args.password_stdin)
        request = b"@" + token + b" " + command + b"\n"
        if args.usb:
            reply = from_usb(args.usb, request, token, args.command)
        else:
            reply = from_tailnet(args.tailnet, args.node_id, request)
    except (OSError, EOFError, ValueError, RuntimeError, subprocess.TimeoutExpired, getpass.GetPassWarning) as error:
        parser.exit(1, f"{error}\n")
    if not reply.startswith(REPLY_PREFIX) or not reply.endswith(b"\n"):
        parser.exit(1, "No complete reply from Tailtec.\n")
    result = action_reply(reply, args.command)
    if result is None:
        parser.exit(1, "Invalid reply for the requested Tailtec command.\n")
    print(reply.decode("ascii").rstrip())
    return 0 if result.startswith(b"OK ") else 1


if __name__ == "__main__":
    raise SystemExit(main())
