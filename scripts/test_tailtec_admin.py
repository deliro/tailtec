import importlib.util
import os
import pty
import termios
from ipaddress import IPv4Address
from pathlib import Path
import socket
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location("tailtec_admin", Path(__file__).with_name("tailtec-admin.py"))
ADMIN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADMIN)
LOCAL = "100.64.0.10"
REMOTE = "100.64.0.11"
NODE_ID = "nTailtecCNTRL"
OTHER_NODE_ID = "nOtherCNTRL"
WIFI_REQUEST = b"@" + b"1" * 64 + b" wifi-set 6578616d706c65 70617373776f7264\n"
STATUS = b"TAILTEC ADMIN OK status uptime_s=12 wifi=up socks_active=1 socks_limit=64 profile=idle\r\n"
REBOOT = b"TAILTEC ADMIN OK reboot\r\n"
WIFI = b"TAILTEC ADMIN OK wifi-set pending\r\n"


def tailscale_status(*addresses, node_id=NODE_ID):
    peer = {"TailscaleIPs": list(addresses), "InNetworkMap": True, "UserID": 42}
    if node_id is not None:
        peer["ID"] = node_id
    return {
        "BackendState": "Running",
        "Self": {"TailscaleIPs": [LOCAL]},
        "Peer": {"node": peer},
    }


class AdminClientTest(unittest.TestCase):
    def test_action_success_matches_exact_command(self):
        for command, valid in (("status", STATUS), ("reboot", REBOOT), ("wifi-set", WIFI)):
            self.assertIsNotNone(ADMIN.action_reply(valid, command))
            for stale in (STATUS, REBOOT, WIFI):
                if stale != valid:
                    self.assertIsNone(ADMIN.action_reply(stale, command))

    def test_usb_mutation_ignores_a_delayed_status_probe(self):
        device = Mock()
        for command, reply in (("reboot", REBOOT), ("wifi-set", WIFI)):
            device.read.side_effect = (bytes([byte]) for byte in STATUS + reply)
            self.assertEqual(ADMIN.usb_reply(device, ADMIN.time.monotonic() + 1, command), reply)

    def test_usb_backend_uses_raw_port_and_disables_hangup(self):
        master, slave = pty.openpty()
        try:
            with ADMIN.open_usb(os.ttyname(slave)) as connection:
                self.assertFalse(termios.tcgetattr(slave)[2] & termios.HUPCL)
                connection.write(b"status\n")
                self.assertEqual(os.read(master, 64), b"status\n")
                os.write(master, STATUS)
                self.assertEqual(ADMIN.usb_reply(connection, ADMIN.time.monotonic() + 1, "status"), STATUS)
            self.assertFalse(termios.tcgetattr(slave)[2] & termios.HUPCL)
        finally:
            os.close(slave)
            os.close(master)

    def test_cgnat_route_and_self_address_are_rejected(self):
        for remote in ("100.64.0.12", LOCAL):
            with self.subTest(remote=remote), patch.object(ADMIN.socket, "socket") as opened:
                with patch.object(ADMIN, "command_output", return_value=ADMIN.json.dumps(tailscale_status(REMOTE))):
                    with self.assertRaises(RuntimeError):
                        ADMIN.from_tailnet(IPv4Address(remote), NODE_ID, b"secret")
                opened.assert_not_called()

    def test_tailnet_command_requires_pin_before_reading_secrets(self):
        for options in ([], ["--node-id", ""], ["--node-id", " "]):
            argv = ["tailtec-admin.py", "--tailnet", REMOTE, *options, "status"]
            with self.subTest(options=options), patch.object(ADMIN.sys, "argv", argv), \
                 patch.object(ADMIN.sys, "stderr"), patch.object(ADMIN, "owner_token") as token:
                with self.assertRaises(SystemExit) as result:
                    ADMIN.main()
                self.assertEqual(result.exception.code, 2)
                token.assert_not_called()

    def test_usb_command_does_not_require_pin(self):
        argv = ["tailtec-admin.py", "--usb", "/dev/example", "status"]
        token = b"1" * 64
        with patch.object(ADMIN.sys, "argv", argv), patch.object(ADMIN.sys, "stdout"), \
             patch.object(ADMIN, "owner_token", return_value=token), \
             patch.object(ADMIN, "from_usb", return_value=STATUS) as usb:
            self.assertEqual(ADMIN.main(), 0)
            usb.assert_called_once_with("/dev/example", b"@" + token + b" status\n", token, "status")

    def test_missing_or_different_stable_id_rejects_even_a_peer_with_the_same_owner(self):
        for node_id in (None, "", 42, OTHER_NODE_ID):
            status = tailscale_status(REMOTE, node_id=node_id)
            status["Peer"]["original"] = tailscale_status("100.64.0.12")["Peer"]["node"]
            with self.subTest(node_id=node_id), patch.object(ADMIN.sys, "platform", "darwin"), \
                 patch.object(ADMIN, "command_output", return_value=ADMIN.json.dumps(status)), \
                 patch.object(ADMIN.socket, "socket") as opened:
                with self.assertRaisesRegex(RuntimeError, "expected stable node ID"):
                    ADMIN.from_tailnet(IPv4Address(REMOTE), NODE_ID, WIFI_REQUEST)
                opened.assert_not_called()

    def test_reassignment_during_connect_prevents_secrets_from_leaving(self):
        snapshots = [ADMIN.json.dumps(tailscale_status(REMOTE, node_id=node_id))
                     for node_id in (NODE_ID, OTHER_NODE_ID)]
        with patch.object(ADMIN.sys, "platform", "darwin"), \
             patch.object(ADMIN, "command_output", side_effect=snapshots), \
             patch.object(ADMIN, "tailnet_interface", return_value="utun5"), \
             patch.object(ADMIN.socket, "if_nametoindex", return_value=42), \
             patch.object(ADMIN.socket, "socket") as opened:
            connection = opened.return_value.__enter__.return_value
            connection.getsockname.return_value = (LOCAL, 2020)
            with self.assertRaisesRegex(RuntimeError, "expected stable node ID"):
                ADMIN.from_tailnet(IPv4Address(REMOTE), NODE_ID, WIFI_REQUEST)
            connection.connect.assert_called_once_with((REMOTE, 1081))
            connection.sendall.assert_not_called()

    def test_mac_requires_unique_point_to_point_utun_interface(self):
        valid = f"utun5: flags=8051<UP,POINTOPOINT,RUNNING>\n\tinet {LOCAL} netmask 0xffffffff\n"
        invalid = f"en0: flags=8863<UP,BROADCAST,RUNNING>\n\tinet {LOCAL} netmask 0xffffff00\n"
        for output in (invalid, "", invalid + valid):
            with self.subTest(output=output), patch.object(ADMIN, "command_output", return_value=output.encode()):
                with self.assertRaises(RuntimeError):
                    ADMIN.tailnet_interface(LOCAL, "darwin")
        with patch.object(ADMIN, "command_output", return_value=valid.encode()):
            self.assertEqual(ADMIN.tailnet_interface(LOCAL, "darwin"), "utun5")

    def test_linux_requires_tailscale_tun(self):
        def fixture(name, kind):
            return ADMIN.json.dumps([{
                "ifname": name, "linkinfo": {"info_kind": kind}, "addr_info": [{"local": LOCAL}],
            }])

        for name, kind in (("eth0", "tun"), ("tailscale0", "veth")):
            with self.subTest(name=name, kind=kind), patch.object(ADMIN, "command_output", return_value=fixture(name, kind)):
                with self.assertRaises(RuntimeError):
                    ADMIN.tailnet_interface(LOCAL, "linux")
        with patch.object(ADMIN, "command_output", return_value=fixture("tailscale0", "tun")):
            self.assertEqual(ADMIN.tailnet_interface(LOCAL, "linux"), "tailscale0")

    def test_bind_failures_and_wrong_source_prevent_secrets_from_leaving(self):
        for phase in ("setsockopt", "bind", "connect", "wrong_source"):
            with self.subTest(phase=phase), patch.object(ADMIN.sys, "platform", "darwin"):
                with patch.object(ADMIN, "command_output", return_value=ADMIN.json.dumps(tailscale_status(REMOTE))), \
                     patch.object(ADMIN, "tailnet_interface", return_value="utun5"), \
                     patch.object(ADMIN.socket, "if_nametoindex", return_value=42), \
                     patch.object(ADMIN.socket, "socket") as opened:
                    connection = opened.return_value.__enter__.return_value
                    if phase == "wrong_source":
                        connection.getsockname.return_value = ("192.0.2.1", 2020)
                    else:
                        getattr(connection, phase).side_effect = PermissionError
                    with self.assertRaises((PermissionError, RuntimeError)):
                        ADMIN.from_tailnet(IPv4Address(REMOTE), NODE_ID, b"secret")
                    connection.sendall.assert_not_called()

    def test_bound_connection_sends_request_after_source_check(self):
        with patch.object(ADMIN.sys, "platform", "darwin"), \
             patch.object(ADMIN, "command_output", return_value=ADMIN.json.dumps(tailscale_status(REMOTE))), \
             patch.object(ADMIN, "tailnet_interface", return_value="utun5"), \
             patch.object(ADMIN.socket, "if_nametoindex", return_value=42), \
             patch.object(ADMIN.socket, "socket") as opened:
            connection = opened.return_value.__enter__.return_value
            connection.getsockname.return_value = (LOCAL, 2020)
            connection.recv.side_effect = [REBOOT[:10], REBOOT[10:]]
            self.assertEqual(ADMIN.from_tailnet(IPv4Address(REMOTE), NODE_ID, b"secret"), REBOOT)
            set_interface = connection.method_calls.index(unittest.mock.call.setsockopt(socket.IPPROTO_IP, 25, 42))
            set_source = connection.method_calls.index(unittest.mock.call.bind((LOCAL, 0)))
            connect = connection.method_calls.index(unittest.mock.call.connect((REMOTE, 1081)))
            send = connection.method_calls.index(unittest.mock.call.sendall(b"secret"))
            self.assertLess(set_interface, set_source)
            self.assertLess(set_source, connect)
            self.assertLess(connect, send)


if __name__ == "__main__":
    unittest.main()
