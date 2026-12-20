"""Regression coverage for linked Wi-Fi, DERP and map HTTPS stack estimates."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "check_xtensa_stack", Path(__file__).with_name("check-xtensa-stack.py")
)
if spec is None or spec.loader is None:
    raise RuntimeError("cannot load the stack checker")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class DerpPhaseTests(unittest.TestCase):
    def setUp(self):
        self.frames = {
            checker.DERP_PHASE + marker: index
            for index, marker in enumerate(checker.DERP_PHASES.values(), 1)
        }

    def test_split_poll_requires_every_phase(self):
        for phase, marker in checker.DERP_PHASES.items():
            with self.subTest(phase=phase):
                frames = dict(self.frames)
                del frames[checker.DERP_PHASE + marker]
                with self.assertRaisesRegex(ValueError, f"symbol missing: {phase}"):
                    checker.derp_phase_sizes(frames, "")

    def test_split_poll_reports_each_linked_frame(self):
        self.assertEqual(
            checker.derp_phase_sizes(self.frames, ""),
            {phase: self.frames[checker.DERP_PHASE + marker]
             for phase, marker in checker.DERP_PHASES.items()},
        )

    def test_application_publication_requires_both_poll_frames(self):
        names = set(checker.DERP_FRAMES) - {checker.DERP_POLL}
        names.update(self.frames)
        names.remove(checker.DERP_PHASE + checker.DERP_PHASES["publish_local_network"])
        names.update((checker.DERP_SERVICE_POLL, *checker.PUBLICATION_FRAMES))

        def disassembly(symbols):
            return "\n".join(
                f"{address:x} <{name}>:\n{address:x}: 000000 entry a1, 32"
                for address, name in enumerate(sorted(symbols), 1)
            )
        frames, phases = checker.derp_stack_frames(disassembly(names))
        self.assertEqual(frames[checker.DERP_POLL], 32)
        self.assertNotIn("publish_local_network", phases)
        for name in (checker.DERP_SERVICE_POLL, *checker.PUBLICATION_FRAMES):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "required .* stack frame symbol missing"):
                    checker.derp_stack_frames(disassembly(names - {name}))

    def test_legacy_poll_requires_both_inlined_call_sites(self):
        references = [
            f"42000000: 001122 l32r a8, 42001234 ({callee})"
            for callee in checker.INLINE_DERP_CALLS
        ]
        self.assertEqual(
            checker.derp_phase_sizes({}, "\n".join(references)),
            dict.fromkeys(checker.DERP_PHASES, 0),
        )
        with self.assertRaisesRegex(ValueError, "unrecognized DERP poll shape"):
            checker.derp_phase_sizes({}, references[0])


def linked_disassembly(frames, calls, *, extra=None):
    addresses = {name: 0x42000000 + i * 0x100 for i, name in enumerate(frames)}
    lines = ["file format elf32-xtensa-le"]
    for name, size in frames.items():
        address = addresses[name]
        lines.extend((f"{address:x} <{name}>:", f"{address:x}: 000000 entry a1, {size}"))
        for offset, callee in enumerate(calls.get(name, ()), 1):
            target = addresses[callee]
            if offset % 2:
                operand = f"l32r a8, 42000000 <literal> ({target:x} <{callee}>)"
            else:
                operand = f"call8 {target:x} <{callee}>"
            lines.append(f"{address + offset * 3:x}: 000000 {operand}")
        lines.extend(extra.get(name, ()) if extra else ())
    return "\n".join(lines)


class StandbyPhaseTests(unittest.TestCase):
    def setUp(self):
        self.frames = {name: 32 for name in (
            *checker.DERP_FRAMES, *checker.WIFI_POLLS.values(), checker.SERVICE_POLL,
            checker.WIFI_JOIN, checker.WIFI_BOOT, checker.WIFI_STORAGE,
            checker.IDENTITY_SCAN, checker.WIFI_SAVE,
            *(checker.DERP_PHASE + marker for marker in checker.DERP_PHASES.values()),
        )}
        self.calls = {checker.DERP_POLL: []}
        self.roots = {}
        for phase, (marker, children) in checker.STANDBY_PHASES.items():
            root = checker.DERP_PHASE + marker
            self.roots[phase] = root
            self.frames[root] = 64
            self.calls[checker.DERP_POLL].append(root)
            self.calls[root] = list(children)
            self.frames.update(dict.fromkeys(children, 32))
        self.frames[checker.QUEUED_TLS_FLUSH] = 128
        self.frames["tls_leaf"] = 384
        self.calls[checker.QUEUED_TLS_FLUSH] = ["tls_leaf"]

    def attach_cpu0_executor(self):
        executor = (
            "main",
            "<esp_rtos::embassy::Executor>::run::<task>",
            "<esp_rtos::embassy::Executor>::run_inner::<task>",
            "<embassy_executor::raw::TaskStorage<tailtec_firmware::__main::Main>>::poll",
        )
        self.frames.update(dict.fromkeys(executor, 32))
        self.peer_callers = (
            *executor, checker.WIFI_JOIN, checker.WIFI_POLLS["serve"],
            checker.WIFI_POLLS["watch_map"], checker.WIFI_POLLS["probe_peer"],
        )
        self.calls.update({a: [b] for a, b in zip(self.peer_callers, self.peer_callers[1:])})
        self.calls[self.peer_callers[-1]] = [checker.TUNNEL_POLL]

    def disassembly(self, *, extra=None):
        return linked_disassembly(self.frames, self.calls, extra=extra)

    def hybrid_routes(self):
        relay = self.roots["queued relay"]
        standby = self.roots["direct continuation"]
        for root in (relay, standby):
            self.calls[root].remove("::handle_udp")
            self.calls[root].append(checker.UDP_RECEIVE)
        direct_ingress = "::DirectProbe>::open_datagram"
        relay_ingress = "::RelayProbe>::open_datagram"
        send = (checker.WG_POLL, checker.WG_ENCAPSULATE)
        self.calls[checker.DIRECT_ROUTE] = [*send, direct_ingress]
        self.calls[relay].extend((*send, relay_ingress))
        self.calls[standby].extend(send)
        self.calls[direct_ingress] = [checker.WG_DECAPSULATE]
        self.calls[relay_ingress] = [checker.WG_DECAPSULATE]
        self.calls[checker.UDP_RECEIVE] = list(checker.UDP_RECEIVE_CALLS)
        self.calls[checker.WG_POLL] = [checker.WG_KEM_KEYGEN[0]]
        self.calls[checker.WG_ENCAPSULATE] = [checker.WG_KEM_KEYGEN[0]]
        self.calls[checker.WG_DECAPSULATE] = [
            checker.WG_KEM_ENCAPSULATE[0], checker.WG_KEM_DECAPSULATE[0]
        ]
        for wrapper, backend in (
            checker.WG_KEM_KEYGEN, checker.WG_KEM_ENCAPSULATE, checker.WG_KEM_DECAPSULATE
        ):
            self.calls[wrapper] = [backend]
            self.frames[backend] = 128
        for caller, callees in self.calls.items():
            for name in (caller, *callees):
                self.frames.setdefault(name, 32)

    def test_hybrid_gate_checks_normal_direct_and_both_relay_paths(self):
        self.hybrid_routes()
        budgets = checker.standby_stack_budget(self.disassembly(), 256, direct_outer=128)
        self.assertEqual(budgets["direct hybrid"], 384)
        self.assertEqual(budgets["direct continuation"], 544)
        self.assertEqual(budgets["queued relay"], 832)

    def test_main_detects_hybrid_in_demangled_disassembly_and_rejects_missing_backend(self):
        self.attach_cpu0_executor()
        self.hybrid_routes()
        table = (
            "1000 g *ABS* 00000000 _stack_end_cpu0\n"
            "9000 g *ABS* 00000000 _stack_start_cpu0\n"
            "4200ffff l F .text 00000020 _RNvNtNtCs17wireguard_sans_io3kem7backend11encapsulate"
        )
        wrapper, backend = checker.WG_KEM_DECAPSULATE
        for expected_status in (0, 1):
            with self.subTest(expected_status=expected_status):
                if expected_status:
                    self.calls[wrapper] = []
                    del self.frames[backend]
                commands = [
                    subprocess.CompletedProcess([], 0, stdout=self.disassembly()),
                    subprocess.CompletedProcess([], 0, stdout=table),
                ]
                output, errors = StringIO(), StringIO()
                with (
                    patch.object(checker.sys, "argv", ["checker", "dummy.elf"]),
                    patch.object(checker.subprocess, "run", side_effect=commands),
                    redirect_stdout(output),
                    redirect_stderr(errors),
                ):
                    self.assertEqual(checker.main(), expected_status)
                if expected_status:
                    self.assertIn("missing " + backend, errors.getvalue())
                else:
                    self.assertIn("direct hybrid", output.getvalue())

    def test_hybrid_gate_requires_each_role_to_reach_its_c_backend(self):
        self.hybrid_routes()
        for wrapper, backend in (
            checker.WG_KEM_KEYGEN, checker.WG_KEM_ENCAPSULATE, checker.WG_KEM_DECAPSULATE
        ):
            with self.subTest(backend=backend):
                self.calls[wrapper] = []
                # A linked backend symbol in a sibling branch does not cover this operation.
                self.calls[checker.DIRECT_ROUTE].append(backend)
                with self.assertRaisesRegex(ValueError, "missing " + backend):
                    checker.standby_stack_budget(self.disassembly(), 256, direct_outer=128)
                self.calls[checker.DIRECT_ROUTE].remove(backend)
                self.calls[wrapper] = [backend]

    def test_hybrid_gate_rejects_rekey_outside_the_timer_call_chain(self):
        self.hybrid_routes()
        keygen, _ = checker.WG_KEM_KEYGEN
        self.calls[checker.WG_POLL] = []
        self.calls[checker.WG_DECAPSULATE].append(keygen)
        with self.assertRaisesRegex(ValueError, "missing .*encapsulation_key"):
            checker.standby_stack_budget(self.disassembly(), 256, direct_outer=128)

    def test_hybrid_gate_rejects_absent_relay_ingress_even_with_udp_standby(self):
        self.hybrid_routes()
        self.calls[self.roots["queued relay"]].remove("::RelayProbe>::open_datagram")
        with self.assertRaisesRegex(ValueError, "missing .*RelayProbe>::open_datagram"):
            checker.standby_stack_budget(self.disassembly(), 256, direct_outer=128)

    def test_wifi_frame_excludes_bytes_past_elf_function_end(self):
        wifi = checker.WIFI_SAVE
        self.frames = {wifi: 32, **self.frames}
        address = 0x42000000
        disassembly = self.disassembly(extra={wifi: [f"{address + 3:x}: 001310 movsp a1, a3"]})
        table = f"{address:x} l     F .text\t00000003 {wifi}\n"
        self.assertEqual(checker.check(disassembly, table)[wifi], 32)
        with self.assertRaisesRegex(ValueError, "unrecognized stack-pointer adjustment"):
            checker.check(disassembly, table.replace("00000003", "00000006"))

    def test_xiao_wifi_root_polls_the_station_without_provisioning(self):
        del self.frames[checker.WIFI_POLLS["provision"]]
        with self.assertRaisesRegex(ValueError, "required stack frame symbol missing: .*provision"):
            checker.check(self.disassembly())
        self.frames[checker.WIFI_XIAO] = 128
        del self.frames[checker.WIFI_JOIN]
        frames = checker.check(self.disassembly())
        self.assertEqual(checker.watch_chain_size(frames), 224)

    def test_xiao_inlined_save_uses_linked_dispatch_frame_and_wrapper(self):
        del self.frames[checker.WIFI_JOIN]
        del self.frames[checker.WIFI_SAVE]
        self.frames[checker.WIFI_XIAO] = 128
        self.frames[checker.WIFI_INLINE_DISPATCH] = checker.MAX_SAVE_FRAME - 32
        with self.assertRaisesRegex(ValueError, "missing its linked Wi-Fi save body"):
            checker.check(self.disassembly())
        self.calls[checker.WIFI_POLLS["dispatch_command"]] = [checker.WIFI_INLINE_DISPATCH]
        checker.check(self.disassembly())
        self.frames[checker.WIFI_INLINE_DISPATCH] += 16
        with self.assertRaisesRegex(ValueError, "dispatch and save is .* bytes"):
            checker.check(self.disassembly())

    def test_xiao_dispatch_can_inline_the_entire_profile_save(self):
        del self.frames[checker.WIFI_JOIN]
        del self.frames[checker.WIFI_SAVE]
        self.frames[checker.WIFI_XIAO] = 128
        self.frames.update(dict.fromkeys(checker.WIFI_PROFILE_WRITES, 32))
        dispatch = checker.WIFI_POLLS["dispatch_command"]
        self.frames[dispatch] = checker.WIFI_BUDGETS[dispatch]
        self.calls[dispatch] = list(checker.WIFI_PROFILE_WRITES)
        self.assertEqual(checker.check(self.disassembly())[dispatch], self.frames[dispatch])
        self.frames[dispatch] += 16
        with self.assertRaisesRegex(ValueError, "dispatch_command.*stack frame is"):
            checker.check(self.disassembly())
        self.frames[dispatch] -= 16
        for target in checker.WIFI_PROFILE_WRITES:
            with self.subTest(target=target):
                self.calls[dispatch].remove(target)
                with self.assertRaisesRegex(ValueError, "missing its linked Wi-Fi profile writes"):
                    checker.check(self.disassembly())
                self.calls[dispatch].append(target)

    def test_pre_standby_firmware_requires_no_additional_phases(self):
        legacy = linked_disassembly({checker.DERP_POLL: 32}, {})
        self.assertEqual(checker.standby_stack_budget(legacy, 256), {})
        with self.assertRaisesRegex(ValueError, "missing linked DERP phase: UDP standby"):
            checker.standby_stack_budget(legacy, 256, required=True)

    def test_walks_literal_and_direct_calls_in_all_three_phases(self):
        self.assertEqual(
            checker.standby_stack_budget(self.disassembly(), 256),
            {"UDP standby": 352, "direct continuation": 352, "queued relay": 832,
             "queued relay TLS": 832 + checker.DERP_TLS_ALLOWANCE},
        )

    def test_tls_allowance_follows_tls_owner_outside_generic_selector(self):
        relay = self.roots["queued relay"]
        selector = "<embassy_futures::select::Select<embedded_tls::Reader, Forward>>::poll"
        forwarding = "tailtec_firmware::control::derp::tcp::forward_tcp"
        tls_provider = "<Provider<fn() -> Token> as embedded_tls::CryptoProvider>::open::{closure#0}"
        self.frames[selector] = 48
        self.frames[forwarding] = 1408
        self.frames[tls_provider] = 640
        self.calls[selector] = [*self.calls[relay], forwarding, tls_provider]
        self.calls[relay] = [selector]

        budgets = checker.standby_stack_budget(self.disassembly(), 256)
        self.assertEqual(budgets["queued relay"], 1776)
        self.assertEqual(budgets["queued relay TLS"], 1008 + checker.DERP_TLS_ALLOWANCE)

    def test_symbol_ownership_distinguishes_tls_functions_and_type_references(self):
        tls_symbols = (
            "embedded_tls::connection::read::{closure#0}",
            "<embedded_tls::asynch::TlsReader<Socket>>::read::{closure#0}",
            "<&mut embedded_tls::asynch::TlsWriter<Socket> as embedded_io_async::Write>::write",
            "<Provider<fn() -> Token> as embedded_tls::CryptoProvider>::open",
        )
        wrapper_symbols = (
            "<Select<embedded_tls::Reader, Forward>>::poll",
            "<Select<<Provider as embedded_tls::CryptoProvider>::Token, Forward>>::poll",
            "<Other<embedded_tls::Reader> as runtime::Future>::poll",
        )
        for name in tls_symbols:
            with self.subTest(name=name):
                self.assertTrue(checker.tls_owned_symbol(name))
        for name in wrapper_symbols:
            with self.subTest(name=name):
                self.assertFalse(checker.tls_owned_symbol(name))

    def test_generic_wireguard_peer_keeps_required_stack_paths(self):
        dual_peer = "tailtec_core::wireguard::PeerWithBackend<tailtec_firmware::wg_dual::Dual>"
        # The route fixtures use shorthand method markers as symbols.
        legacy = self.disassembly().replace("<::Peer>::", "<<tailtec_core::wireguard::Peer>::")
        diagnostic = legacy.replace("tailtec_core::wireguard::Peer>", dual_peer + ">")
        self.assertEqual(checker.derp_stack_frames(legacy), checker.derp_stack_frames(diagnostic))
        self.assertEqual(
            checker.standby_stack_budget(legacy, 256),
            checker.standby_stack_budget(diagnostic, 256),
        )

    def test_zero_copy_udp_links_dequeue_crypto_and_reply_from_the_receive_poll(self):
        for root in (self.roots["direct continuation"], self.roots["queued relay"]):
            self.calls[root].remove("::handle_udp")
            self.calls[root].append(checker.UDP_RECEIVE)
        self.frames[checker.UDP_RECEIVE] = 64
        self.frames.update(dict.fromkeys(checker.UDP_RECEIVE_CALLS, 32))
        self.calls[checker.UDP_RECEIVE] = list(checker.UDP_RECEIVE_CALLS)
        self.assertEqual(checker.standby_stack_budget(self.disassembly(), 256)["direct continuation"], 416)

        # Crypto called elsewhere in the phase cannot cover a missing edge
        # under the UDP receive poll.
        self.calls[checker.UDP_RECEIVE].remove("::Peer>::decapsulate")
        with self.assertRaisesRegex(ValueError, "missing linked path: .*Peer>::decapsulate"):
            checker.standby_stack_budget(self.disassembly(), 256)

    def test_standby_phases_must_link_from_the_service_probe(self):
        for phase, root in self.roots.items():
            with self.subTest(phase=phase):
                self.calls[checker.DERP_POLL].remove(root)
                with self.assertRaisesRegex(ValueError, f"missing linked DERP phase: {phase}"):
                    checker.standby_stack_budget(self.disassembly(), 256)
                self.calls[checker.DERP_POLL].append(root)

    def test_unlinked_tls_writer_cannot_satisfy_queued_relay(self):
        relay = self.roots["queued relay"]
        self.calls[relay].remove(checker.QUEUED_TLS_FLUSH)
        wrapper = f"<Other<{checker.QUEUED_TLS_FLUSH}Future>>::poll"
        self.frames[wrapper] = 128
        self.calls[relay].append(wrapper)
        with self.assertRaisesRegex(ValueError, "missing linked path: .*TlsWriter"):
            checker.standby_stack_budget(self.disassembly(), 256)

    def test_rejects_late_stack_adjustment_in_continuation(self):
        instructions = ["42000000: 000000 nop"] * 16 + ["42000003: 000000 movsp a1, a3"]
        extra = {self.roots["direct continuation"]: instructions}
        with self.assertRaisesRegex(ValueError, "unrecognized stack-pointer adjustment"):
            checker.standby_stack_budget(self.disassembly(extra=extra), 256)

    def test_rejects_recursive_linked_frame(self):
        self.calls["tls_leaf"] = [checker.QUEUED_TLS_FLUSH]
        with self.assertRaisesRegex(ValueError, "recursive linked DERP call path"):
            checker.standby_stack_budget(self.disassembly(), 256)

    def test_counts_outlined_peer_body_under_the_cpu0_executor(self):
        self.attach_cpu0_executor()
        wrapper = self.peer_callers[-1]
        self.frames[checker.WIFI_PROBE_BODY] = 1536
        self.calls[wrapper] = [checker.WIFI_PROBE_BODY]
        self.calls[checker.WIFI_PROBE_BODY] = [checker.TUNNEL_POLL]
        self.assertEqual(checker.peer_stack_outer(self.disassembly(), ""), 256 + 1536)

        self.calls[checker.WIFI_PROBE_BODY] = []
        with self.assertRaisesRegex(ValueError, "CPU0 tunnel poll path"):
            checker.peer_stack_outer(self.disassembly(), "")

    def test_main_applies_additional_margin_to_queued_tls_estimate(self):
        self.attach_cpu0_executor()
        # The base budget fits. The new TLS write path must still exceed reserve.
        reserve = 13800
        table = f"1000 g *ABS* 00000000 _stack_end_cpu0\n{0x1000 + reserve:x} g *ABS* 00000000 _stack_start_cpu0"
        commands = [
            subprocess.CompletedProcess([], 0, stdout=self.disassembly()),
            subprocess.CompletedProcess([], 0, stdout=table),
        ]
        errors = StringIO()
        with patch.object(checker.sys, "argv", ["checker", "dummy.elf"]):
            with patch.object(checker.subprocess, "run", side_effect=commands):
                with redirect_stdout(StringIO()), redirect_stderr(errors):
                    self.assertEqual(checker.main(), 1)
        self.assertIn("CPU0 stack requires 14240 bytes including margin", errors.getvalue())


class WifiRecoveryTests(unittest.TestCase):
    def setUp(self):
        controller = checker.WIFI_CONTROLLER
        self.serve = checker.WIFI_POLLS["serve"]
        self.control_poll = f"{checker.WIFI_PREFIX}{checker.WIFI_CONTROL}>"
        self.configure = "tailtec_firmware::wifi::configure_station::{closure#0}"
        self.disconnect = "tailtec_firmware::wifi::disconnect::{closure#0}"
        self.stop = controller + "stop_impl"
        self.dhcp = "<embassy_net::Stack>::set_config_v4"
        associate = controller + "associate_station::{closure#0}"
        apply_config = controller + "apply_sta_config"
        apply_protocols = controller + "apply_protocols"
        self.radio_phases = [
            self.stop, controller + "discard_station_rx", "esp_wifi_set_mode",
            apply_config, apply_protocols, "esp_wifi_start",
        ]
        self.calls = {
            checker.WIFI_XIAO: [self.serve],
            self.serve: [checker.WIFI_POLLS["reconnect"], checker.WIFI_STABLE, self.control_poll,
                         self.dhcp, *self.radio_phases],
            checker.WIFI_POLLS["reconnect"]: [self.configure],
            self.configure: [self.disconnect, associate, self.dhcp],
            self.disconnect: ["esp_wifi_disconnect_internal"],
            associate: ["esp_wifi_connect_internal", apply_config, apply_protocols],
            checker.WIFI_STABLE: ["tailtec_firmware::wifi::wait_station_down::{closure#0}"],
            self.control_poll: [checker.WIFI_CONTROL],
            self.stop: ["esp_wifi_stop"],
            apply_config: ["esp_wifi_set_config"],
            apply_protocols: ["esp_wifi_set_protocols"],
            self.dhcp: ["<embassy_net::Inner>::set_config_v4"],
        }
        self.frames = dict.fromkeys(self.calls, 32)
        for targets in self.calls.values():
            self.frames.update(dict.fromkeys(targets, 32))
        self.frames[self.disconnect] = 128

    def budget(self):
        return checker.wifi_recovery_stack_budget(linked_disassembly(self.frames, self.calls), "")

    def test_legacy_wifi_images_need_no_extra_recovery_paths(self):
        disassembly = linked_disassembly({checker.WIFI_POLLS["reconnect"]: 32}, {})
        self.assertIsNone(checker.wifi_recovery_stack_budget(disassembly, ""))

    def test_strict_check_requires_linked_recovery_paths(self):
        disassembly = linked_disassembly({checker.WIFI_POLLS["reconnect"]: 32}, {})
        with self.assertRaisesRegex(ValueError, "missing linked XIAO Wi-Fi recovery"):
            checker.wifi_recovery_stack_budget(disassembly, "", required=True)

    def test_counts_nested_association_frames_and_outlined_restart(self):
        self.assertEqual(self.budget(), 288)
        firmware_restart = "tailtec_firmware::wifi::restart_station"
        radio_restart = checker.WIFI_CONTROLLER + "restart_station"
        self.frames.update({firmware_restart: 128, radio_restart: 256})
        for callee in [self.dhcp, *self.radio_phases]:
            self.calls[self.serve].remove(callee)
        self.calls[self.serve].append(firmware_restart)
        self.calls[firmware_restart] = [self.dhcp, radio_restart]
        self.calls[radio_restart] = self.radio_phases
        self.assertEqual(self.budget(), 512)

    def test_inlined_stop_counts_hardware_frame_on_restart_path(self):
        self.frames["esp_wifi_stop"] = 512
        self.assertEqual(self.budget(), 608)

        self.calls[self.serve].remove(self.stop)
        self.calls[self.serve].append("esp_wifi_stop")
        with self.assertRaisesRegex(ValueError, "expected one XIAO Wi-Fi recovery path.*stop_impl"):
            self.budget()

        del self.frames[self.stop]
        del self.calls[self.stop]
        self.assertEqual(self.budget(), 576)

        self.calls[self.serve].remove("esp_wifi_stop")
        self.calls[self.configure].append("esp_wifi_stop")
        with self.assertRaisesRegex(ValueError, "expected one XIAO Wi-Fi recovery path.*esp_wifi_stop"):
            self.budget()

    def test_requires_linked_stop_start_and_association_paths(self):
        for caller, callee in ((self.stop, "esp_wifi_stop"), (self.serve, "esp_wifi_start"),
                               (self.configure, self.disconnect)):
            with self.subTest(callee=callee):
                self.calls[caller].remove(callee)
                with self.assertRaisesRegex(ValueError, "expected one XIAO Wi-Fi recovery path"):
                    self.budget()
                self.calls[caller].append(callee)

    def test_rejects_recovery_chain_above_watch_limit(self):
        self.frames[self.configure] = checker.MAX_FRAME
        self.frames[self.disconnect] = checker.MAX_FRAME
        with self.assertRaisesRegex(ValueError, "XIAO Wi-Fi recovery poll chain is .* bytes"):
            self.budget()


class ClockRefreshTests(unittest.TestCase):
    def setUp(self):
        links = (checker.WIFI_XIAO, checker.WIFI_POLLS["serve"],
                 checker.WIFI_POLLS["watch_map"], checker.CLOCK_WATCH)
        self.calls = {parent: [child] for parent, child in zip(links, links[1:])}
        self.calls[checker.CLOCK_WATCH] = [checker.CLOCK_ALLOCATE, checker.CLOCK_FETCH]
        self.calls[checker.CLOCK_FETCH] = [checker.CLOCK_VALIDATE]
        self.frames = dict.fromkeys((*links, checker.CLOCK_ALLOCATE, checker.CLOCK_FETCH), 32)
        self.frames[checker.CLOCK_VALIDATE] = 128
        self.frames[checker.CLOCK_ALLOCATE] = 96

    def test_outlined_allocator_and_poll_are_separate_branches(self):
        disassembly = linked_disassembly(self.frames, self.calls)
        self.assertEqual(checker.clock_refresh_stack_budget(disassembly, ""), 288)

    def test_external_placement_is_a_separate_branch_from_allocation_and_poll(self):
        placement = f"{checker.CLOCK_PLACE}TestFuture>"
        self.calls[checker.CLOCK_WATCH].append(placement)
        self.frames[placement] = 192
        disassembly = linked_disassembly(self.frames, self.calls)
        self.assertEqual(checker.clock_refresh_stack_budget(disassembly, ""), 320)

        self.calls[checker.CLOCK_WATCH].remove(placement)
        unlinked = linked_disassembly(self.frames, self.calls)
        with self.assertRaisesRegex(ValueError, "clock refresh path"):
            checker.clock_refresh_stack_budget(unlinked, "")

    def test_psram_slot_requires_a_linked_placement(self):
        disassembly = linked_disassembly(self.frames, self.calls)
        for symbol in (
            "_RNvNtCs69gdFhzxfXk_16tailtec_firmware14psram_capacity5CLOCK",
            "_ZN16tailtec_firmware14psram_capacity5CLOCK17h0123456789abcdefE",
            "tailtec_firmware::psram_capacity::CLOCK",
        ):
            with self.subTest(symbol=symbol):
                table = f"3fcaa12c l     O .bss\t0000000c {symbol}\n"
                with self.assertRaisesRegex(ValueError, "missing linked PSRAM clock refresh placement"):
                    checker.clock_refresh_stack_budget(disassembly, table)

    def test_similarly_named_symbol_does_not_require_clock_placement(self):
        disassembly = linked_disassembly(self.frames, self.calls)
        table = (
            "3fcaa12c l     O .bss\t0000000c "
            "_RNvNtCs69gdFhzxfXk_16tailtec_firmware14psram_capacity12CLOCK_BACKUP\n"
        )
        self.assertEqual(checker.clock_refresh_stack_budget(disassembly, table), 288)

    def test_boxed_fetch_counts_the_indirect_poll(self):
        self.calls[checker.CLOCK_WATCH].remove(checker.CLOCK_FETCH)
        extra = {checker.CLOCK_WATCH: ("42000309: 000000 callx8 a8",)}
        disassembly = linked_disassembly(self.frames, self.calls, extra=extra)
        self.assertEqual(checker.clock_refresh_stack_budget(disassembly, ""), 288)
        self.calls[checker.CLOCK_WATCH].remove(checker.CLOCK_ALLOCATE)
        unlinked = linked_disassembly(self.frames, self.calls, extra=extra)
        with self.assertRaisesRegex(ValueError, "clock refresh path"):
            checker.clock_refresh_stack_budget(unlinked, "")

    def test_inlined_fetch_and_allocator_are_charged_to_the_watcher(self):
        del self.frames[checker.CLOCK_ALLOCATE], self.frames[checker.CLOCK_FETCH]
        del self.calls[checker.CLOCK_FETCH]
        self.calls[checker.CLOCK_WATCH] = [checker.CLOCK_VALIDATE]
        self.frames[checker.CLOCK_WATCH] = 512
        disassembly = linked_disassembly(self.frames, self.calls)
        self.assertEqual(checker.clock_refresh_stack_budget(disassembly, ""), 736)

    def test_required_audit_rejects_an_image_without_refresh(self):
        disassembly = linked_disassembly({checker.WIFI_XIAO: 32}, {})
        with self.assertRaisesRegex(ValueError, "missing linked authenticated clock refresh"):
            checker.clock_refresh_stack_budget(disassembly, "", required=True)


class MapHttpsTests(unittest.TestCase):
    def setUp(self):
        self.frames = {
            "main": 48, "watch": 64, "map": 32, "tunnel": 4096,
            "tcp": 96, "tls": 128, "client_hello": 256, "chain": 512,
            "verify_signed_data": 96, "rsa": 1024, "arithmetic": 2048,
        }
        self.calls = {
            "main": ["watch"],
            "watch": ["map", "tunnel"],
            "map": ["tcp", "tls"],
            "tls": ["client_hello", "chain"],
            "chain": ["chain", "verify_signed_data"],
            "rsa": ["arithmetic"],
        }

    def budget(self):
        with patch.multiple(
            checker,
            MAP_HTTPS_OUTER=("^main$", "^watch$", "^map$"),
            MAP_HTTPS_PHASES={"TCP": ("^tcp$",), "ClientHello": ("^tls$", "^client_hello$")},
            RSA_CHAIN=("^tls$", "^chain$"),
            RSA_VERIFY_SIGNED_DATA=("^verify_signed_data$",),
            RSA_ARITHMETIC=("^rsa$", "^arithmetic$"),
        ):
            return checker.map_https_stack_budget(linked_disassembly(self.frames, self.calls), "")

    def test_uses_active_map_branch_and_counts_nested_certificate_intermediates(self):
        self.assertEqual(
            self.budget(),
            {
                "TCP": 240, "ClientHello": 528,
                "first RSA arithmetic (one intermediate)": 4464,
                "first RSA arithmetic (six intermediates)": 7024,
            },
        )

    def test_rsa_certificate_branch_must_be_linked_from_the_map(self):
        self.calls["tls"].remove("chain")
        self.calls["tunnel"] = ["chain"]
        with self.assertRaisesRegex(ValueError, "expected one map HTTPS path.*from tls"):
            self.budget()

    def test_requires_the_chain_builder_own_recursive_site(self):
        self.calls["chain"].remove("chain")
        with self.assertRaisesRegex(ValueError, "expected recursive linked webpki chain builder"):
            self.budget()

    def test_excludes_literal_pool_data_from_a_function(self):
        disassembly = linked_disassembly(
            {"poll": 32, "child": 64},
            {"poll": ["child"]},
            extra={"poll": ["42000006: 001310 movsp a1, a3"]},
        )
        symbols = list(checker.SYMBOL.finditer(disassembly))
        table = "42000000 l     F .text   00000006 poll"
        functions = checker.linked_functions(disassembly, symbols, table)
        poll = functions[0x42000000]
        self.assertEqual(checker.check_frame(poll.name, poll.instructions, 4096), 32)
        self.assertEqual(poll.targets, {0x42000100})

        table = "42000000 l     F .text   00000009 poll"
        functions = checker.linked_functions(disassembly, symbols, table)
        poll = functions[0x42000000]
        with self.assertRaisesRegex(ValueError, "unrecognized stack-pointer adjustment"):
            checker.check_frame(poll.name, poll.instructions, 4096)


if __name__ == "__main__":
    unittest.main()
