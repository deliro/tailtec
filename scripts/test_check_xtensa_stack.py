"""Regression coverage for linked DERP and map HTTPS stack estimates."""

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
            checker.WIFI_JOIN, checker.WIFI_STORAGE, checker.WIFI_SAVE,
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

    def disassembly(self, *, extra=None):
        return linked_disassembly(self.frames, self.calls, extra=extra)

    def test_wifi_frame_excludes_bytes_past_elf_function_end(self):
        wifi = checker.WIFI_SAVE
        self.frames = {wifi: 32, **self.frames}
        address = 0x42000000
        disassembly = self.disassembly(extra={wifi: [f"{address + 3:x}: 001310 movsp a1, a3"]})
        table = f"{address:x} l     F .text\t00000003 {wifi}\n"
        self.assertEqual(checker.check(disassembly, table)[wifi], 32)
        with self.assertRaisesRegex(ValueError, "unrecognized stack-pointer adjustment"):
            checker.check(disassembly, table.replace("00000003", "00000006"))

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
        self.calls[self.roots["queued relay"]].remove(checker.QUEUED_TLS_FLUSH)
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

    def test_main_applies_additional_margin_to_queued_tls_estimate(self):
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
        self.assertIn("CPU0 stack requires 14112 bytes including margin", errors.getvalue())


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
