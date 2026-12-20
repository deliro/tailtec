#!/usr/bin/env python3
"""Check the SOCKS, Wi-Fi, map HTTPS and DERP stack budget in a linked Xtensa ELF.

Linked route estimates follow resolved calls and literal addresses. The TLS
allowance covers frames outside the linked graph. Hardware watermarks remain
necessary for interrupts, ROM calls, and register-window spills.
"""

import argparse
import re
import subprocess
import sys
from typing import NamedTuple, Optional

SERVICE_POLL = (
    "tailtec_firmware::tunnel_bench::poll_one"
    "::<tailtec_firmware::tunnel_bench::run_application::{closure#0}>"
)
MAX_FRAME = 4096
SERVICE_PREFIXES = (
    "tailtec_firmware::tunnel_bench::poll_one::<",
    "tailtec_firmware::socks5::poll_session::<",
)
WIFI_PREFIX = "tailtec_firmware::wifi::poll_watch::<"
WIFI_POLLS = {
    function: f"{WIFI_PREFIX}tailtec_firmware::wifi::{function}::{{closure#0}}>"
    for function in ("serve", "watch_map", "probe_peer", "poll_map", "dispatch_command",
                     "provision", "reconnect")
}
WIFI_JOIN = (
    f"{WIFI_PREFIX}embassy_futures::join::Join<tailtec_firmware::wifi::check::{{closure#0}}, "
    "tailtec_firmware::display::run::{closure#0}>>"
)
WIFI_XIAO = f"{WIFI_PREFIX}tailtec_firmware::wifi::check::{{closure#0}}>"
WIFI_ROOT_POLLS = (WIFI_JOIN, WIFI_XIAO)
WIFI_PROBE_BODY = "tailtec_firmware::wifi::probe_peer::{closure#0}"
WIFI_BOOT = f"{WIFI_PREFIX}tailtec_firmware::wifi::boot_storage::load::{{closure#0}}>"
WIFI_STORAGE = "<tailtec_firmware::storage::Storage>::load"
IDENTITY_SCAN = "tailtec_firmware::identity::scan"
WIFI_SAVE = "tailtec_firmware::wifi::check_and_save::{closure#0}"
WIFI_INLINE_SERVE = "tailtec_firmware::wifi::serve::{closure#0}"
WIFI_INLINE_DISPATCH = "tailtec_firmware::wifi::dispatch_command::{closure#0}"
WIFI_PROFILE_WRITES = (
    "<tailtec_firmware::storage::Storage>::slots",
    "<tailtec_firmware::storage::Storage>::write_word",
    "<tailtec_firmware::storage::Storage>::read_slot",
)
MAX_SAVE_FRAME = 6144
WIFI_BUDGETS = {
    WIFI_POLLS["dispatch_command"]: 5120,
    WIFI_STORAGE: 5120,
    IDENTITY_SCAN: 5120,
    WIFI_SAVE: MAX_SAVE_FRAME,
    WIFI_INLINE_DISPATCH: MAX_SAVE_FRAME,
}
MAX_WATCH_CHAIN = 7168
WIFI_RECOVERY_ACTION = "<tailtec_firmware::wifi::retry::station::Recovery>::action"
WIFI_STABLE = "tailtec_firmware::wifi::station_until_stable::{closure#0}"
WIFI_CONTROL = "tailtec_firmware::wifi::check_control::{closure#0}"
CLOCK_WATCH = f"{WIFI_PREFIX}tailtec_firmware::wifi::watch_clock::{{closure#0}}>"
CLOCK_ALLOCATE = "tailtec_firmware::clock_sync::allocate_live_probe"
CLOCK_PLACE = "tailtec_firmware::psram_capacity::place_future::<"
CLOCK_SLOT = re.compile(
    r"(?:^|[ \t])(?:tailtec_firmware::psram_capacity::CLOCK"
    r"|_R\w+16tailtec_firmware14psram_capacity5CLOCK"
    r"|_ZN16tailtec_firmware14psram_capacity5CLOCK17h[0-9a-f]{16}E)$",
    re.MULTILINE,
)
CLOCK_LIVE = "tailtec_firmware::clock_sync::fetch_live::{closure#0}"
CLOCK_FETCH = "tailtec_firmware::clock_sync::fetch::{closure#0}"
CLOCK_VALIDATE = "tailtec_firmware::clock_sync::validate"
WIFI_CONTROLLER = "<esp_radio::wifi::WifiController>::"
TUNNEL_POLL = (
    "tailtec_firmware::tunnel_bench::poll_one"
    "::<tailtec_firmware::control::tunnel::serve::{closure#0}>"
)
DIRECT_ROUTE = (
    "tailtec_firmware::control::tunnel::poll_route"
    "::<tailtec_firmware::control::direct::serve::{closure#0}>"
)
DERP_ROUTE = (
    "tailtec_firmware::control::tunnel::poll_route"
    "::<tailtec_firmware::control::derp::serve::{closure#0}>"
)
DERP_POLL = "tailtec_firmware::control::derp::run_probe::{closure#0}"
DERP_PHASE = "tailtec_firmware::control::derp::poll_phase::<"
DERP_SERVICE_POLL = (
    f"{DERP_PHASE}tailtec_firmware::control::derp::run_probe"
    "<&tailtec_firmware::control::tunnel::Publication>::{closure#0}>"
)
DERP_DIAGNOSTIC_POLL = (
    "tailtec_firmware::control::derp::run_probe"
    "::<tailtec_firmware::control::tunnel::RouteContext>::{closure#0}"
)
DERP_DIAGNOSTIC_PUBLISH = (
    f"{DERP_PHASE}<tailtec_firmware::control::tunnel::RouteContext as "
    "tailtec_firmware::control::tunnel::PublishNetwork>::publish::{closure#0}>"
)
PUBLISH = "tailtec_firmware::control::noise::map::publish_local_network::{closure#0}"
PUBLISH_POLL = f"tailtec_firmware::control::tunnel::poll_route::<{PUBLISH}>"
PUBLICATION_FRAMES = (PUBLISH_POLL, PUBLISH, DERP_DIAGNOSTIC_POLL, DERP_DIAGNOSTIC_PUBLISH)

DERP_PHASES = {
    "authenticate_connection": "::authenticate_connection::",
    "open_tls": "::open_tls<",
    "serve_tcp": "::serve_tcp<",
    "publish_local_network": "::publish_local_network::",
    "exchange": "::exchange<",
    "close_transport": "::close_transport::",
}
# The pre-split poll has linked references to both the TLS verification and
# active TCP route. The split poll calls the separately checked phase polls.
INLINE_DERP_CALLS = (
    "<embedded_tls::connection::process_server_verify::<&mut tailtec_firmware::control::tls::Provider>>",
    "<<tailtec_firmware::control::derp::RelayProbe>::select_tcp_peer>",
)
WG_INIT = "<tailtec_core::wireguard::Peer>::init_in"
WG_REBIND = "<tailtec_core::wireguard::Peer>::rebind"
WG_PEER_BACKEND = re.compile(r"tailtec_core::wireguard::PeerWithBackend<[^<>]+>")
WG_X25519 = "wireguard_sans_io::crypto::x25519::x25519"
DERP_FRAMES = (TUNNEL_POLL, DERP_ROUTE, DERP_POLL, WG_INIT, WG_REBIND, WG_X25519)
# On the 24-lane relay, the TLS watermark reached the stack guard
# and the subsequent debug handler reported 832 bytes beyond the bottom.
# Unchecked supervisor/TLS/crypto/interrupt frames used about 11 KiB
# beyond the fixed frames below. Budget 12 KiB for the same call paths.
DERP_TLS_ALLOWANCE = 12 * 1024
STACK_MARGIN = 1024
STACK_SYMBOL = re.compile(r"^([0-9a-f]+)\s+.+\s(_stack_(?:end|start)_cpu0)$", re.MULTILINE)

SYMBOL = re.compile(r"^[0-9a-f]+ <(.+)>:$", re.MULTILINE)
INSTRUCTION = re.compile(r"^\s*[0-9a-f]+:\s+[0-9a-f]+\s+([\w.]+)\s+([^\n]+)", re.MULTILINE)
ADDRESSED_INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+[0-9a-f]+\s+([\w.]+)\s+([^\n]+)", re.MULTILINE)
FUNCTION_SIZE = re.compile(r"^([0-9a-f]+) .{6}F \S+\s+([0-9a-f]+) ", re.MULTILINE)
NUMBER = r"(?:0x[0-9a-f]+|[0-9]+)"
ENTRY = re.compile(rf"a1,\s*({NUMBER})$")
LITERAL = re.compile(r"([a-z0-9]+),.+\(([0-9a-f]+)(?:\s|\))")
DIRECT_CALL = re.compile(r"([0-9a-f]+)\s+<")
LITERAL_TARGET = re.compile(r"\(([0-9a-f]+)\s+<")
STANDBY_SYMBOLS = ("::direct::standby::", "::derp::queued_tx::", "::continue_direct::")
QUEUED_TLS_FLUSH = (
    "<embedded_tls::asynch::TlsWriter<tailtec_firmware::control::derp::tcp::SplitIo, "
    "embedded_tls::config::Aes128GcmSha256> as embedded_io_async::Write>::flush::"
)
UDP_RECEIVE = "::Standby>::receive::"
UDP_RECEIVE_CALLS = (
    "::PacketBuffer<smoltcp::socket::udp::UdpMetadata>>::dequeue",
    "::Peer>::decapsulate",
    "::Config>::receive",
    "::Channel>::open",
    "::Channel>::pong",
    "::UdpSocket>::poll_send_to",
)
WG_POLL = "::Peer>::poll"
WG_ENCAPSULATE = "::Peer>::encapsulate"
WG_DECAPSULATE = "::Peer>::decapsulate"
WG_HYBRID_BACKEND = "wireguard_sans_io::kem::"
WG_KEM_KEYGEN = (
    "::EphemeralKem>::encapsulation_key",
    "tailtec_mlkem768_keypair_derand",
)
WG_KEM_ENCAPSULATE = (
    WG_HYBRID_BACKEND + "backend::encapsulate",
    "tailtec_mlkem768_enc_derand",
)
WG_KEM_DECAPSULATE = (
    "::EphemeralKem>::decapsulate",
    "tailtec_mlkem768_dec",
)
STANDBY_PHASES = {
    "UDP standby": ("::standby::Standby>::open::", ("::stun::discover",)),
    "direct continuation": (
        "::continue_direct::",
        ("::handle_udp", "::Peer>::decapsulate", "::Standby>::probe", "::Standby>::send"),
    ),
    "queued relay": (
        "::RelayProbe>::serve_tcp<",
        ("::handle_udp", "::Peer>::decapsulate", "::select_tcp_peer", "::Peer>::rebind",
         "::Standby>::probe", QUEUED_TLS_FLUSH),
    ),
}
# Cold error reporting and formatting are covered by the existing allowance,
# rather than traversing their shared delivery and unwinding code as route work.
NON_ROUTE_CALLS = ("panic", "drop_glue", "::fmt", "Debug", "unwind", "handle_alloc_error")


class LinkedFunction(NamedTuple):
    name: str
    instructions: list[tuple[str, str]]
    targets: set[int]


def check(disassembly: str, symbol_table: str = "") -> dict[str, int]:
    if "file format elf32-xtensa-le" not in disassembly:
        raise ValueError("expected a linked Xtensa ELF")
    symbols = list(SYMBOL.finditer(disassembly))
    frames = {}
    dispatch_targets = set()
    sizes = {int(address, 16): int(size, 16) for address, size in FUNCTION_SIZE.findall(symbol_table)}
    for i, symbol in enumerate(symbols):
        name = symbol[1]
        if not (
            name.startswith((*SERVICE_PREFIXES, WIFI_PREFIX))
            or name in (WIFI_JOIN, WIFI_STORAGE, IDENTITY_SCAN, WIFI_SAVE,
                        WIFI_INLINE_SERVE, WIFI_INLINE_DISPATCH)
        ):
            continue
        if name in frames:
            raise ValueError(f"duplicate stack frame symbol {name}")
        start = symbol.end()
        end = symbols[i + 1].start() if i + 1 < len(symbols) else len(disassembly)
        address = int(symbol[0].split()[0], 16)
        instructions = function_instructions(disassembly[start:end], address, sizes.get(address, 0))
        frames[name] = check_frame(name, instructions, WIFI_BUDGETS.get(name, MAX_FRAME))
        if name == WIFI_POLLS["dispatch_command"]:
            dispatch_targets = instruction_targets(instructions)
    wifi_polls = dict(WIFI_POLLS)
    xiao = WIFI_XIAO in frames
    if xiao:
        del wifi_polls["provision"]
    # On XIAO the USB command is the only save call site. LTO can inline it
    # into the dispatch poll body, then inline that body into the wrapper.
    inlined_save = xiao and WIFI_SAVE not in frames
    required = (SERVICE_POLL, WIFI_BOOT, WIFI_STORAGE, IDENTITY_SCAN, *wifi_polls.values())
    if not inlined_save:
        required += (WIFI_SAVE,)
    for name in required:
        if name not in frames:
            raise ValueError(f"required stack frame symbol missing: {name}")
    if inlined_save:
        linked = {symbol[1] for symbol in symbols if int(symbol[0].split()[0], 16) in dispatch_targets}
        combined = frames[WIFI_POLLS["dispatch_command"]]
        if WIFI_INLINE_DISPATCH in frames:
            if WIFI_INLINE_DISPATCH not in linked:
                raise ValueError("XIAO dispatch poll is missing its linked Wi-Fi save body")
            combined += frames[WIFI_INLINE_DISPATCH]
        elif not set(WIFI_PROFILE_WRITES) <= linked:
            raise ValueError("XIAO dispatch poll is missing its linked Wi-Fi profile writes")
        if combined > MAX_SAVE_FRAME:
            raise ValueError(f"XIAO dispatch and save is {combined} bytes (limit {MAX_SAVE_FRAME})")
    chain = watch_chain_size(frames)
    if chain > MAX_WATCH_CHAIN:
        raise ValueError(f"Wi-Fi watch poll chain is {chain} bytes (limit {MAX_WATCH_CHAIN})")
    return frames


def derp_stack_frames(disassembly: str) -> tuple[dict[str, int], dict[str, int]]:
    symbols = list(SYMBOL.finditer(disassembly))
    frames = {}
    probe_body = ""
    for i, symbol in enumerate(symbols):
        name = WG_PEER_BACKEND.sub("tailtec_core::wireguard::Peer", symbol[1])
        if name not in (*DERP_FRAMES, *PUBLICATION_FRAMES) and not name.startswith(DERP_PHASE):
            continue
        end = symbols[i + 1].start() if i + 1 < len(symbols) else len(disassembly)
        body = disassembly[symbol.end():end]
        prologue = INSTRUCTION.findall(body)[:12]
        frames[name] = max(frames.get(name, 0), check_frame(symbol[1], prologue, 16 * 1024))
        if name == DERP_POLL:
            probe_body = body
    application_publishes = DERP_SERVICE_POLL in frames
    if application_publishes:
        frames[DERP_POLL] = frames[DERP_SERVICE_POLL]
    required = (*DERP_FRAMES, *PUBLICATION_FRAMES) if application_publishes else DERP_FRAMES
    for name in required:
        if name not in frames:
            raise ValueError(f"required DERP stack frame symbol missing: {name}")
    return frames, derp_phase_sizes(frames, probe_body, application_publishes=application_publishes)


def derp_phase_sizes(
    frames: dict[str, int], probe_body: str, *, application_publishes: bool = False
) -> dict[str, int]:
    split = {name: size for name, size in frames.items() if name.startswith(DERP_PHASE)}
    if not split:
        operands = [value for opcode, value in INSTRUCTION.findall(probe_body)
                    if opcode == "l32r" or opcode in ("call4", "call8", "call12")]
        if all(any(callee in value for value in operands) for callee in INLINE_DERP_CALLS):
            return dict.fromkeys(DERP_PHASES, 0)
        raise ValueError("unrecognized DERP poll shape: split phases and inlined call sites missing")
    phases = {}
    for phase, marker in DERP_PHASES.items():
        if application_publishes and phase == "publish_local_network":
            continue
        matches = [size for name, size in split.items() if marker in name]
        if not matches:
            raise ValueError(f"required DERP phase stack frame symbol missing: {phase}")
        phases[phase] = max(matches)
    return phases


def derp_stack_budget(
    peer_outer: int, service_poll: int, frames: dict[str, int], phases: dict[str, int],
) -> tuple[int, int, int]:
    outer = peer_outer + frames[TUNNEL_POLL] + frames[DERP_ROUTE]
    probe = outer + frames[DERP_POLL]
    authenticate = phases["authenticate_connection"] + phases["open_tls"]
    if DERP_SERVICE_POLL in frames:
        application = peer_outer + service_poll + frames[PUBLISH_POLL] + frames[PUBLISH]
        # The UART probe executes publication within its transport poll.
        diagnostic = peer_outer + frames[DERP_DIAGNOSTIC_POLL] + max(
            authenticate, frames[DERP_DIAGNOSTIC_PUBLISH] + frames[PUBLISH]
        )
        tls = max(probe + authenticate, application, diagnostic) + DERP_TLS_ALLOWANCE
    else:
        tls = probe + max(authenticate, phases["publish_local_network"]) + DERP_TLS_ALLOWANCE
    init = outer + frames[WG_INIT] + frames[WG_X25519]
    rebind = probe + phases["serve_tcp"] + frames[WG_REBIND] + frames[WG_X25519]
    return tls, init, rebind


def function_instructions(body: str, address: int, size: int) -> list[tuple[str, str]]:
    if not size:
        return INSTRUCTION.findall(body)
    # Objdump may print literal words after the function as instructions.
    return [
        (opcode, operands)
        for location, opcode, operands in ADDRESSED_INSTRUCTION.findall(body)
        if int(location, 16) < address + size
    ]


def instruction_targets(instructions: list[tuple[str, str]]) -> set[int]:
    # LLVM uses literal loads for resolved indirect call targets. Treat
    # linked function addresses loaded this way as potential callees.
    targets = set()
    for opcode, operands in instructions:
        if opcode == "l32r":
            target = LITERAL_TARGET.search(operands)
        elif opcode in ("call0", "call4", "call8", "call12"):
            target = DIRECT_CALL.match(operands.strip())
        else:
            continue
        if target:
            targets.add(int(target[1], 16))
    return targets


def linked_functions(
    disassembly: str, symbols: list[re.Match[str]], symbol_table: str = "",
) -> dict[int, LinkedFunction]:
    functions = {}
    sizes = {int(address, 16): int(size, 16) for address, size in FUNCTION_SIZE.findall(symbol_table)}
    for i, symbol in enumerate(symbols):
        address = int(symbol[0].split()[0], 16)
        end = symbols[i + 1].start() if i + 1 < len(symbols) else len(disassembly)
        instructions = function_instructions(disassembly[symbol.end():end], address, sizes.get(address, 0))
        functions[address] = LinkedFunction(symbol[1], instructions, instruction_targets(instructions))
    return functions


def tls_owned_symbol(name: str) -> bool:
    if name.startswith(("embedded_tls::", "<embedded_tls::", "<&embedded_tls::", "<&mut embedded_tls::")):
        return True
    trait_owner = " as embedded_tls::"
    if not name.startswith("<") or trait_owner not in name:
        return False
    # A trait implementation can belong to TLS even if its self type does
    # not. Only inspect the outer self-type boundary, not generic arguments.
    depth = 0
    for index, character in enumerate(name):
        if character == "<":
            depth += 1
        elif character == ">" and name[index - 1] != "-":
            depth -= 1
            if depth == 0:
                break
        elif depth == 1 and name.startswith(trait_owner, index):
            return True
    return False


def linked_phase_budget(
    root: int, functions: dict[int, LinkedFunction], required: tuple[str, ...],
) -> tuple[int, int]:
    cache = {}
    visiting = set()
    covered = set()

    def visit(address: int) -> tuple[int, int]:
        if address in cache:
            return cache[address]
        name, instructions, targets = functions[address]
        if address in visiting:
            raise ValueError(f"recursive linked DERP call path at {name}")
        frame = check_frame(name, instructions, 16 * 1024)
        visiting.add(address)
        # A wrapper contributes its frame to both paths, but a reference to
        # TLS in its generic arguments cannot make all its branches TLS.
        tls = address != root and tls_owned_symbol(name)
        peak, tls_peak = frame, 0
        if address != root:
            comparable = WG_PEER_BACKEND.sub("tailtec_core::wireguard::Peer", name)
            covered.update(
                marker for marker in required
                if marker in comparable and (marker != QUEUED_TLS_FLUSH or tls)
            )
        for child in sorted(targets & functions.keys()):
            if any(skip in functions[child].name for skip in NON_ROUTE_CALLS):
                continue
            child_peak, child_tls = visit(child)
            peak = max(peak, frame + child_peak)
            if child_tls:
                tls_peak = max(tls_peak, frame + child_tls)
        visiting.remove(address)
        cache[address] = (peak, peak if tls else tls_peak)
        return cache[address]

    peak = visit(root)
    missing = set(required) - covered
    if missing:
        raise ValueError(f"{functions[root].name} missing linked path: {', '.join(sorted(missing))}")
    return peak


def require_linked_call_chain(
    root: int, functions: dict[int, LinkedFunction], stages: tuple[str, ...],
) -> None:
    candidates = {root}
    for index, marker in enumerate(stages):
        terminal = index == len(stages) - 1
        pending = [
            child for parent in candidates for child in functions[parent].targets
            if child in functions
        ]
        seen = set()
        candidates = set()
        while pending:
            address = pending.pop()
            if address in seen:
                continue
            seen.add(address)
            function = functions[address]
            if any(skip in function.name for skip in NON_ROUTE_CALLS):
                continue
            name = WG_PEER_BACKEND.sub("tailtec_core::wireguard::Peer", function.name)
            matched = name == marker if terminal else marker in name
            if matched:
                candidates.add(address)
            pending.extend(function.targets & functions.keys())
        if not candidates:
            raise ValueError(
                f"{functions[root].name} missing linked hybrid path: "
                f"{' -> '.join(stages)} (missing {marker})"
            )


def require_hybrid_handshakes(
    root: int, functions: dict[int, LinkedFunction], ingress: str,
) -> None:
    # Timer-generated rekeys must reach key generation. For both roles, the
    # actual ingress path must reach the C backend and its linked call graph.
    for start in (WG_ENCAPSULATE, WG_POLL):
        require_linked_call_chain(root, functions, (start, *WG_KEM_KEYGEN))
    for operation in (WG_KEM_ENCAPSULATE, WG_KEM_DECAPSULATE):
        require_linked_call_chain(root, functions, (ingress, WG_DECAPSULATE, *operation))


def standby_stack_budget(
    disassembly: str, outer: int, *, required: bool = False, symbol_table: str = "",
    direct_outer: Optional[int] = None,
) -> dict[str, int]:
    symbols = list(SYMBOL.finditer(disassembly))
    has_standby = any(marker in symbol[1] for symbol in symbols for marker in STANDBY_SYMBOLS)
    if not required and direct_outer is None and not has_standby:
        return {}

    functions = linked_functions(disassembly, symbols, symbol_table)
    probes = [function for function in functions.values() if function.name == DERP_SERVICE_POLL]
    if not probes:
        probes = [function for function in functions.values() if function.name == DERP_POLL]
    if len(probes) != 1:
        raise ValueError("expected one linked DERP service probe for standby")
    probe = probes[0]
    check_frame(probe.name, probe.instructions, 16 * 1024)

    # Newer images process the datagram while it is borrowed from the socket.
    # Follow that poll's own dequeue, crypto, ingress, and reply paths as well.
    udp_receive = [address for address, function in functions.items() if UDP_RECEIVE in function.name]
    for address in udp_receive:
        linked_phase_budget(address, functions, UDP_RECEIVE_CALLS)

    budgets = {}
    if direct_outer is not None:
        direct = [address for address, function in functions.items() if function.name == DIRECT_ROUTE]
        if len(direct) != 1:
            raise ValueError("expected one linked direct route for hybrid WireGuard")
        require_hybrid_handshakes(direct[0], functions, "::DirectProbe>::open_datagram")
        peak, _ = linked_phase_budget(direct[0], functions, ())
        budgets["direct hybrid"] = direct_outer + peak

    for phase, (marker, callees) in STANDBY_PHASES.items():
        if udp_receive:
            callees = tuple(UDP_RECEIVE if callee == "::handle_udp" else callee for callee in callees)
        roots = [address for address in probe.targets & functions.keys()
                 if functions[address].name.startswith(DERP_PHASE) and marker in functions[address].name]
        if not roots:
            raise ValueError(f"missing linked DERP phase: {phase}")
        if direct_outer is not None and phase != "UDP standby":
            for root in roots:
                require_hybrid_handshakes(root, functions, UDP_RECEIVE)
                if phase == "queued relay":
                    require_hybrid_handshakes(root, functions, "::RelayProbe>::open_datagram")
        peaks = [linked_phase_budget(root, functions, callees) for root in roots]
        budgets[phase] = outer + max(peak for peak, _ in peaks)
        if phase == "queued relay":
            budgets["queued relay TLS"] = outer + max(tls for _, tls in peaks) + DERP_TLS_ALLOWANCE
    return budgets


# Watch polls the control map and the tunnel one after the other. Their stack
# frames are separate even when both futures hold open connections.
MAP_HTTP = "tailtec_firmware::control::noise::connect_and_upgrade::{closure#0}"
MAP_TLS = "tailtec_firmware::control::open_tls::{closure#0}"
TLS_VERIFY = "embedded_tls::connection::process_server_verify::<"
CPU0_WATCH_OUTER = (
    r"^main$",
    r"^<esp_rtos::embassy::Executor>::run::<",
    r"^<esp_rtos::embassy::Executor>::run_inner::<",
    r"^<embassy_executor::raw::TaskStorage<tailtec_firmware::__main::.*>::poll$",
    "^(?:" + "|".join(map(re.escape, WIFI_ROOT_POLLS)) + ")$",
    "^" + re.escape(WIFI_POLLS["serve"]) + "$",
    "^" + re.escape(WIFI_POLLS["watch_map"]) + "$",
)
MAP_HTTPS_OUTER = (
    *CPU0_WATCH_OUTER,
    "^" + re.escape(WIFI_POLLS["poll_map"]) + "$",
    "^" + re.escape("tailtec_firmware::wifi::poll_map::{closure#0}") + "$",
    "^" + re.escape(MAP_HTTP) + "$",
)
# embedded-tls 0.19 sets Secp256r1 in ClientHello. Noise X25519 follows TLS.
P256_MULTIPLY = (
    re.escape("ProjectivePoint<p256::NistP256>>::mul"),
    r"PointArithmetic<p256::NistP256>>::double$",
    r"^p256::arithmetic::field::field_impl::fe_mul$",
)
MAP_HTTPS_PHASES = {
    "DNS": (
        r"^<embassy_net::Stack>::dns_query::",
        r"^<core::net::ip_addr::Ipv4Addr as core::str::traits::FromStr>::from_str$",
        r"^<core::net::parser::Parser>::read_ipv4_addr$",
    ),
    "TCP setup": (r"^<embassy_net::tcp::TcpSocket>::new$", r"::SocketSet>::add::put$"),
    "TCP connect": (r"^<embassy_time::timer::TimeoutFuture<<embassy_net::tcp::TcpSocket>::connect<",
                    r"^<embassy_time::timer::Timer as core::future::future::Future>::poll$",
                    r"^_embassy_time_schedule_wake$", r"::TimeDriver>::arm_next_wakeup$",
                    r"::systimer::Alarm>::set_enable$"),
    "ClientHello P-256": (
        "^" + re.escape(MAP_TLS) + "$",
        r"^embedded_tls::connection::client_hello::<",
        r"^<embedded_tls::write_buffer::WriteBuffer>::write_record::<",
        *P256_MULTIPLY,
    ),
    "ServerHello P-256": (
        "^" + re.escape(MAP_TLS) + "$",
        r"^embedded_tls::connection::process_server_hello::<",
        *P256_MULTIPLY,
    ),
    "TLS handshake record decode": (
        "^" + re.escape(MAP_TLS) + "$",
        r"^<embedded_tls::record_reader::RecordReader>::read::<.*embassy_net::tcp::TcpSocket",
        r"^embedded_tls::record_reader::consume::<",
        r"^<embedded_tls::handshake::ServerHandshake<.*>>::read$",
        r"^<digest::core_api::ct_variable::CtVariableCoreWrapper<sha2::core_api::Sha256VarCore",
        r"^sha2::sha256::compress256$",
        r"^sha2::sha256::soft::schedule$",
    ),
    "leaf certificate parse": (
        "^" + re.escape(MAP_TLS) + "$", f"^{TLS_VERIFY}.*>$", f"^{TLS_VERIFY}.*::{{closure#0}}$",
        r"^<webpki::end_entity::EndEntityCert as .*>::try_from$",
        r"^<webpki::cert::Cert>::from_input$",
        r"^webpki::der::nested::<\(\), <webpki::cert::Cert>::from_input::",
        r"^<untrusted::input::Input>::read_all::<webpki::cert::remember_cert_extension::",
        r"^webpki::der::expect_tag$",
    ),
    "first RSA heap check": (
        "^" + re.escape(MAP_TLS) + "$", f"^{TLS_VERIFY}.*>$", f"^{TLS_VERIFY}.*::{{closure#0}}$",
        r"^<?tailtec_firmware::control::tls::(?:ServerVerifier>::)?require_rsa_memory$",
        r"^tailtec_firmware::memory::report$", r"^<esp_alloc::EspHeap>::stats$",
    ),
}


RSA_CHAIN = (
    "^" + re.escape(MAP_TLS) + "$", f"^{TLS_VERIFY}.*>$", f"^{TLS_VERIFY}.*::{{closure#0}}$",
    r"^tailtec_firmware::control::tls::verify_rsa_certificate$",
    r"^<webpki::end_entity::EndEntityCert>::verify_for_usage::<",
    r"^<webpki::verify_cert::ChainOptions<.*>>::build_chain_inner$",
)
RSA_VERIFY_SIGNED_DATA = (r"^webpki::signed_data::verify_signed_data$", r"^webpki::signed_data::verify_signature$")
RSA_ARITHMETIC = (
    r"^<tailtec_firmware::control::tls::RsaAlgorithm as .*>::verify_signature$",
    r"^<num_bigint_dig::biguint::BigUint>::modpow$",
    r"^num_bigint_dig::algorithms::div::div_rem$",
    r"^num_bigint_dig::algorithms::mul::mul3$",
    r"^num_bigint_dig::algorithms::mac::mac3$",
)
# rustls-webpki 0.103 permits a partial path with six intermediate CAs.
MAX_INTERMEDIATE_CERTS = 6


def linked_named_path(
    functions: dict[int, LinkedFunction], stages: tuple[str, ...], parent: Optional[int] = None,
    *, route: str = "map HTTPS",
) -> list[int]:
    path = []
    for marker in stages:
        candidates = functions if parent is None else functions[parent].targets & functions.keys()
        matches = [address for address in candidates if re.search(marker, functions[address].name)]
        if len(matches) != 1:
            origin = "ELF" if parent is None else functions[parent].name
            raise ValueError(f"expected one {route} path matching {marker} from {origin}")
        parent = matches[0]
        path.append(parent)
    return path


def peer_stack_outer(disassembly: str, symbol_table: str) -> int:
    functions = linked_functions(disassembly, list(SYMBOL.finditer(disassembly)), symbol_table)
    route = "CPU0 tunnel poll"
    probe = "^" + re.escape(WIFI_POLLS["probe_peer"]) + "$"
    outer = linked_named_path(functions, (*CPU0_WATCH_OUTER, probe), route=route)
    parent = outer[-1]
    if any(functions[a].name == WIFI_PROBE_BODY for a in functions[parent].targets & functions.keys()):
        # LTO may outline the async body behind its small poll wrapper.
        outer += linked_named_path(functions, ("^" + re.escape(WIFI_PROBE_BODY) + "$",), parent,
                                   route=route)
    linked_named_path(functions, ("^" + re.escape(TUNNEL_POLL) + "$",), outer[-1], route=route)
    return sum(check_frame(functions[a].name, functions[a].instructions, MAX_FRAME) for a in outer)


def wifi_recovery_stack_budget(
    disassembly: str, symbol_table: str, *, required: bool = False,
) -> Optional[int]:
    symbols = list(SYMBOL.finditer(disassembly))
    names = {symbol[1] for symbol in symbols}
    control_poll = f"{WIFI_PREFIX}{WIFI_CONTROL}>"
    if not {WIFI_RECOVERY_ACTION, WIFI_STABLE, control_poll} & names:
        if required:
            raise ValueError("missing linked XIAO Wi-Fi recovery")
        return None

    functions = linked_functions(disassembly, symbols, symbol_table)

    def path(*names: str, parent: Optional[int] = None) -> list[int]:
        stages = tuple(f"^{re.escape(name)}$" for name in names)
        return linked_named_path(functions, stages, parent, route="XIAO Wi-Fi recovery")

    def outlined(name: str, parent: int) -> list[int]:
        if name in names:
            return path(name, parent=parent)
        return []

    def size(addresses: list[int]) -> int:
        return sum(check_frame(functions[a].name, functions[a].instructions, MAX_FRAME) for a in addresses)

    outer = path(WIFI_XIAO, WIFI_POLLS["serve"])
    serve = outer[-1]
    firmware_restart = outlined("tailtec_firmware::wifi::restart_station", serve)
    dhcp_parent = firmware_restart[-1] if firmware_restart else serve
    radio_restart = outlined(WIFI_CONTROLLER + "restart_station", dhcp_parent)
    restart_parent = radio_restart[-1] if radio_restart else dhcp_parent

    # LTO can inline restart in serve. Require the synchronous radio phases
    # under that branch and the separate cancellable association and link polls.
    radio_config = (
        (WIFI_CONTROLLER + "apply_sta_config", "esp_wifi_set_config"),
        (WIFI_CONTROLLER + "apply_protocols", "esp_wifi_set_protocols"),
    )
    # When stop_impl is inlined, its frame is part of the restart caller.
    stop_wrapper = outlined(WIFI_CONTROLLER + "stop_impl", restart_parent)
    stop_parent = stop_wrapper[-1] if stop_wrapper else restart_parent
    stop_path = stop_wrapper + path("esp_wifi_stop", parent=stop_parent)
    restart_paths = (
        (WIFI_CONTROLLER + "discard_station_rx",),
        ("esp_wifi_set_mode",),
        *radio_config,
        ("esp_wifi_start",),
    )
    restart_peak = size(firmware_restart + radio_restart) + max(
        size(stop_path), *(size(path(*stages, parent=restart_parent)) for stages in restart_paths)
    )
    dhcp = ("<embassy_net::Stack>::set_config_v4", "<embassy_net::Inner>::set_config_v4")
    configure = path(
        WIFI_POLLS["reconnect"], "tailtec_firmware::wifi::configure_station::{closure#0}", parent=serve
    )
    associate = WIFI_CONTROLLER + "associate_station::{closure#0}"
    recovery_paths = (
        ("tailtec_firmware::wifi::disconnect::{closure#0}", "esp_wifi_disconnect_internal"),
        (associate, "esp_wifi_connect_internal"),
        *((associate, *stages) for stages in radio_config),
        dhcp,
    )
    association_peak = size(configure) + max(
        size(path(*stages, parent=configure[-1])) for stages in recovery_paths
    )
    budget = size(outer) + max(
        restart_peak,
        association_peak,
        size(outlined(WIFI_RECOVERY_ACTION, serve)),
        size(firmware_restart + path(*dhcp, parent=dhcp_parent)),
        size(path(WIFI_STABLE, "tailtec_firmware::wifi::wait_station_down::{closure#0}", parent=serve)),
        size(path(control_poll, WIFI_CONTROL, parent=serve)),
    )
    if budget > MAX_WATCH_CHAIN:
        raise ValueError(f"XIAO Wi-Fi recovery poll chain is {budget} bytes (limit {MAX_WATCH_CHAIN})")
    return budget


def clock_refresh_stack_budget(
    disassembly: str, symbol_table: str, *, required: bool = False,
) -> Optional[int]:
    symbols = list(SYMBOL.finditer(disassembly))
    names = {symbol[1] for symbol in symbols}
    placements = sorted(name for name in names if name.startswith(CLOCK_PLACE))
    if CLOCK_SLOT.search(symbol_table) and not placements:
        raise ValueError("missing linked PSRAM clock refresh placement")
    if not {CLOCK_WATCH, CLOCK_ALLOCATE, CLOCK_LIVE} & names and not placements:
        if required:
            raise ValueError("missing linked authenticated clock refresh")
        return None
    functions = linked_functions(disassembly, symbols, symbol_table)

    def path(*names: str, parent: Optional[int] = None) -> list[int]:
        stages = tuple(f"^{re.escape(name)}$" for name in names)
        return linked_named_path(functions, stages, parent, route="clock refresh")

    def size(addresses: list[int]) -> int:
        return sum(check_frame(functions[a].name, functions[a].instructions, MAX_FRAME)
                   for a in addresses)

    roots = set(WIFI_ROOT_POLLS) & names
    if len(roots) != 1:
        raise ValueError("expected one Wi-Fi root poll for clock refresh")
    outer = path(next(iter(roots)), WIFI_POLLS["serve"], WIFI_POLLS["watch_map"], CLOCK_WATCH)
    if CLOCK_LIVE in names:
        outer += path(CLOCK_LIVE, parent=outer[-1])
    parent = outer[-1]
    if CLOCK_ALLOCATE in names:
        placements.append(CLOCK_ALLOCATE)
    staging_paths = [path(staging, parent=parent) for staging in placements]
    poll = []
    if CLOCK_FETCH in names:
        if any(functions[a].name == CLOCK_FETCH for a in functions[parent].targets & functions.keys()):
            poll = path(CLOCK_FETCH, parent=parent)
        elif any(opcode.startswith("callx") for opcode, _ in functions[parent].instructions):
            # The pinned future can poll through a register. Its unique poll
            # symbol supplies that indirect frame.
            if not staging_paths:
                raise ValueError("indirect clock fetch has no linked placement")
            poll = path(CLOCK_FETCH)
        else:
            raise ValueError("missing linked clock fetch poll")
    validation = path(CLOCK_VALIDATE, parent=(poll or outer)[-1]) if CLOCK_VALIDATE in names else []
    budget = size(outer) + max(size(stage) for stage in [poll + validation, *staging_paths])
    if budget > MAX_WATCH_CHAIN:
        raise ValueError(f"clock refresh poll chain is {budget} bytes (limit {MAX_WATCH_CHAIN})")
    return budget


def map_https_stack_budget(disassembly: str, symbol_table: str) -> dict[str, int]:
    functions = linked_functions(disassembly, list(SYMBOL.finditer(disassembly)), symbol_table)

    def size(path: list[int]) -> int:
        return sum(check_frame(functions[a].name, functions[a].instructions, 16 * 1024) for a in path)

    outer = linked_named_path(functions, MAP_HTTPS_OUTER)
    base = size(outer)
    budgets = {
        name: base + size(linked_named_path(functions, stages, outer[-1]))
        for name, stages in MAP_HTTPS_PHASES.items()
    }

    chain = linked_named_path(functions, RSA_CHAIN, outer[-1])
    chain_frame = chain[-1]
    if chain_frame not in functions[chain_frame].targets:
        raise ValueError("expected recursive linked webpki chain builder")
    verify = linked_named_path(functions, RSA_VERIFY_SIGNED_DATA, chain_frame)
    # webpki invokes the PKCS#1 verifier through the RsaAlgorithm vtable
    # supplied by verify_rsa_certificate. Its dynamic edge has no immediate
    # callee address in the disassembly.
    arithmetic = linked_named_path(functions, RSA_ARITHMETIC)
    verification = base + size(chain + verify + arithmetic)
    intermediate = size([chain_frame])
    budgets["first RSA arithmetic (one intermediate)"] = verification + intermediate
    budgets["first RSA arithmetic (six intermediates)"] = verification + MAX_INTERMEDIATE_CERTS * intermediate
    return budgets


def cpu0_stack_reserve(symbol_table: str) -> int:
    symbols = {name: int(address, 16) for address, name in STACK_SYMBOL.findall(symbol_table)}
    start = symbols.get("_stack_start_cpu0", 0)
    end = symbols.get("_stack_end_cpu0", 0)
    if not end or start <= end:
        raise ValueError("missing or invalid CPU0 stack linker symbols")
    return start - end


def watch_chain_size(frames: dict[str, int]) -> int:
    roots = [frames[name] for name in WIFI_ROOT_POLLS if name in frames]
    if len(roots) != 1:
        raise ValueError("expected one Wi-Fi root poll for Heltec or XIAO")
    # The map and peer are polled one after the other from the same watcher.
    serve, watch, peer, netmap = (
        frames[WIFI_POLLS[name]] for name in ("serve", "watch_map", "probe_peer", "poll_map")
    )
    return roots[0] + serve + watch + max(peer, netmap)


def check_frame(name: str, instructions: list[tuple[str, str]], limit: int) -> int:
    if not instructions or instructions[0][0] != "entry":
        raise ValueError(f"{name} has no recognized entry instruction")
    entry = ENTRY.fullmatch(instructions[0][1].strip())
    if entry is None:
        raise ValueError(f"{name} has no recognized fixed frame size")
    frame = int(entry[1], 0)

    for j, (opcode, operands) in enumerate(instructions):
        if opcode != "movsp":
            continue
        # LLVM can extend the fixed entry frame with l32r/sub/movsp.
        if j >= 2 and instructions[j - 2][0] == "l32r" and instructions[j - 1][0] == "sub":
            literal = LITERAL.match(instructions[j - 2][1])
            if literal:
                reg = literal[1]
                subtract = [part.strip() for part in instructions[j - 1][1].split(",")]
                move = [part.strip() for part in operands.split(",")]
                if subtract == [reg, "a1", reg] and move == ["a1", reg]:
                    frame += int(literal[2], 16)
                    raise ValueError(f"{name} has an extended {frame}-byte stack frame")
        raise ValueError(f"{name} has an unrecognized stack-pointer adjustment")
    if frame > limit:
        raise ValueError(f"{name} stack frame is {frame} bytes (limit {limit})")
    return frame


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf")
    parser.add_argument("--objdump", default="xtensa-esp32s3-elf-objdump")
    parser.add_argument(
        "--require-standby", action="store_true", help="require UDP standby and relay continuation phases"
    )
    parser.add_argument(
        "--require-hybrid-wireguard", action="store_true",
        help="require hybrid WireGuard in direct UDP, standby and DERP over the linked C backend",
    )
    parser.add_argument(
        "--require-control-map", action="store_true",
        help="check linked control map HTTPS stack paths through initial RSA certificate verification",
    )
    parser.add_argument(
        "--require-station-recovery", action="store_true", help="require linked XIAO Wi-Fi recovery paths"
    )
    parser.add_argument(
        "--require-clock-refresh", action="store_true", help="require linked authenticated clock refresh paths"
    )
    args = parser.parse_args()
    try:
        result = subprocess.run(
            [args.objdump, "-d", "-C", args.elf], capture_output=True, text=True, check=True
        )
        table = subprocess.run(
            [args.objdump, "-t", args.elf], capture_output=True, text=True, check=True
        )
        frames = check(result.stdout, table.stdout)
        derp_frames, derp_phases = derp_stack_frames(result.stdout)
        reserve = cpu0_stack_reserve(table.stdout)
        peer_outer = peer_stack_outer(result.stdout, table.stdout)
        tls, init, rebind = derp_stack_budget(peer_outer, frames[SERVICE_POLL], derp_frames, derp_phases)
        outer = peer_outer + sum(
            derp_frames[name] for name in (TUNNEL_POLL, DERP_ROUTE, DERP_POLL)
        )
        # Only the disassembly is demangled. The symbol table supplies
        # function sizes and linker addresses.
        hybrid = args.require_hybrid_wireguard or WG_HYBRID_BACKEND in result.stdout
        direct_outer = peer_outer + derp_frames[TUNNEL_POLL] if hybrid else None
        standby = standby_stack_budget(
            result.stdout, outer, required=args.require_standby, symbol_table=table.stdout,
            direct_outer=direct_outer,
        )
        recovery = wifi_recovery_stack_budget(
            result.stdout, table.stdout, required=args.require_station_recovery
        )
        clock_refresh = clock_refresh_stack_budget(
            result.stdout, table.stdout, required=args.require_clock_refresh
        )
        map_https = map_https_stack_budget(result.stdout, table.stdout) if args.require_control_map else {}
    except subprocess.CalledProcessError as error:
        print(error.stderr.strip() or str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError) as error:
        print(error, file=sys.stderr)
        return 1
    service = [frame for name, frame in frames.items() if name.startswith(SERVICE_PREFIXES)]
    print(f"Checked {len(service)} service poll frames. Largest is {max(service)} bytes (limit {MAX_FRAME}).")
    print(f"Wi-Fi watch poll chain is {watch_chain_size(frames)} bytes (limit {MAX_WATCH_CHAIN}).")
    if recovery is not None:
        print(f"Linked XIAO Wi-Fi recovery poll chain is {recovery} bytes (limit {MAX_WATCH_CHAIN}).")
    if clock_refresh is not None:
        print(f"Linked clock refresh poll chain is {clock_refresh} bytes (limit {MAX_WATCH_CHAIN}).")
    print(
        f"CPU0 reserve {reserve} bytes. Tunnel poll callers {peer_outer} bytes. DERP poll {derp_frames[DERP_POLL]} bytes. "
        f"Estimated DERP TLS {tls}, WireGuard init {init}, and rebind {rebind} bytes."
    )
    if standby:
        estimates = ", ".join(f"{phase} {size}" for phase, size in standby.items())
        print(f"Linked route estimates in bytes: {estimates}.")
    if map_https:
        estimates = ", ".join(f"{phase} {size}" for phase, size in map_https.items())
        print(f"Linked control map HTTPS estimates in bytes: {estimates}.")
    budget = max(
        tls, init, rebind, recovery or 0, clock_refresh or 0, *standby.values(), *map_https.values()
    ) + STACK_MARGIN
    if budget > reserve:
        print(f"CPU0 stack requires {budget} bytes including margin, has {reserve}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
