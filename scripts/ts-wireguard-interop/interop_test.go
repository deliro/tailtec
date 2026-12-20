package interop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"expvar"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

var (
	goIP   = netip.MustParseAddr("198.18.0.1")
	rustIP = netip.MustParseAddr("198.18.0.2")
)

type rustProcess struct {
	input  io.WriteCloser
	output *bufio.Scanner
}

func startRust(t *testing.T, path string, port uint16, public []byte) rustProcess {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, path, strconv.Itoa(int(port)), hex.EncodeToString(public))
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("Rust peer exited: %v", err)
		}
	})
	return rustProcess{input, bufio.NewScanner(output)}
}

func (r rustProcess) line(t *testing.T) string {
	t.Helper()
	if !r.output.Scan() {
		t.Fatalf("Rust peer stopped emitting messages: %v", r.output.Err())
	}
	return r.output.Text()
}

func (r rustProcess) command(t *testing.T, line string) {
	t.Helper()
	if _, err := fmt.Fprintln(r.input, line); err != nil {
		t.Fatal(err)
	}
}

func listenPort(t *testing.T, d *device.Device) uint16 {
	t.Helper()
	status, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(status, "\n") {
		if port, ok := strings.CutPrefix(line, "listen_port="); ok {
			value, err := strconv.ParseUint(port, 10, 16)
			if err == nil && value != 0 {
				return uint16(value)
			}
			break
		}
	}
	t.Fatal("wireguard-go did not report a listening UDP port")
	return 0
}

func awaitHandshakes(t *testing.T, count *expvar.Int, want int64) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for count.Value() < want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := count.Value(); got != want {
		t.Fatalf("completed hybrid handshakes = %d, want %d", got, want)
	}
}

func ping(dst, src netip.Addr, id byte) []byte {
	pkt := tuntest.Ping(dst, src)
	pkt[len(pkt)-1] = id
	icmp := pkt[20:]
	icmp[2], icmp[3] = 0, 0
	var sum uint32
	for i := 0; i < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i:]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + sum>>16
	}
	binary.BigEndian.PutUint16(icmp[2:4], ^uint16(sum))
	return pkt
}

func exchange(t *testing.T, goTun *tuntest.ChannelTUN, rust rustProcess, round byte) {
	t.Helper()
	toRust := ping(rustIP, goIP, round)
	select {
	case goTun.Outbound <- toRust:
	case <-time.After(4 * time.Second):
		t.Fatal("wireguard-go did not take the outbound IP packet")
	}
	if got, want := rust.line(t), fmt.Sprintf("data %x", toRust); got != want {
		t.Fatalf("Rust peer received %q, want %q", got, want)
	}

	toGo := ping(goIP, rustIP, round)
	rust.command(t, fmt.Sprintf("send %x", toGo))
	select {
	case got := <-goTun.Inbound:
		if !bytes.Equal(got, toGo) {
			t.Fatalf("wireguard-go received %x, want %x", got, toGo)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("wireguard-go did not receive the inbound IP packet")
	}
}

func TestHybridWireGuardInterop(t *testing.T) {
	path := os.Getenv("TAILTEC_WG_PEER")
	if path == "" {
		t.Fatal("set TAILTEC_WG_PEER to the absolute path of the Rust interop_tailscale binary")
	}
	for _, role := range []string{"rust-initiates", "go-initiates"} {
		t.Run(role, func(t *testing.T) {
			var classicalTx, classicalRx, hybridTx, hybridRx expvar.Int
			tun := tuntest.NewChannelTUN()
			d := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""),
				device.WithMetrics(device.Metrics{
					HandshakeInitiatorCompleted:       &classicalTx,
					HandshakeResponderCompleted:       &classicalRx,
					HandshakeHybridInitiatorCompleted: &hybridTx,
					HandshakeHybridResponderCompleted: &hybridRx,
				}))
			t.Cleanup(d.Close)

			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\n", key.Bytes())); err != nil {
				t.Fatal("setting the WireGuard interface key and port failed")
			}
			if err := d.Up(); err != nil {
				t.Fatal(err)
			}

			rust := startRust(t, path, listenPort(t, d), key.PublicKey().Bytes())
			var rustPort uint16
			var rustPublic string
			if n, err := fmt.Sscanf(rust.line(t), "ready %d %s", &rustPort, &rustPublic); n != 2 || err != nil || rustPort == 0 {
				t.Fatal("Rust peer did not report a UDP port and public key")
			}
			var public device.NoisePublicKey
			decoded, err := hex.DecodeString(rustPublic)
			if err != nil || len(decoded) != len(public) {
				t.Fatal("invalid Rust public key")
			}
			copy(public[:], decoded)
			config := fmt.Sprintf("public_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\nhybrid=true\n",
				public[:], rustPort, rustIP)
			if err := d.IpcSet(config); err != nil {
				t.Fatal(err)
			}
			p := d.LookupPeer(public)
			if p == nil {
				t.Fatal("wireguard-go did not install the Rust peer")
			}

			var count, other *expvar.Int
			var initiate func()
			switch role {
			case "rust-initiates":
				count, other = &hybridRx, &hybridTx
				initiate = func() { rust.command(t, "handshake") }
			case "go-initiates":
				count, other = &hybridTx, &hybridRx
				initiate = func() {
					if err := p.SendHandshakeInitiation(false); err != nil {
						t.Fatal(err)
					}
				}
			}

			initiate()
			awaitHandshakes(t, count, 1)
			first := time.Now()
			exchange(t, tun, rust, 1)
			// Both implementations enforce rekey pacing for explicit initiations.
			// Keep the device and tunnel running, then establish a second session.
			time.Sleep(time.Until(first.Add(device.RekeyTimeout + 150*time.Millisecond)))
			initiate()
			awaitHandshakes(t, count, 2)
			exchange(t, tun, rust, 2)
			if other.Value() != 0 || classicalTx.Value() != 0 || classicalRx.Value() != 0 {
				t.Fatal("completed an unexpected classical handshake or switched handshake initiator")
			}
		})
	}
}
