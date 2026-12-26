package main

import (
	"encoding/binary"
	"os"
	"testing"

	"github.com/cilium/ebpf/rlimit"
)

const (
	pass = 2 // XDP_PASS
	drop = 1 // XDP_DROP
)

// packet builds an Ethernet frame with an IPv4 or IPv6 header and a TCP or UDP port.
func packet(v6 bool, proto byte, port uint16, options, fragment int) []byte {
	eth := make([]byte, 14)
	var ip []byte
	if v6 {
		binary.BigEndian.PutUint16(eth[12:], 0x86DD)
		ip = make([]byte, 40)
		ip[0], ip[6] = 0x60, proto
	} else {
		binary.BigEndian.PutUint16(eth[12:], 0x0800)
		ip = make([]byte, 20+options)
		ip[0], ip[9] = 0x40|byte(len(ip)/4), proto
		binary.BigEndian.PutUint16(ip[6:], uint16(fragment))
	}
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[2:], port)
	return append(append(eth, ip...), l4...)
}

// The kernel runs the real program on made-up packets (BPF_PROG_TEST_RUN); nothing is attached.
func TestDropPort(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	var objs portdropObjects
	if err := loadPortdropObjects(&objs, nil); err != nil {
		t.Fatal(err)
	}
	defer objs.Close()

	run := func(name string, blocked uint, in []byte, want uint32) {
		t.Helper()
		if err := setPort(&objs, blocked); err != nil {
			t.Fatal(err)
		}
		if got, _, err := objs.DropPort.Test(in); err != nil || got != want {
			t.Errorf("%s: got %d (%v), want %d", name, got, err, want)
		}
	}
	const tcp, udp = 6, 17
	run("tcp to the port", 4040, packet(false, tcp, 4040, 0, 0), drop)
	run("tcp to another port", 4040, packet(false, tcp, 4041, 0, 0), pass)
	run("udp to the same port", 4040, packet(false, udp, 4040, 0, 0), pass)
	run("ip header with options", 4040, packet(false, tcp, 4040, 8, 0), drop)
	run("later fragment has no tcp header", 4040, packet(false, tcp, 4040, 0, 100), pass)
	run("ipv6", 4040, packet(true, tcp, 4040, 0, 0), drop)
	run("ipv6 other port", 4040, packet(true, tcp, 80, 0, 0), pass)
	run("cut off packet", 4040, packet(false, tcp, 4040, 0, 0)[:40], pass)
	run("port changed: old one is free", 5050, packet(false, tcp, 4040, 0, 0), pass)
	run("port changed: new one is blocked", 5050, packet(false, tcp, 5050, 0, 0), drop)

	if n, err := count(&objs); err != nil || n != 4 {
		t.Errorf("counted %d drops (%v), want 4", n, err)
	}
	if setPort(&objs, 0) == nil || setPort(&objs, 70000) == nil {
		t.Error("a port outside 1 to 65535 was accepted")
	}
}
