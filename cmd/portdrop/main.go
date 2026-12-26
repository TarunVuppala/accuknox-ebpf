// portdrop drops TCP packets sent to one port (problem 1).
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -tags linux portdrop ../../bpf/portdrop.bpf.c -- -O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu

func main() {
	log.SetFlags(0)
	name := flag.String("iface", "lo", "network interface")
	port := flag.Uint("port", 4040, "TCP port to block")
	flag.Parse()

	iface, err := net.InterfaceByName(*name)
	if err != nil {
		log.Fatalf("interface %s: %v", *name, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}
	var objs portdropObjects
	if err := loadPortdropObjects(&objs, nil); err != nil {
		log.Fatalf("load (are you root?): %v", err)
	}
	defer objs.Close()

	// The port goes in before the program is attached, so there is no moment with a wrong port.
	if err := setPort(&objs, *port); err != nil {
		log.Fatal(err)
	}
	xdp, err := link.AttachXDP(link.XDPOptions{Program: objs.DropPort, Interface: iface.Index})
	if err != nil {
		log.Fatalf("attach to %s: %v", *name, err)
	}
	defer xdp.Close()
	log.Printf("dropping TCP packets to port %d on %s. Type another port to change it, Ctrl+C to stop.", *port, *name)

	typed := make(chan string)
	go func() {
		for in := bufio.NewScanner(os.Stdin); in.Scan(); {
			typed <- strings.TrimSpace(in.Text())
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	var last uint64
	for {
		select {
		case <-stop:
			log.Print("stopped, the port is open again")
			return
		case line := <-typed:
			n, err := strconv.ParseUint(line, 10, 16)
			if err == nil {
				err = setPort(&objs, uint(n))
			}
			if err != nil {
				log.Printf("%q is not a port", line)
				continue
			}
			log.Printf("now dropping port %d", n)
		case <-tick.C:
			if n, err := count(&objs); err == nil && n != last {
				log.Printf("dropped %d packets", n)
				last = n
			}
		}
	}
}

func setPort(objs *portdropObjects, port uint) error {
	if port == 0 || port > 65535 {
		return fmt.Errorf("port must be 1 to 65535, not %d", port)
	}
	return objs.BlockedPort.Put(uint32(0), uint16(port))
}

func count(objs *portdropObjects) (sum uint64, err error) {
	var perCPU []uint64
	err = objs.Dropped.Lookup(uint32(0), &perCPU)
	for _, n := range perCPU {
		sum += n
	}
	return sum, err
}
