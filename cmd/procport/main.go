// procport lets a process with a given name use one TCP port only (problem 2).
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -tags linux -type config procport ../../bpf/procport.bpf.c -- -O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu

func main() {
	log.SetFlags(0)
	name := flag.String("name", "myprocess", "process name (at most 15 letters)")
	port := flag.Uint("port", 4040, "the only TCP port it may use")
	cgroup := flag.String("cgroup", "/sys/fs/cgroup", "cgroup to watch; the root one covers every process")
	flag.Parse()
	if len(*name) == 0 || len(*name) > 15 {
		log.Fatal("the name must have 1 to 15 letters: the kernel keeps no more")
	}
	if *port == 0 || *port > 65535 {
		log.Fatal("the port must be 1 to 65535")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}
	var objs procportObjects
	if err := loadProcportObjects(&objs, nil); err != nil {
		log.Fatalf("load (are you root?): %v", err)
	}
	defer objs.Close()

	cfg := procportConfig{Port: uint16(*port)}
	for i, c := range []byte(*name) {
		cfg.Comm[i] = int8(c)
	}
	if err := objs.Settings.Put(uint32(0), cfg); err != nil {
		log.Fatal(err)
	}

	// The filters go first, the labels last: a labelled socket is never without its filter.
	for _, p := range []struct {
		kind ebpf.AttachType
		prog *ebpf.Program
	}{
		{ebpf.AttachCGroupInetEgress, objs.FilterOut},
		{ebpf.AttachCGroupInetIngress, objs.FilterIn},
		{ebpf.AttachCGroupInetSockCreate, objs.LabelSocket},
	} {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: *cgroup, Attach: p.kind, Program: p.prog})
		if err != nil {
			log.Fatalf("attach %v: %v", p.kind, err)
		}
		defer l.Close()
	}
	log.Printf("%q may use TCP port %d only. Other processes are not touched. Ctrl+C to stop.", *name, *port)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var last uint64
	for {
		select {
		case <-stop:
			log.Print("stopped")
			return
		case <-tick.C:
			var perCPU []uint64
			if err := objs.Dropped.Lookup(uint32(0), &perCPU); err != nil {
				continue
			}
			var sum uint64
			for _, n := range perCPU {
				sum += n
			}
			if sum != last {
				log.Printf("dropped %d packets of %q", sum, *name)
				last = sum
			}
		}
	}
}
