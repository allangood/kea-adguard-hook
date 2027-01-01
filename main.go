// Command kea-adguard mirrors Kea DHCPv4 leases into AdGuard Home as persistent
// clients and DNS rewrites.
//
//	kea-adguard <hook-name>   handle one event from Kea's run_script hook
//	kea-adguard sync          make AdGuard match Kea's current leases
//
// Clients it manages are named "label [mac]" and own the rewrite label.domain -> IP.
// That name is the only state kept. Clients and rewrites without it are never changed.
package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"syscall"
	"time"
)

const (
	// Fixed, because Kea passes its scripts only the hook name and an empty environment.
	configPath = "/etc/kea/adguard-hook.conf"
	maxRuntime = 60 * time.Second
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("kea-adguard: ")
	if len(os.Args) != 2 {
		log.Fatal("usage: kea-adguard <hook-name|sync>")
	}
	// Covers waiting for the lock too, so processes can't pile up if AdGuard hangs.
	time.AfterFunc(maxRuntime, func() { log.Fatalf("gave up after %s", maxRuntime) })
	if err := run(configPath, os.Args[1], os.Getenv); err != nil {
		log.Fatal(err)
	}
}

func run(cfgPath, event string, getenv func(string) string) error {
	var committed, removed []Lease
	switch event {
	case "sync":
	case "leases4_committed":
		committed = envLeases(getenv, "LEASES4")
		removed = envLeases(getenv, "DELETED_LEASES4")
	case "lease4_release", "lease4_expire", "lease4_decline":
		if l, ok := envLease(getenv, "LEASE4"); ok {
			removed = []Lease{l}
		}
	default:
		return nil // other hook points need no action
	}
	if event != "sync" && len(committed)+len(removed) == 0 {
		return nil
	}

	// Kea runs hooks concurrently. Locking the config file itself needs no extra
	// writable path and works across users.
	f, err := os.Open(cfgPath)
	if err != nil {
		return err
	}
	defer f.Close()
	cfg, err := readConfig(f)
	if err != nil {
		return fmt.Errorf("config %s: %w", cfgPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock %s: %w", cfgPath, err)
	}

	var leases []Lease
	if event == "sync" {
		// Any failure here must stop the run: an empty list would delete everything.
		if leases, err = fetchLeases(cfg, time.Now()); err != nil {
			return err
		}
	}
	m, err := newMirror(cfg)
	if err != nil {
		return err
	}
	if event == "sync" {
		return m.sync(leases)
	}
	var errs []error
	// Updates first: a client that changed address keeps its AdGuard settings.
	for _, l := range committed {
		errs = append(errs, m.upsert(l))
	}
	for _, l := range removed {
		errs = append(errs, m.release(l))
	}
	return errors.Join(errs...)
}

func envLeases(getenv func(string) string, prefix string) []Lease {
	n, _ := strconv.Atoi(getenv(prefix + "_SIZE"))
	var out []Lease
	for i := range n {
		if l, ok := envLease(getenv, fmt.Sprintf("%s_AT%d", prefix, i)); ok {
			out = append(out, l)
		}
	}
	return out
}

func envLease(getenv func(string) string, prefix string) (Lease, bool) {
	return newLease(getenv(prefix+"_ADDRESS"), getenv(prefix+"_HWADDR"), getenv(prefix+"_HOSTNAME"))
}
