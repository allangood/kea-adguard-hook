package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Mirror applies leases to AdGuard, working on a snapshot it keeps up to date.
type Mirror struct {
	api      *AdGuard
	domain   string
	clients  []*Client
	rewrites []Rewrite
}

func newMirror(cfg Config) (*Mirror, error) {
	m := &Mirror{api: newAdGuard(cfg), domain: cfg.Domain}
	var err error
	if m.clients, err = m.api.clients(); err != nil {
		return nil, err
	}
	m.rewrites, err = m.api.rewrites()
	return m, err
}

var managedName = regexp.MustCompile(`^([a-z0-9-]+) \[([0-9a-f]{2}(?::[0-9a-f]{2})+)\]$`)

// owned splits a managed client's name. ok is false for clients this program didn't create.
func owned(c *Client) (label, mac string, ok bool) {
	p := managedName.FindStringSubmatch(c.Name)
	if p == nil {
		return "", "", false
	}
	return p[1], p[2], true
}

func isIPv4(id string) bool {
	a, err := netip.ParseAddr(id)
	return err == nil && a.Is4()
}

// ipOf returns a client's IPv4 address, or "" if it has none.
func ipOf(c *Client) string {
	if i := slices.IndexFunc(c.IDs, isIPv4); i >= 0 {
		return c.IDs[i]
	}
	return ""
}

func (m *Mirror) byMAC(mac string) *Client {
	for _, c := range m.clients {
		if _, cm, ok := owned(c); ok && cm == mac {
			return c
		}
	}
	return nil
}

func (m *Mirror) fqdn(label string) string { return label + "." + m.domain }

func (m *Mirror) findRewrite(label, ip string) int {
	return slices.IndexFunc(m.rewrites, func(r Rewrite) bool {
		return strings.EqualFold(r.Domain, m.fqdn(label)) && r.Answer == ip
	})
}

// labelFree reports whether no other managed client or existing rewrite uses label.
func (m *Mirror) labelFree(label string) bool {
	for _, c := range m.clients {
		if l, _, ok := owned(c); ok && l == label {
			return false
		}
	}
	return !slices.ContainsFunc(m.rewrites, func(r Rewrite) bool { return strings.EqualFold(r.Domain, m.fqdn(label)) })
}

// pickLabel chooses the DNS label for a lease; current is the one the client already has, or "".
func (m *Mirror) pickLabel(l Lease, current string) (string, error) {
	hex := strings.ReplaceAll(l.MAC, ":", "")
	suffix := "-" + hex[len(hex)-6:]
	want := []string{l.Label, l.Label + suffix}
	if l.Label == "" {
		if current != "" {
			return current, nil // a renewal without a hostname doesn't rename the client
		}
		want = []string{"device" + suffix}
	}
	if slices.Contains(want, current) {
		return current, nil
	}
	for _, w := range want {
		if m.labelFree(w) {
			return w, nil
		}
	}
	return "", fmt.Errorf("%s (%s): no free name for %q", l.IP, l.MAC, l.Label)
}

// upsert creates or updates the client and rewrite for a lease.
func (m *Mirror) upsert(l Lease) error {
	old := m.byMAC(l.MAC)
	for _, c := range slices.Clone(m.clients) {
		if c == old || !slices.Contains(c.IDs, l.IP) {
			continue
		}
		if _, mac, ok := owned(c); !ok {
			log.Printf("skip %s (%s): client %q was not created by this program", l.IP, l.MAC, c.Name)
			return nil
		} else if err := m.park(c, mac); err != nil {
			return err
		}
	}
	current, oldIP := "", ""
	if old != nil {
		current, _, _ = owned(old)
		oldIP = ipOf(old)
	} else if l.Label != "" && m.findRewrite(l.Label, l.IP) >= 0 {
		log.Printf("skip %s (%s): rewrite %s was not created by this program", l.IP, l.MAC, m.fqdn(l.Label))
		return nil
	}
	label, err := m.pickLabel(l, current)
	if err != nil {
		return err
	}
	name := label + " [" + l.MAC + "]"
	switch {
	case old == nil:
		t := json.RawMessage("true")
		c := &Client{Name: name, IDs: []string{l.IP}, raw: map[string]json.RawMessage{
			"use_global_settings": t, "use_global_blocked_services": t,
		}}
		if err := m.api.addClient(c); err != nil {
			return err
		}
		m.clients = append(m.clients, c)
		log.Printf("added client %q %s", name, l.IP)
	case old.Name != name || oldIP != l.IP:
		if err := m.dropRewrite(current, oldIP); err != nil {
			return err
		}
		// Keep identifiers the user added, such as an IPv6 address.
		ids := slices.DeleteFunc(slices.Clone(old.IDs), func(id string) bool { return isIPv4(id) || id == l.MAC })
		if err := m.update(old, name, append(ids, l.IP)); err != nil {
			return err
		}
	}
	if m.findRewrite(label, l.IP) >= 0 {
		return nil
	}
	r := Rewrite{Domain: m.fqdn(label), Answer: l.IP}
	on := true
	if slices.ContainsFunc(m.rewrites, func(r Rewrite) bool { return r.Enabled != nil }) {
		r.Enabled = &on
	}
	if err := m.api.addRewrite(r); err != nil {
		return err
	}
	m.rewrites = append(m.rewrites, r)
	log.Printf("added rewrite %s -> %s", r.Domain, r.Answer)
	return nil
}

// release removes a lease's client and rewrite, unless the client has moved to another address.
func (m *Mirror) release(l Lease) error {
	c := m.byMAC(l.MAC)
	if c == nil || ipOf(c) != l.IP {
		return nil
	}
	return m.remove(c)
}

// remove deletes the rewrite first: if the client delete then fails, sync can still find and retry it.
func (m *Mirror) remove(c *Client) error {
	label, _, _ := owned(c)
	if err := m.dropRewrite(label, ipOf(c)); err != nil {
		return err
	}
	if err := m.api.deleteClient(c.Name); err != nil {
		return err
	}
	m.clients = slices.DeleteFunc(m.clients, func(x *Client) bool { return x == c })
	log.Printf("deleted client %q", c.Name)
	return nil
}

// park takes the address away from a client whose address now belongs to another device.
// It keeps the client, and so its settings, identified by MAC until it gets a lease or sync removes it.
func (m *Mirror) park(c *Client, mac string) error {
	label, _, _ := owned(c)
	if err := m.dropRewrite(label, ipOf(c)); err != nil {
		return err
	}
	ids := slices.DeleteFunc(slices.Clone(c.IDs), func(id string) bool { return isIPv4(id) || id == mac })
	return m.update(c, c.Name, append(ids, mac))
}

func (m *Mirror) update(c *Client, name string, ids []string) error {
	upd := *c
	upd.Name, upd.IDs = name, ids
	if err := m.api.updateClient(c.Name, &upd); err != nil {
		return err
	}
	log.Printf("updated client %q -> %q %v", c.Name, name, ids)
	*c = upd
	return nil
}

func (m *Mirror) dropRewrite(label, ip string) error {
	i := m.findRewrite(label, ip)
	if i < 0 {
		return nil
	}
	r := m.rewrites[i]
	if err := m.api.deleteRewrite(r); err != nil {
		return err
	}
	m.rewrites = slices.Delete(m.rewrites, i, i+1)
	log.Printf("deleted rewrite %s -> %s", r.Domain, r.Answer)
	return nil
}

// sync makes the managed clients match leases exactly.
func (m *Mirror) sync(leases []Lease) error {
	active := map[string]bool{}
	for _, l := range leases {
		active[l.MAC] = true
	}
	var errs []error
	for _, c := range slices.Clone(m.clients) {
		if _, mac, ok := owned(c); ok && !active[mac] {
			errs = append(errs, m.remove(c))
		}
	}
	for _, l := range leases {
		errs = append(errs, m.upsert(l))
	}
	return errors.Join(errs...)
}
