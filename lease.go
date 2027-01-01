package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Lease is an IPv4 lease with a normalized MAC and a DNS-safe label ("" if the client sent no usable hostname).
type Lease struct {
	IP, MAC, Label string
}

func newLease(ip, mac, hostname string) (Lease, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return Lease{}, false
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return Lease{}, false
	}
	return Lease{IP: addr.String(), MAC: hw.String(), Label: cleanLabel(hostname)}, true
}

// cleanLabel turns a hostname into one DNS label. Clients choose their own hostnames, so this is untrusted input.
func cleanLabel(hostname string) string {
	host, _, _ := strings.Cut(strings.ToLower(hostname), ".")
	var b strings.Builder
	for _, r := range host {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			b.WriteRune(r)
		} else if r == '_' || r == ' ' {
			b.WriteByte('-')
		}
	}
	s := b.String()
	if len(s) > 56 { // leaves room for the "-aabbcc" suffix within 63
		s = s[:56]
	}
	s = strings.Trim(s, "-")
	switch s {
	case "localhost", "wpad", "isatap": // names that can redirect other machines
		return ""
	}
	return s
}

// fetchLeases returns Kea's active leases, one per MAC (the most recent).
func fetchLeases(cfg Config, now time.Time) ([]Lease, error) {
	raw, err := keaCommand(cfg, "lease4-get-all")
	if err != nil {
		return nil, fmt.Errorf("kea: %w", err)
	}
	if raw = bytes.TrimSpace(raw); len(raw) > 0 && raw[0] == '[' { // HTTP answers are wrapped in a list
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("kea: %w", err)
		}
		if len(list) != 1 {
			return nil, fmt.Errorf("kea: expected 1 answer, got %d", len(list))
		}
		raw = list[0]
	}
	var resp struct {
		Result    *int   `json:"result"`
		Text      string `json:"text"`
		Arguments struct {
			Leases []struct {
				IP       string `json:"ip-address"`
				MAC      string `json:"hw-address"`
				Hostname string `json:"hostname"`
				CLTT     int64  `json:"cltt"`
				Valid    int64  `json:"valid-lft"`
				State    int    `json:"state"`
			} `json:"leases"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("kea: %w", err)
	}
	if resp.Result == nil || *resp.Result != 0 && *resp.Result != 3 { // 3 = no leases
		return nil, fmt.Errorf("kea lease4-get-all failed: %s", resp.Text)
	}
	newest := map[string]int64{}
	byMAC := map[string]Lease{}
	var order []string
	for _, k := range resp.Arguments.Leases {
		const infinite = 0xffffffff
		if k.State != 0 || k.Valid != infinite && k.CLTT+k.Valid <= now.Unix() {
			continue
		}
		l, ok := newLease(k.IP, k.MAC, k.Hostname)
		if !ok {
			continue
		}
		prev, seen := newest[l.MAC]
		if !seen {
			order = append(order, l.MAC)
		}
		if !seen || k.CLTT > prev {
			newest[l.MAC], byMAC[l.MAC] = k.CLTT, l
		}
	}
	out := make([]Lease, 0, len(order))
	for _, mac := range order {
		out = append(out, byMAC[mac])
	}
	return out, nil
}

func keaCommand(cfg Config, command string) ([]byte, error) {
	if cfg.KeaURL == "" {
		return nil, errors.New("kea_url is required for sync")
	}
	body, err := json.Marshal(map[string]any{"command": command, "service": []string{"dhcp4"}})
	if err != nil {
		return nil, err
	}
	if path, ok := strings.CutPrefix(cfg.KeaURL, "unix://"); ok {
		conn, err := net.DialTimeout("unix", path, 5*time.Second)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := conn.Write(body); err != nil {
			return nil, err
		}
		var raw json.RawMessage
		err = json.NewDecoder(conn).Decode(&raw)
		return raw, err
	}
	req, err := http.NewRequest(http.MethodPost, cfg.KeaURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.KeaUsername != "" {
		req.SetBasicAuth(cfg.KeaUsername, cfg.KeaPassword)
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return io.ReadAll(resp.Body)
}
