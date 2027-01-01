package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLive runs against a disposable AdGuard Home (it deletes every client and rewrite):
//
//	KA_TEST_ADGUARD=http://127.0.0.1:3000 KA_TEST_USER=admin KA_TEST_PASS=... go test ./...
func TestLive(t *testing.T) {
	url := os.Getenv("KA_TEST_ADGUARD")
	if url == "" {
		t.Skip("KA_TEST_ADGUARD not set")
	}
	kea := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, kea) }))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(path, fmt.Appendf(nil, `{"adguard_url":%q,"adguard_username":%q,"adguard_password":%q,"domain":"lan","kea_url":%q}`,
		url, os.Getenv("KA_TEST_USER"), os.Getenv("KA_TEST_PASS"), srv.URL), 0o600)
	api := newAdGuard(Config{AdGuardURL: url, AdGuardUsername: os.Getenv("KA_TEST_USER"), AdGuardPassword: os.Getenv("KA_TEST_PASS")})

	event := func(name string, env map[string]string) {
		t.Helper()
		if err := run(path, name, func(k string) string { return env[k] }); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	commit := func(ip, mac, host string) {
		t.Helper()
		event("leases4_committed", map[string]string{"LEASES4_SIZE": "1", "LEASES4_AT0_ADDRESS": ip, "LEASES4_AT0_HWADDR": mac, "LEASES4_AT0_HOSTNAME": host})
	}
	gone := func(name, ip, mac string) {
		t.Helper()
		event(name, map[string]string{"LEASE4_ADDRESS": ip, "LEASE4_HWADDR": mac})
	}
	check := func(step string, want ...string) {
		t.Helper()
		cs, err := api.clients()
		if err != nil {
			t.Fatal(err)
		}
		rs, err := api.rewrites()
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, c := range cs {
			got = append(got, c.Name+" = "+strings.Join(c.IDs, ","))
		}
		for _, r := range rs {
			got = append(got, r.Domain+" > "+r.Answer)
			if r.Enabled != nil && !*r.Enabled {
				t.Errorf("%s: rewrite %s is disabled", step, r.Domain)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("%s:\n got %q\nwant %q", step, got, want)
		}
	}

	cs, _ := api.clients()
	for _, c := range cs {
		api.deleteClient(c.Name)
	}
	rs, _ := api.rewrites()
	for _, r := range rs {
		api.deleteRewrite(r)
	}

	const a, b, c = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:0c"
	commit("10.0.0.10", a, "Laptop.lan.")
	check("add", "laptop ["+a+"] = 10.0.0.10", "laptop.lan > 10.0.0.10")
	commit("10.0.0.10", a, "laptop")
	commit("10.0.0.10", a, "")
	check("renew", "laptop ["+a+"] = 10.0.0.10", "laptop.lan > 10.0.0.10")

	// Settings survive an address change, and the late expiry of the old address is ignored.
	cs, _ = api.clients()
	cs[0].raw["use_global_settings"] = []byte("false")
	cs[0].raw["safebrowsing_enabled"] = []byte("true")
	if err := api.updateClient(cs[0].Name, cs[0]); err != nil {
		t.Fatal(err)
	}
	commit("10.0.0.11", a, "laptop")
	gone("lease4_expire", "10.0.0.10", a)
	check("move", "laptop ["+a+"] = 10.0.0.11", "laptop.lan > 10.0.0.11")
	cs, _ = api.clients()
	if string(cs[0].raw["safebrowsing_enabled"]) != "true" || string(cs[0].raw["use_global_settings"]) != "false" {
		t.Fatalf("settings lost: %s", cs[0].raw)
	}

	commit("10.0.0.12", b, "laptop")
	check("duplicate hostname", "laptop ["+a+"] = 10.0.0.11", "laptop.lan > 10.0.0.11",
		"laptop-00000b ["+b+"] = 10.0.0.12", "laptop-00000b.lan > 10.0.0.12")
	commit("10.0.0.11", c, "")
	check("address reused", "laptop ["+a+"] = "+a, "device-00000c ["+c+"] = 10.0.0.11", "device-00000c.lan > 10.0.0.11",
		"laptop-00000b ["+b+"] = 10.0.0.12", "laptop-00000b.lan > 10.0.0.12")
	gone("lease4_release", "10.0.0.12", b)
	gone("lease4_expire", "10.0.0.11", c)
	check("release, expire", "laptop ["+a+"] = "+a)

	// Entries this program did not create are left alone.
	api.addClient(&Client{Name: "nas", IDs: []string{"10.0.0.50"}})
	api.addRewrite(Rewrite{Domain: "nas.lan", Answer: "10.0.0.50"})
	api.addRewrite(Rewrite{Domain: "router.lan", Answer: "10.0.0.1"})
	commit("10.0.0.50", b, "nas")
	commit("10.0.0.13", c, "router")
	manual := []string{"nas = 10.0.0.50", "nas.lan > 10.0.0.50", "router.lan > 10.0.0.1"}
	check("manual entries", append([]string{"laptop [" + a + "] = " + a, "router-00000c [" + c + "] = 10.0.0.13", "router-00000c.lan > 10.0.0.13"}, manual...)...)

	now := time.Now().Unix()
	kea = fmt.Sprintf(`[{"result":0,"arguments":{"leases":[
	 {"ip-address":"10.0.0.20","hw-address":"%s","hostname":"laptop","cltt":%d,"valid-lft":3600,"state":0},
	 {"ip-address":"10.0.0.19","hw-address":"%s","hostname":"laptop","cltt":%d,"valid-lft":3600,"state":0},
	 {"ip-address":"10.0.0.13","hw-address":"%s","hostname":"router","cltt":%d,"valid-lft":60,"state":0}]}}]`, a, now, a, now-100, c, now-100)
	synced := append([]string{"laptop [" + a + "] = 10.0.0.20", "laptop.lan > 10.0.0.20"}, manual...)
	event("sync", nil)
	check("sync", synced...)
	event("sync", nil)
	check("sync again", synced...)

	kea = `[{"result":1,"text":"boom"}]`
	if err := run(path, "sync", os.Getenv); err == nil {
		t.Fatal("sync must fail when Kea does")
	}
	check("kea error deletes nothing", synced...)
	kea = `[{"result":3,"text":"0 leases"}]`
	event("sync", nil)
	check("no leases", manual...)
}

func TestCleanLabel(t *testing.T) {
	for in, want := range map[string]string{
		"Bobs-iPhone.lan.": "bobs-iphone", "my_pc": "my-pc", "*": "", "wpad": "", "-x-": "x", "caf\u00e9": "caf", "": "",
		strings.Repeat("a", 80): strings.Repeat("a", 56),
	} {
		if got := cleanLabel(in); got != want {
			t.Errorf("cleanLabel(%q) = %q, want %q", in, got, want)
		}
	}
}
