package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Rewrite struct {
	Domain  string `json:"domain"`
	Answer  string `json:"answer"`
	Enabled *bool  `json:"enabled,omitempty"` // newer AdGuard versions only
}

// Client is a persistent client. raw keeps the fields this program doesn't know, so updates preserve them.
type Client struct {
	Name string
	IDs  []string
	raw  map[string]json.RawMessage
}

func (c *Client) UnmarshalJSON(b []byte) error {
	var known struct {
		Name string   `json:"name"`
		IDs  []string `json:"ids"`
	}
	if err := json.Unmarshal(b, &known); err != nil {
		return err
	}
	c.Name, c.IDs = known.Name, known.IDs
	return json.Unmarshal(b, &c.raw)
}

func (c Client) MarshalJSON() ([]byte, error) {
	out := map[string]any{}
	for k, v := range c.raw {
		out[k] = v
	}
	out["name"], out["ids"] = c.Name, c.IDs
	return json.Marshal(out)
}

type AdGuard struct {
	base, user, pass string
	http             http.Client
}

func newAdGuard(cfg Config) *AdGuard {
	return &AdGuard{cfg.AdGuardURL, cfg.AdGuardUsername, cfg.AdGuardPassword, http.Client{Timeout: 10 * time.Second}}
}

func (a *AdGuard) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+"/control/"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.SetBasicAuth(a.user, a.pass)
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("adguard %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("adguard %s: %w", path, err)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("adguard %s: HTTP %d: %.200s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("adguard %s: %w", path, err)
	}
	return nil
}

func (a *AdGuard) clients() ([]*Client, error) {
	var resp struct {
		Clients []*Client `json:"clients"`
	}
	err := a.do(http.MethodGet, "clients", nil, &resp)
	return resp.Clients, err
}

func (a *AdGuard) rewrites() (rws []Rewrite, err error) {
	err = a.do(http.MethodGet, "rewrite/list", nil, &rws)
	return rws, err
}

func (a *AdGuard) addClient(c *Client) error { return a.do(http.MethodPost, "clients/add", c, nil) }
func (a *AdGuard) deleteClient(name string) error {
	return a.do(http.MethodPost, "clients/delete", map[string]string{"name": name}, nil)
}
func (a *AdGuard) updateClient(name string, c *Client) error {
	return a.do(http.MethodPost, "clients/update", map[string]any{"name": name, "data": c}, nil)
}
func (a *AdGuard) addRewrite(r Rewrite) error { return a.do(http.MethodPost, "rewrite/add", r, nil) }
func (a *AdGuard) deleteRewrite(r Rewrite) error {
	return a.do(http.MethodPost, "rewrite/delete", r, nil)
}
