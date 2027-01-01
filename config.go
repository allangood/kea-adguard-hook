package main

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
)

type Config struct {
	AdGuardURL      string `json:"adguard_url"`
	AdGuardUsername string `json:"adguard_username"`
	AdGuardPassword string `json:"adguard_password"`
	Domain          string `json:"domain"`

	// Only used by sync: http(s)://host:port/ or unix:///path/to/socket.
	KeaURL      string `json:"kea_url"`
	KeaUsername string `json:"kea_username"`
	KeaPassword string `json:"kea_password"`
}

func readConfig(r io.Reader) (Config, error) {
	var c Config
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	c.AdGuardURL = strings.TrimRight(c.AdGuardURL, "/")
	c.Domain = strings.ToLower(strings.Trim(c.Domain, "."))
	if c.AdGuardURL == "" || c.Domain == "" {
		return c, errors.New("adguard_url and domain are required")
	}
	return c, nil
}
