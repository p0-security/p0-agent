package utils

import (
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"testing"

	"p0-ssh-agent/types"
)

func cidr(t *testing.T, s string) net.Addr {
	t.Helper()
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip
	return n
}

func TestPrivateIPsKeepsOnlyPrivateAddresses(t *testing.T) {
	addrs := []net.Addr{
		cidr(t, "127.0.0.1/8"),
		cidr(t, "10.0.1.5/24"),
		cidr(t, "203.0.113.10/24"),
		cidr(t, "172.16.4.2/16"),
		cidr(t, "192.168.1.9/24"),
		cidr(t, "fe80::1/64"),
		cidr(t, "fd12:3456::7/64"),
		cidr(t, "10.0.1.5/24"),
	}

	got := privateIPs(addrs)

	want := []string{"10.0.1.5", "172.16.4.2", "192.168.1.9", "fd12:3456::7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestFQDNPrefersHostnameF(t *testing.T) {
	got := fqdn("web-01", func() (string, error) { return "web-01.corp.example.com\n", nil }, nil)

	if got != "web-01.corp.example.com" {
		t.Fatalf("got %q", got)
	}
}

func TestFQDNFallsBackToDNS(t *testing.T) {
	got := fqdn("web-01",
		func() (string, error) { return "", errors.New("hostname: not found") },
		func(host string) (string, error) { return host + ".corp.example.com.", nil },
	)

	if got != "web-01.corp.example.com" {
		t.Fatalf("got %q", got)
	}
}

func TestFQDNIsEmptyWhenUnknown(t *testing.T) {
	got := fqdn("web-01",
		func() (string, error) { return "web-01\n", nil },
		func(string) (string, error) { return "", errors.New("no such host") },
	)

	if got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestRegistrationRequestCarriesFQDNAndPrivateIPs(t *testing.T) {
	b, err := json.Marshal(types.RegistrationRequest{
		Hostname:   "web-01",
		FQDN:       "web-01.corp.example.com",
		PublicIP:   "203.0.113.10",
		PrivateIPs: []string{"10.0.1.5"},
	})
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got["fqdn"] != "web-01.corp.example.com" {
		t.Fatalf("fqdn: %v", got["fqdn"])
	}
	if !reflect.DeepEqual(got["privateIps"], []any{"10.0.1.5"}) {
		t.Fatalf("privateIps: %v", got["privateIps"])
	}
}
