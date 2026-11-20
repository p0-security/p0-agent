package utils

import (
	"net"
	"os"
	"os/exec"
	"strings"

	"github.com/sirupsen/logrus"
)

// GetFQDN returns the node's fully qualified domain name, or "" when the node
// has none.
func GetFQDN(logger *logrus.Logger) string {
	hostname, err := os.Hostname()
	if err != nil {
		logger.WithError(err).Warn("Failed to get hostname, no FQDN available")
		return ""
	}
	name := fqdn(hostname,
		func() (string, error) {
			out, err := exec.Command("hostname", "-f").Output()
			return string(out), err
		},
		net.LookupCNAME,
	)
	logger.WithField("fqdn", name).Info("🏷️ FQDN discovered")
	return name
}

// fqdn tries `hostname -f`, then DNS. A name without a dot is not an FQDN.
func fqdn(hostname string, hostnameF func() (string, error), lookupCNAME func(string) (string, error)) string {
	if out, err := hostnameF(); err == nil {
		if name := strings.TrimSuffix(strings.TrimSpace(out), "."); strings.Contains(name, ".") {
			return name
		}
	}
	if lookupCNAME != nil {
		if out, err := lookupCNAME(hostname); err == nil {
			if name := strings.TrimSuffix(strings.TrimSpace(out), "."); strings.Contains(name, ".") {
				return name
			}
		}
	}
	return ""
}

// GetPrivateIPs returns the node's private interface addresses.
func GetPrivateIPs(logger *logrus.Logger) []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		logger.WithError(err).Warn("Failed to list interface addresses, no private IPs available")
		return nil
	}
	ips := privateIPs(addrs)
	logger.WithField("privateIPs", ips).Info("🏠 Private IPs discovered")
	return ips
}

// privateIPs keeps the RFC 1918 and unique local addresses, without
// duplicates, in interface order.
func privateIPs(addrs []net.Addr) []string {
	seen := map[string]bool{}
	var ips []string
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || !ipNet.IP.IsPrivate() {
			continue
		}
		ip := ipNet.IP.String()
		if !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	return ips
}
