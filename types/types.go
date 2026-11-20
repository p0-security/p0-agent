package types

import (
	"time"
)

type ForwardedRequest struct {
	Headers map[string]interface{}   `json:"headers"`
	Method  string                   `json:"method"`
	Path    string                   `json:"path"`
	Params  map[string]interface{}   `json:"params"`
	Data    interface{}              `json:"data"`
	Options *ForwardedRequestOptions `json:"options,omitempty"`
}

type ForwardedRequestOptions struct {
	TimeoutMillis *int `json:"timeoutMillis,omitempty"`
}

type ForwardedResponse struct {
	Headers    map[string]interface{} `json:"headers"`
	Status     int                    `json:"status"`
	StatusText string                 `json:"statusText"`
	Data       interface{}            `json:"data"`
}

type Config struct {
	Version                  string   `json:"version" yaml:"version"`
	OrgID                    string   `json:"orgId" yaml:"orgId"`
	HostID                   string   `json:"hostId" yaml:"hostId"`
	Hostname                 string   `json:"hostname" yaml:"hostname"`
	KeyPath                  string   `json:"keyPath" yaml:"keyPath"`
	TunnelHost               string   `json:"tunnelHost" yaml:"tunnelHost"`
	Labels                   []string `json:"labels" yaml:"labels"`
	EnvironmentId            string   `json:"environmentId" yaml:"environmentId"`
	HeartbeatIntervalSeconds int      `json:"heartbeatIntervalSeconds" yaml:"heartbeatIntervalSeconds"`
	DryRun                   bool     `json:"dryRun" yaml:"dryRun"`
}

func (c *Config) GetClientID() string {
	return c.OrgID + ":" + c.HostID + ":ssh"
}

func (c *Config) GetHeartbeatInterval() time.Duration {
	return time.Duration(c.HeartbeatIntervalSeconds) * time.Second
}

type SetClientIDRequest struct {
	ClientID string `json:"clientId"`
}

type RegistrationRequest struct {
	Hostname             string            `json:"hostname"`
	FQDN                 string            `json:"fqdn,omitempty"`
	PublicIP             string            `json:"publicIp"`
	PrivateIPs           []string          `json:"privateIps,omitempty"`
	Fingerprint          string            `json:"fingerprint"`
	FingerprintPublicKey string            `json:"fingerprintPublicKey"`
	JWKPublicKey         map[string]string `json:"jwkPublicKey"`
	Labels               []string          `json:"labels,omitempty"`
	Timestamp            string            `json:"timestamp"`
}
