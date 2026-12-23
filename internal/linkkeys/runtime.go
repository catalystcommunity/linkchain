package linkkeys

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Runtime is the private RP connection file (LINKCHAIN_LINKKEYS_RUNTIME):
//
//	{"rp_domain": "example.local", "tcp_address": "rp.example.local:4987",
//	 "fingerprints": ["<64 hex>"], "api_key": "<secret>"}
//
// fingerprints are the fp= values of the DNS record _linkkeys.<rp_domain>:
// the SHA-256 fingerprints of the signing keys of the RP domain. The RP
// server proves one of these keys in the channel binding of each
// connection. They are not a pin of the TLS certificate, which is a
// throwaway.
type Runtime struct {
	RPDomain     string   `json:"rp_domain"`
	TCPAddress   string   `json:"tcp_address"`
	Fingerprints []string `json:"fingerprints"`
	APIKey       string   `json:"api_key"`
}

// LoadRuntime reads and checks a runtime file. Errors never contain the key.
func LoadRuntime(path string) (Runtime, error) {
	var r Runtime
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("linkkeys runtime %s: invalid JSON", path)
	}
	r.RPDomain = strings.ToLower(strings.TrimSpace(r.RPDomain))
	if !strings.Contains(r.TCPAddress, ":") {
		r.TCPAddress += ":4987"
	}
	switch {
	case !ValidDomain(r.RPDomain, false):
		return r, errors.New("linkkeys runtime: rp_domain is not a DNS name")
	case r.TCPAddress == ":4987":
		return r, errors.New("linkkeys runtime: tcp_address is required")
	case len(r.Fingerprints) == 0:
		return r, errors.New("linkkeys runtime: fingerprints (the fp= values of the _linkkeys DNS record of rp_domain) are required")
	case r.APIKey == "":
		return r, errors.New("linkkeys runtime: api_key is required")
	}
	for _, f := range r.Fingerprints {
		// A fp= value is lowercase hex SHA-256 (regularrp.Fingerprint).
		if _, err := hex.DecodeString(f); err != nil || len(f) != 64 {
			return r, errors.New("linkkeys runtime: a fingerprint is not a fp= value of 64 hex characters")
		}
	}
	return r, nil
}

// Transport returns the SDK transport for the runtime: TLS 1.3 with a
// throwaway certificate, then the Handshake/bind channel binding, in which
// the RP server must prove rp_domain (Domain) with a key whose fingerprint
// is in the fp= set (Fingerprints).
func (r Runtime) Transport() (*regularrp.PinnedRpcTransport, error) {
	return regularrp.NewPinnedRpcTransport(regularrp.PinnedRpcTransportOptions{
		TCPAddress:   r.TCPAddress,
		Fingerprints: r.Fingerprints,
		Domain:       r.RPDomain,
		APIKey:       r.APIKey,
	})
}

// Client returns a login client for the runtime: the SDK Rp client over
// Transport, with the RP domain as the assertion audience.
func (r Runtime) Client() (*Client, error) {
	t, err := r.Transport()
	if err != nil {
		return nil, fmt.Errorf("linkkeys runtime: %w", err)
	}
	return &Client{RP: api.NewRpClient(t), RPDomain: r.RPDomain}, nil
}
