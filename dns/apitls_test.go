package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func testAPICertificate(t *testing.T, expiry time.Time) (string, string, *x509.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: expiry, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.168.1.5")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: plain})), template
}

func TestPrivateLANPrefix(t *testing.T) {
	cases := []struct {
		prefix, address string
		want            bool
	}{
		{"192.168.1.5/24", "192.168.1.5", true},
		{"10.1.2.3/8", "10.1.2.3", true},
		{"172.16.0.5/12", "172.16.0.5", true},
		{"192.168.1.5/0", "192.168.1.5", false},
		{"10.1.2.3/7", "10.1.2.3", false},
		{"192.168.1.5/24", "192.168.2.5", false},
		{"8.8.8.8/24", "8.8.8.8", false},
	}
	for _, tt := range cases {
		if got := privateLANPrefix(netip.MustParsePrefix(tt.prefix), netip.MustParseAddr(tt.address)); got != tt.want {
			t.Errorf("%s %s: got %v, want %v", tt.prefix, tt.address, got, tt.want)
		}
	}
}

func TestAPITLSCertificateAndStorage(t *testing.T) {
	t.Parallel()
	a, _ := apiApp(t)
	certPEM, keyPEM, _ := testAPICertificate(t, time.Now().Add(time.Hour))
	_, wrongKey, _ := testAPICertificate(t, time.Now().Add(time.Hour))
	if _, _, err := checkedAPICertificate([]byte(certPEM), []byte(wrongKey)); err == nil {
		t.Fatal("mismatched key accepted")
	}
	expired, expiredKey, _ := testAPICertificate(t, time.Now().Add(-time.Minute))
	if _, _, err := checkedAPICertificate([]byte(expired), []byte(expiredKey)); err == nil {
		t.Fatal("expired certificate accepted")
	}
	fingerprint, err := a.importAPITLS(certPEM, keyPEM)
	if err != nil || len(fingerprint) != 64 {
		t.Fatalf("import: %v, %q", err, fingerprint)
	}
	b, err := os.ReadFile(a.apiTLSPath())
	if err != nil || strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("private key stored in plaintext", err)
	}
	cert, loaded, err := a.loadAPITLS()
	if err != nil || loaded != fingerprint || cert.Leaf.VerifyHostname("192.168.1.5") != nil {
		t.Fatal("certificate not restored", err)
	}
	if cert.Leaf.VerifyHostname("192.168.1.6") == nil {
		t.Fatal("other LAN address accepted")
	}
	state := a.status()
	if state.Api.Cert != fingerprint {
		t.Fatal("fingerprint missing from status")
	}
	c := *a.cfg()
	c.LanAdapters = []string{"chosen"}
	a.srv.cfg.Store(&c)
	a.net.Store(&netState{list: []Adapter{
		{GUID: "chosen", Up: true, V4: []string{"192.168.1.5", "8.8.8.8"}, Net: []string{"192.168.1.5/24", "8.8.8.8/24"}},
		{GUID: "other", Up: true, V4: []string{"192.168.1.6"}, Net: []string{"192.168.1.6/24"}},
	}})
	plain, err := a.apiLANAddresses()
	if err != nil || len(plain) != 1 || plain[0].ip != "192.168.1.5" {
		t.Fatalf("HTTP LAN endpoints: %v, %v", plain, err)
	}
	endpoints, err := a.apiLANEndpoints(cert)
	if err != nil || len(endpoints) != 1 || endpoints[0].ip != "192.168.1.5" {
		t.Fatalf("wrong LAN endpoints: %v, %v", endpoints, err)
	}
	a.net.Store(&netState{list: []Adapter{{GUID: "chosen", Up: true, V4: []string{"192.168.1.6"}, Net: []string{"192.168.1.6/24"}}}})
	if _, err := a.apiLANEndpoints(cert); err == nil {
		t.Fatal("certificate without selected IP accepted")
	}
}

func TestAPITLS13Only(t *testing.T) {
	t.Parallel()
	a, port := apiApp(t)
	if err := a.setAPI(apiWish{On: true, Port: port, User: "test", Password: "a secure password"}); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, _ := testAPICertificate(t, time.Now().Add(time.Hour))
	cert, _, err := checkedAPICertificate([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	if err = a.api.listenTLS("127.0.0.1:0", a.apiHandler(netip.MustParsePrefix("127.0.0.0/8")), cert, nil); err != nil {
		t.Fatal(err)
	}
	urls := a.api.state(a.cfg()).URLs
	url := urls[len(urls)-1] + "/control/status"
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(certPEM)) {
		t.Fatal("certificate cannot be trusted")
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.SetBasicAuth("test", "a secure password")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || response.TLS == nil || response.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("bad TLS API response: %d", response.StatusCode)
	}
	old := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12}}}
	if _, err := old.Do(req); err == nil {
		t.Fatal("TLS 1.2 accepted")
	}
}
