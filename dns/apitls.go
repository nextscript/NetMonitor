package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/net/netutil"
)

type apiTLSFiles struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

type apiEndpoint struct {
	ip     string
	subnet netip.Prefix
}

var privateLANRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

func privateLANPrefix(prefix netip.Prefix, address netip.Addr) bool {
	if !address.Is4() || !prefix.IsValid() || !prefix.Contains(address) {
		return false
	}
	masked := prefix.Masked()
	for _, allowed := range privateLANRanges {
		if prefix.Bits() >= allowed.Bits() && allowed.Contains(masked.Addr()) {
			return true
		}
	}
	return false
}

func (a *App) apiLANEndpoints(cert tls.Certificate) ([]apiEndpoint, error) {
	c := a.cfg()
	var endpoints []apiEndpoint
	seen := map[string]bool{}
	for _, adapter := range a.net.Load().list {
		if !adapter.Up || !has(c.LanAdapters, adapter.GUID) {
			continue
		}
		for i, ip := range adapter.V4 {
			if i >= len(adapter.Net) {
				continue
			}
			address, err := netip.ParseAddr(ip)
			if err != nil || !address.Is4() || !address.IsPrivate() || seen[ip] {
				continue
			}
			prefix, err := netip.ParsePrefix(adapter.Net[i])
			if err != nil || !privateLANPrefix(prefix, address) {
				continue
			}
			if cert.Leaf.VerifyHostname(ip) != nil {
				return nil, errors.New("certificate does not cover selected LAN address")
			}
			endpoints = append(endpoints, apiEndpoint{ip, prefix})
			seen[ip] = true
		}
	}
	if len(endpoints) == 0 {
		return nil, errors.New("no selected private LAN address")
	}
	return endpoints, nil
}

func (a *App) apiTLSPath() string { return filepath.Join(a.dir, "api-tls.dpapi") }

func checkedAPICertificate(certPEM, keyPEM []byte) (tls.Certificate, string, error) {
	if len(certPEM) == 0 || len(keyPEM) == 0 || len(certPEM) > 64<<10 || len(keyPEM) > 64<<10 {
		return tls.Certificate{}, "", errors.New("certificate or key is missing or too large")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, "", errors.New("certificate and key do not match")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return tls.Certificate{}, "", errors.New("certificate is not valid at this time")
	}
	if leaf.IsCA || leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return tls.Certificate{}, "", errors.New("certificate is not a TLS server leaf")
	}
	if len(leaf.ExtKeyUsage) > 0 {
		server := false
		for _, use := range leaf.ExtKeyUsage {
			server = server || use == x509.ExtKeyUsageServerAuth
		}
		if !server {
			return tls.Certificate{}, "", errors.New("certificate is not for a TLS server")
		}
	}
	cert.Leaf = leaf
	fingerprint := sha256.Sum256(cert.Certificate[0])
	return cert, hex.EncodeToString(fingerprint[:]), nil
}

func (a *App) loadAPITLS() (tls.Certificate, string, error) {
	b, err := os.ReadFile(a.apiTLSPath())
	if err != nil || len(b) > 160<<10 {
		return tls.Certificate{}, "", errors.New("TLS certificate is not configured")
	}
	plain, err := protectedDigest(b, false)
	if err != nil {
		return tls.Certificate{}, "", errors.New("TLS key cannot be unlocked")
	}
	var files apiTLSFiles
	if json.Unmarshal(plain, &files) != nil {
		return tls.Certificate{}, "", errors.New("TLS certificate is damaged")
	}
	return checkedAPICertificate([]byte(files.Certificate), []byte(files.Key))
}

// importAPITLS accepts only material sent over the local, administrator-only pipe.
// The private key is encrypted under the service account before it reaches disk.
func (a *App) importAPITLS(certPEM, keyPEM string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cert, fingerprint, err := checkedAPICertificate([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return "", fail("apitls", err)
	}
	if c := a.cfg(); c.Api.On && c.Api.Lan && !a.dry {
		if _, err := a.apiLANEndpoints(cert); err != nil {
			return "", fail("apitls", err)
		}
	}
	b, _ := json.Marshal(apiTLSFiles{certPEM, keyPEM})
	sealed, err := protectedDigest(b, true)
	if err != nil {
		return "", fail("apitls", err)
	}
	previous, oldErr := os.ReadFile(a.apiTLSPath())
	if err = writeFile(a.apiTLSPath(), sealed); err != nil {
		return "", fail("apitls", err)
	}
	if c := a.cfg(); c.Api.On && c.Api.Lan {
		if err = a.openAPI(); err != nil {
			if oldErr == nil {
				_ = writeFile(a.apiTLSPath(), previous)
			} else {
				_ = os.Remove(a.apiTLSPath())
			}
			_ = a.openAPI()
			return "", err
		}
	}
	if c := a.cfg(); c.On && c.Lan && !a.dry {
		a.lanBad = ""
		a.refreshLANEncryption()
	}
	return fingerprint, nil
}

func (s *apiServer) listenTLS(addr string, h http.Handler, cert tls.Certificate, clientCAs *x509.CertPool) error {
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	tlsConfig := serverTLS(cert)
	tlsConfig.NextProtos = []string{"http/1.1"}
	if clientCAs != nil {
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		tlsConfig.ClientCAs = clientCAs
	}
	x := &http.Server{Handler: h, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: tlsConfig}
	s.mu.Lock()
	s.open = append(s.open, x)
	s.urls = append(s.urls, "https://"+l.Addr().String())
	s.mu.Unlock()
	go func() { _ = x.Serve(tls.NewListener(netutil.LimitListener(l, 64), tlsConfig)) }()
	return nil
}

func serverTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !time.Now().Before(cert.Leaf.NotAfter) {
			return nil, errors.New("TLS certificate expired")
		}
		return &cert, nil
	}}
}
