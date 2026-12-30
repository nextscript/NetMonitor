package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func testClientCA(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(11), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{SerialNumber: big.NewInt(12), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, ca, clientPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	client, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: plain}))
	if err != nil {
		t.Fatal(err)
	}
	client.Certificate = append(client.Certificate, caDER)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), client
}

func TestLegacyClientCAIsNotRequiredForLANAPI(t *testing.T) {
	t.Parallel()
	a, port := apiApp(t)
	if err := a.setAPI(apiWish{On: true, Port: port, User: "test", Password: "a secure password"}); err != nil {
		t.Fatal(err)
	}
	caPEM, _ := testClientCA(t)
	serverPEM, _, _ := testAPICertificate(t, time.Now().Add(time.Hour))
	pool, fingerprint, err := checkedClientCA([]byte(caPEM))
	if err != nil || pool == nil || len(fingerprint) != 64 {
		t.Fatal(err)
	}
	if _, _, err := checkedClientCA([]byte(serverPEM)); err == nil {
		t.Fatal("server leaf accepted as client CA")
	}
	if _, err := a.importAPIClientCA(caPEM); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(a.apiClientCAPath())
	if err != nil || strings.Contains(string(stored), "CERTIFICATE") {
		t.Fatal("client CA stored unprotected", err)
	}
	a.mu.Lock()
	err = a.changeLocked(func(c *Config) error { c.Api.ClientCert = true; return nil })
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.setAPI(apiWish{On: true, Lan: true, Port: port, User: "test"}); err != nil || a.cfg().Api.ClientCert {
		t.Fatal("LAN API still requires a client CA", err)
	}
}
