package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"
)

func (a *App) apiClientCAPath() string { return filepath.Join(a.dir, "api-client-ca.dpapi") }

func checkedClientCA(plain []byte) (*x509.CertPool, string, error) {
	if len(plain) == 0 || len(plain) > 64<<10 {
		return nil, "", errors.New("client CA certificate is missing or too large")
	}
	block, rest := pem.Decode(plain)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("invalid client CA PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, "", errors.New("certificate is not a signing CA")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, "", errors.New("client CA certificate is not valid at this time")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	digest := sha256.Sum256(block.Bytes)
	return pool, hex.EncodeToString(digest[:]), nil
}

func (a *App) loadAPIClientCA() (*x509.CertPool, string, error) {
	sealed, err := os.ReadFile(a.apiClientCAPath())
	if err != nil || len(sealed) > 80<<10 {
		return nil, "", errors.New("client CA certificate is not configured")
	}
	plain, err := protectedDigest(sealed, false)
	if err != nil {
		return nil, "", errors.New("client CA certificate cannot be unlocked")
	}
	return checkedClientCA(plain)
}

func (a *App) importAPIClientCA(value string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	plain := []byte(value)
	_, fingerprint, err := checkedClientCA(plain)
	if err != nil {
		return "", fail("apitls", err)
	}
	sealed, err := protectedDigest(plain, true)
	if err != nil {
		return "", fail("apitls", err)
	}
	previous, oldErr := os.ReadFile(a.apiClientCAPath())
	if err = writeFile(a.apiClientCAPath(), sealed); err != nil {
		return "", fail("apitls", err)
	}
	if c := a.cfg().Api; c.On && c.Lan && c.ClientCert && !a.dry {
		if err = a.openAPI(); err != nil {
			if oldErr == nil {
				_ = writeFile(a.apiClientCAPath(), previous)
			} else {
				_ = os.Remove(a.apiClientCAPath())
			}
			_ = a.openAPI()
			return "", err
		}
	}
	return fingerprint, nil
}
