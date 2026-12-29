package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/ameshkov/dnsstamps"
	"golang.org/x/crypto/blake2b"
)

// Anbieter mit den Adressen aus ihren eigenen Anleitungen. Protokolle, die ein Anbieter nicht nennt, fehlen.
type Provider struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Policy  string   `json:"policy"`
	V4      []string `json:"v4"`
	V6      []string `json:"v6"`
	DoH     string   `json:"doh,omitempty"`
	DoT     string   `json:"dot,omitempty"`
	DoQ     string   `json:"doq,omitempty"`
	Boot    []string `json:"boot,omitempty"` // Adressen des Namens in doh/dot, falls andere als v4/v6
	DNSSEC  bool     `json:"dnssec"`
	Stamp   string   `json:"stamp,omitempty"`
	NoLog   bool     `json:"nolog,omitempty"` // nach eigener Angabe
	Info    string   `json:"info,omitempty"`
	Catalog bool     `json:"catalog,omitempty"`
}

var providers = []Provider{
	{ID: "cloudflare", Name: "Cloudflare", Policy: "none", V4: []string{"1.1.1.1", "1.0.0.1"}, V6: []string{"2606:4700:4700::1111", "2606:4700:4700::1001"}, DoH: "https://cloudflare-dns.com/dns-query", DoT: "tls://one.one.one.one", DNSSEC: true, Info: "https://developers.cloudflare.com/1.1.1.1/"},
	{ID: "cloudflare-security", Name: "Cloudflare Security", Policy: "security", V4: []string{"1.1.1.2", "1.0.0.2"}, V6: []string{"2606:4700:4700::1112", "2606:4700:4700::1002"}, DoH: "https://security.cloudflare-dns.com/dns-query", DoT: "tls://security.cloudflare-dns.com", DNSSEC: true, Info: "https://developers.cloudflare.com/1.1.1.1/"},
	{ID: "cloudflare-family", Name: "Cloudflare Family", Policy: "family", V4: []string{"1.1.1.3", "1.0.0.3"}, V6: []string{"2606:4700:4700::1113", "2606:4700:4700::1003"}, DoH: "https://family.cloudflare-dns.com/dns-query", DoT: "tls://family.cloudflare-dns.com", DNSSEC: true, Info: "https://developers.cloudflare.com/1.1.1.1/"},
	{ID: "quad9", Name: "Quad9", Policy: "security", V4: []string{"9.9.9.9", "149.112.112.112"}, V6: []string{"2620:fe::fe", "2620:fe::9"}, DoH: "https://dns.quad9.net/dns-query", DoT: "tls://dns.quad9.net", DNSSEC: true, Info: "https://docs.quad9.net/services/"},
	{ID: "quad9-open", Name: "Quad9 Unsecured", Policy: "none", V4: []string{"9.9.9.10", "149.112.112.10"}, V6: []string{"2620:fe::10", "2620:fe::fe:10"}, DoH: "https://dns10.quad9.net/dns-query", DoT: "tls://dns10.quad9.net", Info: "https://docs.quad9.net/services/"},
	{ID: "google", Name: "Google Public DNS", Policy: "none", V4: []string{"8.8.8.8", "8.8.4.4"}, V6: []string{"2001:4860:4860::8888", "2001:4860:4860::8844"}, DoH: "https://dns.google/dns-query", DoT: "tls://dns.google", DNSSEC: true, Info: "https://developers.google.com/speed/public-dns"},
	{ID: "adguard", Name: "AdGuard DNS", Policy: "ads", V4: []string{"94.140.14.14", "94.140.15.15"}, V6: []string{"2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"}, DoH: "https://dns.adguard-dns.com/dns-query", DoT: "tls://dns.adguard-dns.com", DoQ: "quic://dns.adguard-dns.com", DNSSEC: true, Info: "https://adguard-dns.io/kb/general/dns-providers/"},
	{ID: "adguard-open", Name: "AdGuard DNS Unfiltered", Policy: "none", V4: []string{"94.140.14.140", "94.140.14.141"}, V6: []string{"2a10:50c0::1:ff", "2a10:50c0::2:ff"}, DoH: "https://unfiltered.adguard-dns.com/dns-query", DoT: "tls://unfiltered.adguard-dns.com", DoQ: "quic://unfiltered.adguard-dns.com", DNSSEC: true, Info: "https://adguard-dns.io/kb/general/dns-providers/"},
	{ID: "adguard-family", Name: "AdGuard DNS Family", Policy: "family", V4: []string{"94.140.14.15", "94.140.15.16"}, V6: []string{"2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"}, DoH: "https://family.adguard-dns.com/dns-query", DoT: "tls://family.adguard-dns.com", DoQ: "quic://family.adguard-dns.com", DNSSEC: true, Info: "https://adguard-dns.io/kb/general/dns-providers/"},
	{ID: "controld", Name: "Control D", Policy: "none", V4: []string{"76.76.2.0", "76.76.10.0"}, V6: []string{"2606:1a40::", "2606:1a40:1::"}, DoH: "https://freedns.controld.com/p0", DoT: "tls://p0.freedns.controld.com", DoQ: "quic://p0.freedns.controld.com", Boot: []string{"76.76.2.11", "76.76.10.11"}, DNSSEC: true, Info: "https://controld.com/free-dns"},
	{ID: "controld-malware", Name: "Control D Malware", Policy: "security", V4: []string{"76.76.2.1", "76.76.10.1"}, V6: []string{"2606:1a40::1", "2606:1a40:1::1"}, DoH: "https://freedns.controld.com/p1", DoT: "tls://p1.freedns.controld.com", DoQ: "quic://p1.freedns.controld.com", Boot: []string{"76.76.2.11", "76.76.10.11"}, DNSSEC: true, Info: "https://controld.com/free-dns"},
	{ID: "controld-ads", Name: "Control D Ads & Tracking", Policy: "ads", V4: []string{"76.76.2.2", "76.76.10.2"}, V6: []string{"2606:1a40::2", "2606:1a40:1::2"}, DoH: "https://freedns.controld.com/p2", DoT: "tls://p2.freedns.controld.com", DoQ: "quic://p2.freedns.controld.com", Boot: []string{"76.76.2.11", "76.76.10.11"}, DNSSEC: true, Info: "https://controld.com/free-dns"},
	{ID: "opendns", Name: "OpenDNS", Policy: "security", V4: []string{"208.67.222.222", "208.67.220.220"}, V6: []string{"2620:119:35::35", "2620:119:53::53"}, DoH: "https://doh.opendns.com/dns-query", DoT: "tls://dns.opendns.com", DNSSEC: true, Info: "https://support.opendns.com"},
	{ID: "opendns-family", Name: "OpenDNS FamilyShield", Policy: "family", V4: []string{"208.67.222.123", "208.67.220.123"}, V6: []string{"2620:119:35::123", "2620:119:53::123"}, DoH: "https://doh.familyshield.opendns.com/dns-query", DoT: "tls://familyshield.opendns.com", DNSSEC: true, Info: "https://support.opendns.com"},
	{ID: "dnssb", Name: "DNS.SB", Policy: "none", V4: []string{"185.222.222.222", "45.11.45.11"}, V6: []string{"2a09::", "2a11::"}, DoH: "https://doh.dns.sb/dns-query", DoT: "tls://dot.sb", DNSSEC: true, NoLog: true, Info: "https://dns.sb"},
}

const (
	catalogURL = "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md"
	catalogKey = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3" // veröffentlicht vom Projekt DNSCrypt
)

// verifyMinisign prüft Datei und den mit unterschriebenen Kommentar.
func verifyMinisign(key string, data, sig []byte) error {
	k, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(k) != 42 || string(k[:2]) != "Ed" {
		return errors.New("key")
	}
	l := strings.Split(strings.ReplaceAll(strings.TrimSpace(string(sig)), "\r", ""), "\n")
	if len(l) < 4 || !strings.HasPrefix(l[0], "untrusted comment:") || !strings.HasPrefix(l[2], "trusted comment: ") {
		return errors.New("signature format")
	}
	s, err := base64.StdEncoding.DecodeString(l[1])
	if err != nil || len(s) != 74 || !bytes.Equal(s[2:10], k[2:10]) {
		return errors.New("signature key")
	}
	pub := ed25519.PublicKey(k[10:])
	msg := data
	switch string(s[:2]) {
	case "ED":
		h := blake2b.Sum512(data)
		msg = h[:]
	case "Ed":
	default:
		return errors.New("signature type")
	}
	if !ed25519.Verify(pub, msg, s[10:]) {
		return errors.New("signature")
	}
	g, err := base64.StdEncoding.DecodeString(l[3])
	if err != nil || !ed25519.Verify(pub, append(append([]byte{}, s[10:]...), strings.TrimPrefix(l[2], "trusted comment: ")...), g) {
		return errors.New("comment signature")
	}
	return nil
}

// parseCatalog liest die Liste von DNSCrypt; nur Protokolle, die der Dienst spricht.
func parseCatalog(b []byte) (r []Provider) {
	for _, part := range strings.Split("\n"+strings.ReplaceAll(string(b), "\r", ""), "\n## ")[1:] {
		name, rest, _ := strings.Cut(part, "\n")
		n := 0
		for _, line := range strings.Split(rest, "\n") {
			if !strings.HasPrefix(line, "sdns://") {
				continue
			}
			s, err := dnsstamps.NewServerStampFromString(strings.TrimSpace(line))
			if err != nil || (s.Proto != dnsstamps.StampProtoTypeDNSCrypt && s.Proto != dnsstamps.StampProtoTypeDoH) {
				continue
			}
			p := Provider{ID: "dc-" + strings.TrimSpace(name), Name: strings.TrimSpace(name), Stamp: strings.TrimSpace(line), Policy: "none", Catalog: true}
			if n++; n > 1 {
				p.ID += "-" + string(rune('0'+n%10))
			}
			p.DNSSEC = uint64(s.Props)&uint64(dnsstamps.ServerInformalPropertyDNSSEC) != 0
			p.NoLog = uint64(s.Props)&uint64(dnsstamps.ServerInformalPropertyNoLog) != 0
			if uint64(s.Props)&uint64(dnsstamps.ServerInformalPropertyNoFilter) == 0 { // Art des Filters nennt der Katalog nicht
				p.Policy = "security"
				if t := strings.ToLower(name + rest); strings.Contains(t, "family") || strings.Contains(t, "adult") {
					p.Policy = "family"
				} else if strings.Contains(t, "ads") || strings.Contains(t, "adblock") {
					p.Policy = "ads"
				}
			}
			a := s.ServerAddrStr
			if strings.HasPrefix(a, "[") {
				p.V6 = []string{a}
			} else if a != "" {
				p.V4 = []string{a}
			}
			r = append(r, p)
		}
	}
	return r
}
