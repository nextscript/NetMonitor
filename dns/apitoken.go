package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
	"unicode"
)

func (a *App) createAPIToken(name, role string) (map[string]string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) || role != "read" && role != "admin" {
		return nil, fail("token", "invalid name or role")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.cfg().Api.Tokens) >= 32 {
		return nil, fail("token", "too many tokens")
	}
	var idBytes [8]byte
	var secretBytes [32]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fail("token", err)
	}
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return nil, fail("token", err)
	}
	id := hex.EncodeToString(idBytes[:])
	secret := "nm1_" + id + "_" + base64.RawURLEncoding.EncodeToString(secretBytes[:])
	digest := sha256.Sum256([]byte(secret))
	entry := apiToken{ID: id, Name: name, Role: role, Hash: hex.EncodeToString(digest[:]), Created: time.Now().UnixMilli()}
	if err := a.changeLocked(func(c *Config) error { c.Api.Tokens = append(c.Api.Tokens, entry); return nil }); err != nil {
		return nil, err
	}
	return map[string]string{"id": id, "name": name, "role": role, "token": secret}, nil
}

func (a *App) revokeAPIToken(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id == "" {
		return fail("token", "missing ID")
	}
	return a.changeLocked(func(c *Config) error {
		for i, token := range c.Api.Tokens {
			if token.ID == id {
				c.Api.Tokens = append(c.Api.Tokens[:i:i], c.Api.Tokens[i+1:]...)
				return nil
			}
		}
		return fail("token", "unknown ID")
	})
}

func tokenRole(c Api, secret string) string {
	if len(secret) < 40 || len(secret) > 128 || !strings.HasPrefix(secret, "nm1_") {
		return ""
	}
	digest := sha256.Sum256([]byte(secret))
	role := ""
	for _, token := range c.Tokens {
		stored, err := hex.DecodeString(token.Hash)
		if err == nil && subtle.ConstantTimeCompare(stored, digest[:]) == 1 {
			role = token.Role
		}
	}
	return role
}

func (s *apiServer) authorize(c Api, r *http.Request) string {
	if h := r.Header.Get("Authorization"); len(h) >= 7 && strings.EqualFold(h[:7], "Bearer ") {
		return tokenRole(c, h[7:])
	}
	user, pass, _ := r.BasicAuth()
	if s.allowed(c, user, pass) {
		return "admin"
	}
	return ""
}
