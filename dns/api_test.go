package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func apiApp(t *testing.T) (*App, int) {
	a := newApp(filepath.Join(t.TempDir(), "dns"), "5399") // eigener Port: Windows bleibt unberührt
	t.Cleanup(func() { a.api.close(); a.stop() })
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return a, l.Addr().(*net.TCPAddr).Port
}
func apiCall(t *testing.T, port int, method, path, user, pass, body string, kind ...string) (int, map[string]any) {
	t.Helper()
	q, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), strings.NewReader(body))
	if user != "" {
		q.SetBasicAuth(user, pass)
	}
	q.Header.Set("Content-Type", append(kind, "application/json")[0])
	r, err := (&http.Client{Timeout: 10 * time.Second}).Do(q)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	var v map[string]any
	_ = json.Unmarshal(b, &v)
	return r.StatusCode, v
}

// Die Prüfungen entsprechen den Schemas der AdGuard-Home-Anbindung von Homarr.
func TestAPIHomarr(t *testing.T) {
	t.Parallel()
	a, port := apiApp(t)
	const u, p = "fernseher", "gutes Passwort ü"
	if err := a.setAPI(apiWish{On: true, Port: port, User: u, Password: p}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := range 10 {
		e := &Entry{T: now.UnixMilli(), Name: "www.example.org", Result: "allowed", Ms: 10}
		if i < 4 {
			e.Name, e.Result, e.Cat = "ads.example.com", "blocked", "ads"
		}
		a.store.add(e, now, false, false)
	}
	for id, text := range map[string]string{"own-1": "||a.example^\n||b.example^\n", "own-3": "||b.example^\n||c.example^\n/^x[0-9]/\n", "own-2": "||d.example^\n", "k": "||a.example^\n||e.example^\n"} {
		if err := os.WriteFile(a.lists.file(id), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.change(func(c *Config) error {
		c.On = true
		c.Lists = []List{{ID: "own-3", Name: "Mehr", Category: "ads", On: true}, {ID: "own-1", Name: "Sperren", Category: "ads", On: true}, {ID: "own-2", Name: "Erlauben", Category: "other", On: true, Allow: true}, {ID: "k", Name: "Art", Category: "ads", On: true, Classify: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	get := func(path string) map[string]any {
		t.Helper()
		code, v := apiCall(t, port, "GET", path, u, p, "")
		eq(t, code, 200, path)
		return v
	}
	s := get("/control/stats")
	eq(t, s["time_units"].(string), "hours")
	sum := func(k string) (n float64) {
		eq(t, len(s[k].([]any)), 24, k)
		for _, x := range s[k].([]any) {
			n += x.(float64)
		}
		return
	}
	eq(t, sum("dns_queries"), 10.)
	eq(t, sum("blocked_filtering"), 4.)
	eq(t, sum("replaced_safebrowsing")+sum("replaced_parental"), 0.)
	eq(t, s["num_dns_queries"].(float64), 10.)
	eq(t, s["num_blocked_filtering"].(float64), 4.)
	for _, k := range []string{"num_replaced_safebrowsing", "num_replaced_safesearch", "num_replaced_parental"} {
		eq(t, s[k].(float64), 0., k)
	}
	if m := s["avg_processing_time"].(float64); m < .005 || m > .007 { // 6 von 10 mit 10 ms, in Sekunden
		t.Fatal(m)
	}
	eq(t, s["top_queried_domains"].([]any)[0].(map[string]any)["www.example.org"].(float64), 6.)
	eq(t, s["top_blocked_domains"].([]any)[0].(map[string]any)["ads.example.com"].(float64), 4.)
	eq(t, s["top_clients"] != nil, true)

	a.lists.rebuild()
	f := get("/control/filtering/status")
	l := f["filters"].([]any)
	eq(t, len(l), 3, "alle außer der Erlaubnisliste; auch frühere Einordnungslisten sperren")
	eq(t, l[0].(map[string]any)["rules_count"].(float64)+l[1].(map[string]any)["rules_count"].(float64)+l[2].(map[string]any)["rules_count"].(float64), 5., "Doppelte zählen einmal")
	eq(t, a.status().Rules, 5, "wie in der Oberfläche")
	x := l[1].(map[string]any)
	eq(t, x["name"].(string), "Sperren")
	_, isText := x["url"].(string)
	_, isNum := x["rules_count"].(float64)
	eq(t, isText && isNum && x["enabled"].(bool) && x["id"].(float64) >= 0, true)

	st := func() map[string]any { return get("/control/status") }
	v := st()
	_, isList := v["dns_addresses"].([]any)
	eq(t, isList && v["version"] != "" && v["language"] != "" && v["dns_port"].(float64) > 0 && int(v["http_port"].(float64)) == port, true)
	_, r1 := v["running"].(bool)
	_, r2 := v["dhcp_available"].(bool)
	eq(t, r1 && r2 && v["protection_enabled"].(bool), true)

	post := func(body string, want int, kind ...string) {
		t.Helper()
		code, _ := apiCall(t, port, "POST", "/control/protection", u, p, body, kind...)
		eq(t, code, want, body)
	}
	post(`{"enabled":false,"duration":0}`, 200)
	eq(t, a.cfg().PauseUntil, int64(-1))
	eq(t, st()["protection_enabled"].(bool), false)
	post(`{"enabled":true}`, 200)
	eq(t, st()["protection_enabled"].(bool), true)
	post(`{"enabled":false,"duration":300000}`, 200) // fünf Minuten
	if d := a.cfg().PauseUntil - time.Now().UnixMilli(); d < 290000 || d > 300000 {
		t.Fatal(d)
	}
	post(`{"enabled":true}`, 200)
	for _, b := range []string{``, `{}`, `[]`, `{"enabled":false,"duration":-5}`, `{"enabled":false,"duration":1e300}`} {
		post(b, 400)
	}
	post(`{"enabled":false}`, 415, "text/plain") // fremde Webseite ohne Nachfrage des Browsers
	eq(t, a.cfg().PauseUntil, int64(0))
	_ = a.change(func(c *Config) error { c.On = false; return nil })
	post(`{"enabled":true}`, 409) // stellt Windows nie von außen um
	eq(t, a.cfg().On, false)
}
func TestAPIAccess(t *testing.T) {
	t.Parallel()
	a, port := apiApp(t)
	eq(t, a.cfg().Api.On, false, "ab Werk aus")
	code := func(err error) string {
		if f, ok := err.(*Fail); ok {
			return f.Code
		}
		return fmt.Sprint(err)
	}
	w := apiWish{On: true, Port: port, User: "anna"}
	eq(t, code(a.setAPI(w)), "apipass", "nie ohne Passwort")
	w.Password = "kurz"
	eq(t, code(a.setAPI(w)), "apipass")
	w.Password = "lang genug 1"
	for _, u := range []string{"", "a:b", "a\nb", strings.Repeat("x", 65)} {
		x := w
		x.User = u
		eq(t, code(a.setAPI(x)), "apiuser", u)
	}
	for _, n := range []int{0, 80, 70000} {
		x := w
		x.Port = n
		eq(t, code(a.setAPI(x)), "apiport", n)
	}
	eq(t, a.setAPI(w), nil)
	try := func(u, p string) int { c, _ := apiCall(t, port, "GET", "/control/status", u, p, ""); return c }
	eq(t, try("anna", "lang genug 1"), 200)
	eq(t, try("anna", "lang genug 1"), 200)
	for _, x := range [][2]string{{"", ""}, {"anna", ""}, {"anna", "lang genug 2"}, {"Anna", "lang genug 1"}, {"otto", "lang genug 1"}} {
		eq(t, try(x[0], x[1]), 401, x)
	}
	c, _ := apiCall(t, port, "GET", "/control/querylog", "anna", "lang genug 1", "")
	eq(t, c, 404, "der Verlauf bleibt hier")

	eq(t, a.setAPI(apiWish{On: true, Port: port, User: "otto"}), nil) // nur der Name neu
	eq(t, try("anna", "lang genug 1"), 401, "gemerkte Anmeldung gilt nicht weiter")
	eq(t, try("otto", "lang genug 1"), 200)
	eq(t, a.setAPI(apiWish{On: true, Port: port, User: "otto", Password: "ganz neues 2"}), nil)
	eq(t, try("otto", "lang genug 1"), 401)
	eq(t, try("otto", "ganz neues 2"), 200)

	b, _ := json.Marshal(a.cfg()) // auf der Platte steht nie das Passwort
	eq(t, strings.Contains(string(b), "ganz neues"), false)
	v, err := a.command(request{Cmd: "config.set", Data: json.RawMessage(`{"patch":{"api":{"on":false,"user":"x","hash":""},"cacheMB":16}}`)})
	eq(t, err, nil)
	b, _ = json.Marshal(v)
	eq(t, strings.Contains(string(b), a.cfg().Api.Hash) || strings.Contains(string(b), "otto"), false, "nicht in adblock.json")
	eq(t, a.cfg().Api.On && a.cfg().Api.User == "otto" && a.cfg().CacheMB == 16, true, "config.set ändert den Zugang nicht")
	o, err := loadConfig(a.dir)
	eq(t, err, nil)
	if !reflect.DeepEqual(o.Api, a.cfg().Api) {
		t.Fatal("API-Zugang übersteht einen Neustart nicht")
	}

	l, err := net.Listen("tcp4", "127.0.0.1:0")
	eq(t, err, nil)
	defer l.Close()
	eq(t, code(a.setAPI(apiWish{On: true, Port: l.Addr().(*net.TCPAddr).Port, User: "otto"})), "apiport", "belegt")
	eq(t, a.cfg().Api.Port, port)
	eq(t, try("otto", "ganz neues 2"), 200, "der alte Anschluss geht weiter")
	s := a.status().Api
	eq(t, s.On && s.Pass && len(s.URLs) == 1 && s.Error == "", true)
	eq(t, a.setAPI(apiWish{Port: port, User: "otto"}), nil)
	if x, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
		x.Close()
		t.Fatal("noch offen")
	}
}
func TestAPISettingsFromBefore(t *testing.T) { // Einstellungen aus 1.1.0 kennen die Schnittstelle nicht
	t.Parallel()
	c := defaults()
	c.Api = Api{}
	c.fill()
	eq(t, c.check(), nil)
	if !reflect.DeepEqual(c.Api, Api{Port: apiPort, User: apiUser}) {
		t.Fatal("API-Standardwerte geändert")
	}
}

func TestAPILoginLimit(t *testing.T) {
	t.Parallel()
	a, port := apiApp(t)
	if err := a.setAPI(apiWish{On: true, Port: port, User: "anna", Password: "a secure password"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		code, _ := apiCall(t, port, "GET", "/control/status", "anna", "wrong password", "")
		if code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: HTTP %d", i, code)
		}
	}
	code, _ := apiCall(t, port, "GET", "/control/status", "anna", "a secure password", "")
	if code != http.StatusTooManyRequests {
		t.Fatalf("login limit: HTTP %d", code)
	}
	a.api.authMu.Lock()
	delete(a.api.auth, "127.0.0.1")
	a.api.authMu.Unlock()
	code, _ = apiCall(t, port, "GET", "/control/status", "anna", "a secure password", "")
	if code != http.StatusOK {
		t.Fatalf("login after reset: HTTP %d", code)
	}
}

func TestAPITokenRolesAndRevocation(t *testing.T) {
	t.Parallel()
	a, port := apiApp(t)
	if err := a.setAPI(apiWish{On: true, Port: port, User: "anna", Password: "a secure password"}); err != nil {
		t.Fatal(err)
	}
	read, err := a.createAPIToken("dashboard", "read")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := a.createAPIToken("management", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if read["token"] == admin["token"] || !strings.HasPrefix(read["token"], "nm1_") {
		t.Fatal("tokens not random")
	}
	call := func(method, token string) int {
		t.Helper()
		path, body := "/control/status", ""
		if method == http.MethodPost {
			path, body = "/control/protection", `{"enabled":false}`
		}
		req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	if got := call(http.MethodGet, read["token"]); got != http.StatusOK {
		t.Fatalf("read token GET: %d", got)
	}
	if got := call(http.MethodPost, read["token"]); got != http.StatusForbidden {
		t.Fatalf("read token POST: %d", got)
	}
	if got := call(http.MethodPost, admin["token"]); got != http.StatusOK {
		t.Fatalf("admin token POST: %d", got)
	}
	if got := call(http.MethodGet, read["token"]+"bad"); got != http.StatusUnauthorized {
		t.Fatalf("altered token GET: %d", got)
	}
	if err := a.revokeAPIToken(read["id"]); err != nil {
		t.Fatal(err)
	}
	if got := call(http.MethodGet, read["token"]); got != http.StatusUnauthorized {
		t.Fatalf("revoked token GET: %d", got)
	}
	if got := call(http.MethodGet, admin["token"]); got != http.StatusOK {
		t.Fatalf("remaining token GET: %d", got)
	}
	if len(a.status().Api.Tokens) != 1 || a.status().Api.Tokens[0].ID != admin["id"] {
		t.Fatal("status leaked or retained revoked token")
	}
	b, _ := json.Marshal(a.status())
	if strings.Contains(string(b), admin["token"]) || strings.Contains(string(b), a.cfg().Api.Tokens[0].Hash) {
		t.Fatal("token secret in status")
	}
	if err := a.setAPI(apiWish{On: true, Port: port, User: "other"}); err != nil {
		t.Fatal(err)
	}
	if got := call(http.MethodGet, admin["token"]); got != http.StatusOK {
		t.Fatalf("token lost after user change: %d", got)
	}
}
