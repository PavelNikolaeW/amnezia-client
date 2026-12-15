package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHome(t *testing.T) {
	dir := t.TempDir()
	cwd, _ := os.Getwd()
	if os.Chdir(dir) != nil {
		t.Fatal("chdir")
	}
	defer os.Chdir(cwd)
	pub, priv, _ := ed25519.GenerateKey(nil)
	admin := randomID()
	cfg, _ := json.Marshal(config{Admin: digest(admin), Public: pub, Address: "127.0.0.1"})
	os.WriteFile("relay.json", cfg, 0600)
	h, err := load()
	if err != nil {
		t.Fatal(err)
	}
	encode := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	sign := func(body string) string {
		return encode(signed{Body: []byte(body), Signature: ed25519.Sign(priv, []byte(body))})
	}
	post := func(method, path, token, body, manifest string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, "/v1/"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Home-Manifest", manifest)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s returned %d want %d", path, w.Code, want)
		}
		return w.Body.String()
	}
	field := func(raw, k string) string { var m map[string]string; json.Unmarshal([]byte(raw), &m); return m[k] }
	mac := encode(status{Name: "Mac", Platform: "macos", Version: "5.1.1.12", Protocol: "unknown"})
	post("POST", "sync", randomID(), mac, "", 403)
	post("POST", "sync", admin, mac, "", 200)
	code := field(post("POST", "invite", admin, "", "", 200), "code")
	h.until = time.Now().Add(-time.Second)
	post("POST", "join", code, mac, "", 403)
	code = field(post("POST", "invite", admin, "", "", 200), "code")
	token := field(post("POST", "join", code, mac, "", 200), "token")
	post("POST", "join", code, mac, "", 403)
	id := h.data.Devices[digest(token)].ID
	post("POST", "invite", token, "", "", 403)
	post("POST", "revoke", token, encode(map[string]string{"id": id}), "", 403)
	policy := sign(`{"revision":1,"settings":{"failover":true}}`)
	post("POST", "policy", token, policy, "", 403)
	post("POST", "policy", admin, encode(signed{Body: []byte("{}")}), "", 400)
	post("POST", "policy", admin, policy, "", 200)
	post("POST", "policy", admin, policy, "", 409)
	h, err = load()
	if err != nil {
		t.Fatal(err)
	}
	response := post("POST", "sync", token, mac, "", 200)
	if strings.Contains(response, "devices") || !strings.Contains(response, "signature") {
		t.Fatal("incorrect scope")
	}
	if !strings.Contains(post("POST", "sync", admin, mac, "", 200), id) {
		t.Fatal("missing device")
	}
	payload := "test package"
	item := release{Platform: "macos", Version: "5.1.1.13", SHA: digest(payload), Size: int64(len(payload))}
	m := sign(encode(item))
	post("PUT", "package", token, payload, m, 403)
	post("PUT", "package", admin, "evil package", m, 400)
	post("PUT", "package", admin, payload, m, 200)
	post("PUT", "package", admin, payload, m, 409)
	if post("GET", "package", token, "", "", 200) != payload {
		t.Fatal("package")
	}
	post("POST", "revoke", admin, encode(map[string]string{"id": id}), "", 200)
	post("GET", "package", token, "", "", 403)
	post("POST", "sync", token, mac, "", 403)
	stateBytes, _ := os.ReadFile("state.json")
	if strings.Contains(string(stateBytes), token) || strings.Contains(string(stateBytes), admin) {
		t.Fatal("stored credentials")
	}
}
