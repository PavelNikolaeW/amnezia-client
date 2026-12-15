package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxPolicy = 4 << 20
const maxPackage = 350 << 20

var (
	hex64   = regexp.MustCompile("^[a-f0-9]{64}$")
	version = regexp.MustCompile("^[0-9]{1,5}([.][0-9]{1,5}){3}$")
)

type config struct {
	Admin   string            `json:"admin"`
	Public  ed25519.PublicKey `json:"public"`
	Address string            `json:"address"`
}
type signed struct {
	Body      []byte `json:"body"`
	Signature []byte `json:"signature"`
}
type release struct {
	Platform string `json:"platform"`
	Version  string `json:"version"`
	SHA      string `json:"sha256"`
	Size     int64  `json:"size"`
}
type status struct {
	Name       string `json:"name"`
	Platform   string `json:"platform"`
	Version    string `json:"version"`
	Protocol   string `json:"protocol"`
	Applied    int64  `json:"applied"`
	Downloaded string `json:"downloaded"`
}
type device struct {
	ID   string `json:"id"`
	Seen int64  `json:"seen"`
	status
}
type state struct {
	Devices  map[string]device `json:"devices"`
	Revision int64             `json:"revision"`
	Policy   signed            `json:"policy"`
	Releases map[string]signed `json:"releases"`
}
type relay struct {
	cfg    config
	mu     sync.Mutex
	data   state
	invite string
	until  time.Time
	upload chan struct{}
}

func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("randomness unavailable")
	}
	return hex.EncodeToString(b)
}
func digest(s string) string {
	v := sha256.Sum256([]byte(s))
	return hex.EncodeToString(v[:])
}
func matches(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func valid(s status) bool {
	if strings.TrimSpace(s.Name) == "" || len(s.Name) > 96 || strings.ContainsAny(s.Name, "<>\r\n\t") || !version.MatchString(s.Version) || s.Applied < 0 {
		return false
	}
	if s.Downloaded != "" && !version.MatchString(s.Downloaded) {
		return false
	}
	switch s.Platform {
	case "macos", "windows", "ios", "android", "linux":
	default:
		return false
	}
	switch s.Protocol {
	case "AmneziaWG", "XRay", "other", "offline", "unknown":
		return true
	}
	return false
}
func newer(a, b string) bool {
	if b == "" {
		return true
	}
	old := strings.Split(b, ".")
	for i, s := range strings.Split(a, ".") {
		x, _ := strconv.Atoi(s)
		y, _ := strconv.Atoi(old[i])
		if x != y {
			return x > y
		}
	}
	return false
}
func read(r *http.Request, v any, n int64) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, n+1))
	return err == nil && int64(len(b)) <= n && json.Unmarshal(b, v) == nil
}
func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func (h *relay) save(w http.ResponseWriter, prev state) bool {
	b, err := json.Marshal(h.data)
	if err == nil {
		err = os.WriteFile("state.tmp", b, 0600)
	}
	if err == nil {
		err = os.Rename("state.tmp", "state.json")
	}
	if err != nil {
		h.data = prev
		w.WriteHeader(500)
		return false
	}
	return true
}
func (h *relay) check(body signed) bool {
	return ed25519.Verify(h.cfg.Public, body.Body, body.Signature)
}
func (h *relay) publish(w http.ResponseWriter, r *http.Request) {
	var msg signed
	var policy struct {
		Revision int64          `json:"revision"`
		Settings map[string]any `json:"settings"`
	}
	if !read(r, &msg, maxPolicy) || !h.check(msg) || json.Unmarshal(msg.Body, &policy) != nil || len(policy.Settings) == 0 {
		w.WriteHeader(400)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if policy.Revision != h.data.Revision+1 {
		w.WriteHeader(409)
		return
	}
	prev := h.data
	h.data.Revision = policy.Revision
	h.data.Policy = msg
	if h.save(w, prev) {
		reply(w, map[string]any{"revision": policy.Revision})
	}
}
func (h *relay) store(w http.ResponseWriter, r *http.Request) {
	var msg signed
	var item release
	if json.Unmarshal([]byte(r.Header.Get("X-Home-Manifest")), &msg) != nil || !h.check(msg) || json.Unmarshal(msg.Body, &item) != nil ||
		(item.Platform != "macos" && item.Platform != "windows") || !version.MatchString(item.Version) || !hex64.MatchString(item.SHA) || item.Size < 1 || item.Size > maxPackage || item.Size != r.ContentLength {
		w.WriteHeader(400)
		return
	}
	select {
	case h.upload <- struct{}{}:
		defer func() { <-h.upload }()
	default:
		w.WriteHeader(409)
		return
	}
	f, err := os.CreateTemp(".", "upload-")
	if err != nil {
		w.WriteHeader(500)
		return
	}
	defer os.Remove(f.Name())
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(r.Body, item.Size+1))
	if closeErr := f.Close(); err != nil || closeErr != nil || n != item.Size || hex.EncodeToString(sum.Sum(nil)) != item.SHA {
		w.WriteHeader(400)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var old release
	json.Unmarshal(h.data.Releases[item.Platform].Body, &old)
	if !newer(item.Version, old.Version) {
		w.WriteHeader(409)
		return
	}
	if err = os.Rename(f.Name(), item.Platform+"-"+item.SHA); err != nil {
		w.WriteHeader(500)
		return
	}
	prev := h.data
	h.data.Releases = maps.Clone(prev.Releases)
	h.data.Releases[item.Platform] = msg
	if h.save(w, prev) {
		if old.SHA != "" && old.SHA != item.SHA {
			os.Remove(item.Platform + "-" + old.SHA)
		}
		reply(w, item)
	}
}
func (h *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.RawQuery != "" || r.Header.Get("Origin") != "" {
		w.WriteHeader(400)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !hex64.MatchString(token) {
		w.WriteHeader(401)
		return
	}
	key := digest(token)
	admin := matches(key, h.cfg.Admin)
	action := r.Method + " " + r.URL.Path
	if admin {
		switch action {
		case "POST /v1/policy":
			h.publish(w, r)
			return
		case "PUT /v1/package":
			h.store(w, r)
			return
		}
	}
	var s status
	if action == "POST /v1/join" || action == "POST /v1/sync" {
		if !read(r, &s, 2048) || !valid(s) {
			w.WriteHeader(400)
			return
		}
	}
	var remove struct {
		ID string `json:"id"`
	}
	if action == "POST /v1/revoke" && (!admin || !read(r, &remove, 512)) {
		w.WriteHeader(403)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	prev := h.data
	if action == "POST /v1/join" {
		if !matches(h.invite, key) || !time.Now().Before(h.until) || len(h.data.Devices) >= 64 {
			w.WriteHeader(403)
			return
		}
		secret := randomID()
		dev := device{ID: randomID()[:24], Seen: time.Now().Unix(), status: s}
		h.data.Devices = maps.Clone(prev.Devices)
		h.data.Devices[digest(secret)] = dev
		if h.save(w, prev) {
			h.invite = ""
			reply(w, map[string]string{"token": secret})
		}
		return
	}
	dev, known := h.data.Devices[key]
	if !admin && !known {
		w.WriteHeader(403)
		return
	}
	switch action {
	case "POST /v1/invite":
		if !admin {
			w.WriteHeader(403)
			return
		}
		code := randomID()
		h.invite = digest(code)
		h.until = time.Now().Add(10 * time.Minute)
		reply(w, map[string]string{"code": code})
	case "POST /v1/revoke", "POST /v1/leave":
		if action == "POST /v1/leave" && admin {
			w.WriteHeader(403)
			return
		}
		for id, d := range prev.Devices {
			if id != h.cfg.Admin && ((admin && remove.ID == d.ID) || (!admin && id == key)) {
				h.data.Devices = maps.Clone(prev.Devices)
				delete(h.data.Devices, id)
				if h.save(w, prev) {
					reply(w, map[string]bool{"removed": true})
				}
				return
			}
		}
		w.WriteHeader(404)
	case "POST /v1/sync":
		if !admin && (dev.Platform != s.Platform || dev.Name != s.Name) {
			w.WriteHeader(403)
			return
		}
		if admin {
			dev.ID = "admin"
		}
		dev.Seen = time.Now().Unix()
		dev.status = s
		h.data.Devices = maps.Clone(prev.Devices)
		h.data.Devices[key] = dev
		if !h.save(w, prev) {
			return
		}
		response := map[string]any{"revision": h.data.Revision, "release": h.data.Releases[s.Platform]}
		if h.data.Revision > s.Applied {
			response["policy"] = h.data.Policy
		}
		if admin {
			devices := []device{}
			for _, d := range h.data.Devices {
				devices = append(devices, d)
			}
			sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
			response["devices"] = devices
			response["releases"] = h.data.Releases
		}
		reply(w, response)
	case "GET /v1/package":
		var item release
		if json.Unmarshal(h.data.Releases[dev.Platform].Body, &item) != nil || !hex64.MatchString(item.SHA) {
			w.WriteHeader(404)
			return
		}
		file, err := os.Open(item.Platform + "-" + item.SHA)
		if err != nil {
			w.WriteHeader(404)
			return
		}
		defer file.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(item.Size, 10))
		h.mu.Unlock()
		defer h.mu.Lock()
		io.Copy(w, file)
	default:
		w.WriteHeader(403)
	}
}

func load() (*relay, error) {
	r := &relay{upload: make(chan struct{}, 1), data: state{Devices: map[string]device{}, Releases: map[string]signed{}}}
	cfg, err := os.ReadFile("relay.json")
	if err != nil || json.Unmarshal(cfg, &r.cfg) != nil || !hex64.MatchString(r.cfg.Admin) || len(r.cfg.Public) != ed25519.PublicKeySize {
		return nil, errors.New("invalid configuration")
	}
	b, err := os.ReadFile("state.json")
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil || json.Unmarshal(b, &r.data) != nil || r.data.Devices == nil || r.data.Releases == nil {
		return nil, errors.New("invalid state")
	}
	return r, nil
}
func main() {
	h, err := load()
	if err != nil {
		log.Fatal(err)
	}
	ip := net.ParseIP(h.cfg.Address).To4()
	var lc net.ListenConfig
	if ip == nil || (!ip.IsLoopback() && !ip.IsPrivate()) {
		log.Fatal("private IPv4 required")
	}
	if !ip.IsLoopback() {
		bindTunnel(&lc, "awg0")
	}
	l, err := lc.Listen(context.Background(), "tcp4", net.JoinHostPort(ip.String(), "18443"))
	if err != nil {
		log.Fatal("tunnel unavailable")
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Minute, WriteTimeout: 5 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ErrorLog: log.New(io.Discard, "", 0)}
	if server.ServeTLS(l, "tls.crt", "tls.key") != nil {
		log.Fatal("HTTPS stopped")
	}
}
