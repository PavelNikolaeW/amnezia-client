package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func save(path string, value any) {
	b, err := json.Marshal(value)
	check(err)
	check(os.WriteFile(path, b, 0600))
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: bootstrap private-ip output-directory")
	}
	ip := net.ParseIP(os.Args[1]).To4()
	if ip == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		log.Fatal("private IPv4 required")
	}
	dir := os.Args[2]
	check(os.Mkdir(dir, 0700))
	server := filepath.Join(dir, "server")
	check(os.Mkdir(server, 0700))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	check(err)
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Amnezia Home"}, IPAddresses: []net.IP{ip}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	check(err)
	priv, err := x509.MarshalECPrivateKey(key)
	check(err)
	check(os.WriteFile(filepath.Join(server, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	check(os.WriteFile(filepath.Join(server, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}), 0600))
	pub, owner, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	token := make([]byte, 32)
	_, err = rand.Read(token)
	check(err)
	auth := hex.EncodeToString(token)
	hash := sha256.Sum256([]byte(auth))
	pin := sha256.Sum256(der)
	save(filepath.Join(server, "relay.json"), map[string]any{"admin": hex.EncodeToString(hash[:]), "public": pub, "address": ip.String()})
	save(filepath.Join(dir, "home.json"), map[string]string{"address": ip.String(), "pin": hex.EncodeToString(pin[:]), "public": base64.StdEncoding.EncodeToString(pub), "seed": base64.StdEncoding.EncodeToString(owner.Seed()), "token": auth, "name": "Mac"})
}
