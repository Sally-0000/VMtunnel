// Package link transports exactly one bounded request per authenticated TLS session.
package link

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"time"
)

type Identity struct {
	Role            string
	Cert, Key, Peer []byte
}

func identity(role string, usage x509.ExtKeyUsage) (Identity, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{role + ".vmtunnel.invalid"},
		// Offline snapshots often have an older wall clock.
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	return Identity{Role: role, Cert: der, Key: key.Seed()}, err
}

func Pair() (host, guest Identity, err error) {
	if host, err = identity("host", x509.ExtKeyUsageClientAuth); err != nil {
		return
	}
	if guest, err = identity("guest", x509.ExtKeyUsageServerAuth); err != nil {
		return
	}
	host.Peer, guest.Peer = guest.Cert, host.Cert
	return
}

func Load(path, role string) (*tls.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var id Identity
	if json.Unmarshal(data, &id) != nil || id.Role != role {
		return nil, errors.New("missing or mismatched pairing file")
	}
	return id.Config()
}

func (id Identity) Config() (*tls.Config, error) {
	if len(id.Key) != ed25519.SeedSize {
		return nil, errors.New("invalid pairing key")
	}
	peer, err := x509.ParseCertificate(id.Peer)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(peer)
	c := &tls.Config{
		MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{tls.X25519},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{id.Cert}, PrivateKey: ed25519.NewKeyFromSeed(id.Key)}},
	}
	switch id.Role {
	case "host":
		c.RootCAs = roots
		c.ServerName = "guest.vmtunnel.invalid"
	case "guest":
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = roots
	default:
		return nil, errors.New("invalid pairing role")
	}
	return c, nil
}
