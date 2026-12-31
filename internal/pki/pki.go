package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// Authority owns the private CA and server certificate used by both the
// HTTP/agent gateway. The CA key is stored only under data/pki with 0600.
type Authority struct {
	CACertPEM    []byte
	ServerCert   tls.Certificate
	caCert       *x509.Certificate
	caKey        *ecdsa.PrivateKey
	clientCAPool *x509.CertPool
}

func writePEM(path, typ string, der []byte) error {
	data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func LoadOrCreate(dataDir string, hostnames []string) (*Authority, error) {
	dir := filepath.Join(dataDir, "pki")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	caCertPath, caKeyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	srvCertPath, srvKeyPath := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey
	caPEM, err := os.ReadFile(caCertPath)
	caKeyPEM, keyErr := os.ReadFile(caKeyPath)
	caExists, keyExists := err == nil, keyErr == nil
	if caExists != keyExists {
		return nil, fmt.Errorf("incomplete CA material in %s: ca.crt present=%v ca.key present=%v; refusing to overwrite or silently rotate the CA", dir, caExists, keyExists)
	}
	if err == nil && keyErr == nil {
		block, _ := pem.Decode(caPEM)
		keyBlock, _ := pem.Decode(caKeyPEM)
		if block == nil || keyBlock == nil {
			return nil, errors.New("invalid CA PEM in data dir")
		}
		caCert, err = x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA certificate: %w", err)
		}
		parsedKey, kerr := x509.ParseECPrivateKey(keyBlock.Bytes)
		if kerr != nil {
			return nil, fmt.Errorf("parse CA key: %w", kerr)
		}
		caKey = parsedKey
	} else {
		key, gerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if gerr != nil {
			return nil, gerr
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "MicroOps Internal CA", Organization: []string{"MicroOps"}},
			NotBefore:             time.Now().Add(-5 * time.Minute),
			NotAfter:              time.Now().AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, cerr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if cerr != nil {
			return nil, cerr
		}
		caCert, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		caKey = key
		caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := writePEM(caCertPath, "CERTIFICATE", der); err != nil {
			return nil, err
		}
		keyDER, kerr := x509.MarshalECPrivateKey(key)
		if kerr != nil {
			return nil, kerr
		}
		if err := writePEM(caKeyPath, "EC PRIVATE KEY", keyDER); err != nil {
			return nil, err
		}
	}

	var serverCert tls.Certificate
	certPEM, certErr := os.ReadFile(srvCertPath)
	srvKeyPEMRead, keyReadErr := os.ReadFile(srvKeyPath)
	if certErr == nil && keyReadErr == nil {
		serverCert, err = tls.X509KeyPair(certPEM, srvKeyPEMRead)
		if err != nil {
			return nil, fmt.Errorf("load server certificate: %w", err)
		}
	} else {
		serverCert, err = issueServerCert(caCert, caKey, hostnames)
		if err != nil {
			return nil, err
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[0]})
		keyDER, kerr := x509.MarshalECPrivateKey(serverCert.PrivateKey.(*ecdsa.PrivateKey))
		if kerr != nil {
			return nil, kerr
		}
		if err := writePEM(srvCertPath, "CERTIFICATE", serverCert.Certificate[0]); err != nil {
			return nil, err
		}
		if err := writePEM(srvKeyPath, "EC PRIVATE KEY", keyDER); err != nil {
			return nil, err
		}
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	return &Authority{CACertPEM: caPEM, ServerCert: serverCert, caCert: caCert, caKey: caKey, clientCAPool: pool}, nil
}

func issueServerCert(ca *x509.Certificate, caKey *ecdsa.PrivateKey, hostnames []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "micromgr", Organization: []string{"MicroOps"}},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hostnames {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

// SignCSR validates the CSR and issues a 90-day client certificate bound to
// the host ID. The CSR private key never leaves the agent.
func (a *Authority) SignCSR(csrPEM []byte, hostID string, duration time.Duration) (certPEM []byte, serial, fingerprint string, notAfter time.Time, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, "", "", time.Time{}, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", "", time.Time{}, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", "", time.Time{}, fmt.Errorf("CSR signature: %w", err)
	}
	if csr.PublicKey == nil {
		return nil, "", "", time.Time{}, errors.New("CSR has no public key")
	}
	serialInt, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, "", "", time.Time{}, err
	}
	serial = fmt.Sprintf("%032x", serialInt)
	notAfter = time.Now().Add(duration).UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: serialInt,
		Subject:      pkix.Name{CommonName: hostID, Organization: []string{"MicroOps Agent"}},
		NotBefore:    time.Now().Add(-5 * time.Minute).UTC(),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"host-" + hostID + ".agents.micro-ops.local"},
	}
	var pubKey any = csr.PublicKey
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
		return nil, "", "", time.Time{}, errors.New("only ECDSA agent keys are supported")
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.caCert, pubKey, a.caKey)
	if err != nil {
		return nil, "", "", time.Time{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", "", time.Time{}, err
	}
	fingerprint = Fingerprint(cert)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, serial, fingerprint, notAfter, nil
}

func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func (a *Authority) TLSConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{a.ServerCert},
		ClientCAs:    a.clientCAPool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS13,
	}
}

func (a *Authority) GRPCCredentials() credentials.TransportCredentials {
	return credentials.NewTLS(a.TLSConfig())
}

// ClientTLSConfig configures an agent/mTLS client. When certPEM is nil it is
// used for the initial enrollment (server authentication only).
func (a *Authority) ClientTLSConfig(serverName string, certPEM, keyPEM []byte) (*tls.Config, error) {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(a.CACertPEM)
	cfg := &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12}
	if len(certPEM) > 0 {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func CACertPool(caPEM []byte) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	return pool
}

// PeerCert returns the verified client certificate from gRPC peer info.
func PeerCert(ctx context.Context) (*x509.Certificate, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return nil, errors.New("missing peer credentials")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, errors.New("connection is not TLS")
	}
	if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return nil, errors.New("client certificate not verified")
	}
	return tlsInfo.State.VerifiedChains[0][0], nil
}
