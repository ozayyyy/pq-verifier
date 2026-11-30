// Command pq_test_server is a test fixture for the Delivered
// Post-Quantum Verifier. It is not part of the tool.
//
// It serves TLS 1.3 on localhost with X25519MLKEM768 as the preferred
// key exchange, using a self-signed certificate. With -cert-type
// mldsa65 the certificate itself is ML-DSA-65 (Go 1.27 crypto/mldsa);
// with -cert-type ecdsa it is a normal ECDSA P-256 certificate, so the
// key exchange is post-quantum while authentication stays classical.
//
// Build: go build -o pq_test_server pq_test_server.go
// Run:   ./pq_test_server -addr 127.0.0.1:18446 -cert-type mldsa65
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"time"
)

func makeCert(certType string) (tls.Certificate, error) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:     []string{"localhost"},
	}
	var priv interface{}
	switch certType {
	case "mldsa65":
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return tls.Certificate{}, err
		}
		priv = key
		template.SignatureAlgorithm = x509.MLDSA65
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		priv = key
		template.SignatureAlgorithm = x509.ECDSAWithSHA256
	default:
		return tls.Certificate{}, fmt.Errorf("unknown cert type %q", certType)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey(priv), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(pemCert(der), pemKey(priv))
}

func publicKey(priv interface{}) interface{} {
	switch k := priv.(type) {
	case *mldsa.PrivateKey:
		return k.Public()
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	}
	return nil
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pemKey(priv interface{}) []byte {
	var der []byte
	var err error
	var header string
	switch k := priv.(type) {
	case *mldsa.PrivateKey:
		der, err = x509.MarshalPKCS8PrivateKey(k)
		header = "PRIVATE KEY"
	case *ecdsa.PrivateKey:
		der, err = x509.MarshalECPrivateKey(k)
		header = "EC PRIVATE KEY"
	}
	if err != nil {
		log.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: header, Bytes: der})
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18446", "listen address")
	certType := flag.String("cert-type", "mldsa65", "mldsa65 or ecdsa")
	preferClassical := flag.Bool("prefer-classical", false,
		"prefer X25519 over X25519MLKEM768: supports post-quantum key "+
			"exchange but does not deliver it to a mixed offer (silent fallback)")
	flag.Parse()
	curves := []tls.CurveID{
		tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384,
	}
	if *preferClassical {
		curves = []tls.CurveID{
			tls.X25519, tls.X25519MLKEM768, tls.CurveP256, tls.CurveP384,
		}
	}
	cert, err := makeCert(*certType)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr: *addr,
		TLSConfig: &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: curves,
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintln(w, "ok")
		}),
	}
	log.Printf("listening on %s cert-type=%s", *addr, *certType)
	log.Fatal(server.ListenAndServeTLS("", ""))
}
