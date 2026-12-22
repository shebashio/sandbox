package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A temporary self-signed server certificate is the entire test trust store.
func fixtureCert(t *testing.T, name string) (tls.Certificate, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func relay(t *testing.T, name string, handler http.Handler) ([]byte, string) {
	t.Helper()
	// Use a short socket path even on hosts with a long TMPDIR.
	dir, err := os.MkdirTemp("/tmp", "edge-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "cluster.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	cert, ca := fixtureCert(t, name)
	server := &http.Server{
		Handler: handler, ErrorLog: quiet,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert,
			MinVersion: tls.VersionTLS12,
		},
	}
	go func() { _ = server.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { server.Close() })
	return ca, socket
}

func TestRelayRejectsInvalidTrustAndName(t *testing.T) {
	if _, err := clusterTransport([]byte("invalid"), "/unused"); err == nil {
		t.Fatal("accepted invalid CA")
	}
	for _, name := range []string{"other.invalid", "localhost"} {
		ca, socket := relay(t, name, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("received credentials over untrusted transport")
		}))
		if name == "localhost" {
			_, ca = fixtureCert(t, name)
		}
		tr, err := clusterTransport(ca, socket)
		if err != nil {
			t.Fatal(err)
		}
		run(t, newEdge(tr, unexpected(t)), cli(), 502)
		tr.CloseIdleConnections()
	}
}

func TestWebSocketOverUnixTLS(t *testing.T) {
	const terminal = apiPath + "/workbench/terminal/0123456789abcdef0123456789abcdef"
	const ping = "\x89\x82\x01\x02\x03\x04ik" // masked "hi"
	const pong = "\x8a\x02hi"
	ca, socket := relay(t, "localhost", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != clusterHost || r.TLS.ServerName != "localhost" || len(r.TLS.PeerCertificates) != 0 ||
			r.URL.RequestURI() != terminal || r.Header.Get("Cookie") != "" || r.Header.Get("CF-Access-Token") != "" ||
			r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Sec-WebSocket-Key") != handshakeNonce ||
			r.Header.Get("Sec-WebSocket-Version") != "13" {
			t.Error("incorrect relay TLS or handshake headers")
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer cli.fixture":
			if r.Header.Get("X-SBX-Request") != "1" || r.Header.Get("Origin") != "" || r.Header.Get("X-SBX-Web") != "" {
				t.Error("CLI handshake was treated as browser traffic")
			}
		case "Bearer web.fixture":
			if r.Header.Get("Origin") != clusterOrigin || r.Header.Get("X-SBX-Web") != "1" ||
				r.Header.Get("X-SBX-Request") != "" {
				t.Error("browser handshake origin or markers changed")
			}
		default:
			t.Error("missing relay authorization")
		}
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		fmt.Fprint(buf, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
			"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSet-Cookie: bad=discard\r\n\r\n")
		buf.Flush()
		frame := make([]byte, len(ping))
		if _, err := io.ReadFull(buf, frame); err != nil || string(frame) != ping {
			t.Error("missing WebSocket ping")
			return
		}
		io.WriteString(conn, pong)
	}))
	tr, err := clusterTransport(ca, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	front := httptest.NewServer(newEdge(tr, unexpected(t)))
	defer front.Close()
	for _, browserMode := range []bool{false, true} {
		r, err := http.NewRequest("GET", front.URL+terminal, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = publicHost
		r.Header = cli().Header
		if browserMode {
			r.Header = browser("GET").Header
			r.Header.Set("Origin", publicOrigin)
		}
		r.Header.Set("CF-Access-Token", "discard")
		upgrade(r)
		// Client.Timeout wraps the upgraded read/write stream in a read-only body.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := transport().RoundTrip(r.WithContext(ctx))
		if err != nil {
			t.Fatal("handshake failed")
		}
		defer resp.Body.Close()
		if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" ||
			resp.Header.Get("Content-Security-Policy") == "" || len(resp.Cookies()) != 0 {
			t.Fatalf("invalid handshake response (status %d)", resp.StatusCode)
		}
		stream, ok := resp.Body.(io.ReadWriteCloser)
		if !ok {
			t.Fatal("response did not upgrade")
		}
		if _, err := io.WriteString(stream, ping); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len(pong))
		if _, err := io.ReadFull(stream, reply); err != nil || string(reply) != pong {
			t.Fatal("missing WebSocket pong")
		}
		stream.Close()
	}
}
