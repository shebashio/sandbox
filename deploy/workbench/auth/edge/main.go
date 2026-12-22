// The edge listens only on the private container network. The ingress must
// terminate HTTPS and preserve the public Host, Origin and WebSocket upgrade.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

const (
	publicHost    = "sbx.example.org"
	publicOrigin  = "https://" + publicHost
	clusterHost   = "localhost:8443"
	clusterOrigin = "https://" + clusterHost
	listenAddr    = ":8080"
)

var quiet = log.New(io.Discard, "", 0)

func transport() *http.Transport {
	// A nil Proxy deliberately ignores HTTP(S)_PROXY, including for the
	// internal code exchange. Do not send either credential through a proxy.
	return &http.Transport{
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableCompression:     true,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  45 * time.Second,
		IdleConnTimeout:        time.Minute,
		MaxResponseHeaderBytes: 32 << 10,
	}
}

func clusterTransport(ca []byte, socket string) (*http.Transport, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid cluster CA")
	}
	t := transport()
	t.TLSClientConfig = &tls.Config{
		RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12,
	}
	dial := t.DialContext
	t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx, "unix", socket)
	}
	return t, nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func healthy() bool {
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1"+listenAddr+"/healthz", nil)
	if err != nil {
		return false
	}
	req.Host = publicHost
	client := http.Client{Transport: transport(), Timeout: 3 * time.Second, CheckRedirect: noRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func main() {
	check := flag.Bool("healthcheck", false, "check the local edge listener")
	flag.Parse()
	if *check {
		if !healthy() {
			os.Exit(1)
		}
		return
	}
	ca, err := os.ReadFile("/relay/ca.pem")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read cluster CA")
		os.Exit(1)
	}
	cluster, err := clusterTransport(ca, "/relay/cluster.sock")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot load cluster CA")
		os.Exit(1)
	}
	server := http.Server{
		Addr:              listenAddr,
		Handler:           newEdge(cluster, transport()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          quiet,
	}
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "edge listener stopped")
		os.Exit(1)
	}
}
