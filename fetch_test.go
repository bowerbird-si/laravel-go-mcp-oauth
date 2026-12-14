package mcpoauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPublicIP(t *testing.T) {
	for _, raw := range []string{
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.0", "100.127.255.255", "127.0.0.1",
		"169.254.169.254", "172.16.0.0", "172.31.255.255", "192.0.0.9", "192.0.2.1",
		"192.88.99.1", "192.168.0.1", "198.18.0.0", "198.19.255.255", "198.51.100.1",
		"203.0.113.1", "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::8.8.8.8", "::ffff:127.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b:1::808:808",
		"2001::1", "2001:1ff::1", "2001:db8::1", "2002:a00:1::", "3fff:fff::1", "4000::1",
		"fc00::1", "fd00::1", "fe80::1", "ff02::1", "2606:4700:4700::1111%eth0",
	} {
		if IsPublicIP(netip.MustParseAddr(raw)) {
			t.Errorf("accepted non-public %s", raw)
		}
	}
	for _, raw := range []string{
		"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0",
		"192.0.1.1", "198.17.255.255", "198.20.0.0", "::ffff:8.8.8.8", "64:ff9b::808:808", "2001:200::1",
		"2002:808:808::", "2606:4700:4700::1111", "3fff:1000::1",
	} {
		if !IsPublicIP(netip.MustParseAddr(raw)) {
			t.Errorf("refused public %s", raw)
		}
	}
	if IsPublicIP(netip.Addr{}) {
		t.Error("zero address accepted")
	}
}

func TestFetchableURL(t *testing.T) {
	for _, raw := range []string{
		"/metadata", "http://client.example/metadata", "https:///metadata", "https://",
		"https://client.example:8443/metadata", "https://client.example:bad/metadata", "https://client.example:/metadata",
		"https://user@client.example/metadata", "https://user:password@client.example/metadata", "https://@client.example/metadata",
		"https://client.example\\metadata", "https://local\nhost/metadata", "https://LOCALHOST./metadata",
		"https://foo.localhost/metadata", "https://desk.local./metadata", "https://node.internal/metadata",
		"https://device.home.arpa./metadata", "https://home.arpa/metadata", "https://127.0.0.1/metadata",
		"https://169.254.169.254/metadata", "https://[::1]/metadata", "https://[::ffff:127.0.0.1]/metadata",
		"https://2130706433/metadata", "https://0x7f000001/metadata", "https://0177.0.0.1/metadata",
		"https://127.0.0.1./metadata", "https://[::1%25lo]/metadata", "https://client.example/a b",
	} {
		if IsFetchableURL(raw) {
			t.Errorf("allowed unsafe URL %q", raw)
		}
	}
	for _, raw := range []string{"https://client.example/metadata", "https://client.example.:443/metadata",
		"HTTPS://notlocalhost.example/metadata", "https://client.example/metadata@v1", "https://8.8.8.8/metadata",
		"https://[2606:4700:4700::1111]:443/metadata"} {
		if !IsFetchableURL(raw) {
			t.Errorf("refused public HTTPS URL %q", raw)
		}
	}
}

type resolverFunc func(context.Context, string, string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func fixedResolver(addrs ...string) Resolver {
	return resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		var parsed []netip.Addr
		for _, addr := range addrs {
			parsed = append(parsed, netip.MustParseAddr(addr))
		}
		return parsed, nil
	})
}

func TestFetcherFiltersAndPinsDNS(t *testing.T) {
	var resolutions, dials atomic.Int32
	resolver := resolverFunc(func(_ context.Context, network, host string) ([]netip.Addr, error) {
		resolutions.Add(1)
		if host != "client.example" || network != "ip" {
			t.Errorf("unexpected lookup %q %q", network, host)
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("8.8.8.8")}, nil
	})
	dial := func(_ context.Context, _, endpoint string) (net.Conn, error) {
		dials.Add(1)
		if endpoint != "8.8.8.8:443" {
			t.Errorf("dial was not pinned to the checked public address: %s", endpoint)
		}
		return nil, errors.New("synthetic connection failure")
	}
	documents := newHTTPDocuments(resolver, dial, &tls.Config{MinVersion: tls.VersionTLS12})
	if _, err := documents.Get(t.Context(), documentURL); err != ErrFetchTransient {
		t.Errorf("dial failure classified as %v", err)
	}
	if resolutions.Load() != 1 || dials.Load() != 1 {
		t.Errorf("wanted one lookup and one pinned dial, got %d and %d", resolutions.Load(), dials.Load())
	}
}

func TestFetcherNeverDialsNonPublic(t *testing.T) {
	idx := new(atomic.Int32)
	dial := func(context.Context, string, string) (net.Conn, error) {
		idx.Add(1)
		return nil, errors.New("unexpected dial")
	}
	ctx := t.Context()
	for _, resolver := range []Resolver{
		fixedResolver("127.0.0.1", "::1", "10.0.0.1"), fixedResolver(),
		resolverFunc(func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", "localhost")
		}),
	} {
		fetch := newHTTPDocuments(resolver, dial, &tls.Config{MinVersion: tls.VersionTLS12})
		if _, err := fetch.Get(ctx, documentURL); err != ErrFetchRefused {
			t.Errorf("non-public DNS result returned %v", err)
		}
	}
	for _, raw := range []string{"https://127.0.0.1:443/metadata", "https://127.0.0.1:9999/metadata"} {
		if _, err := NewHTTPDocuments().Get(ctx, raw); err != ErrFetchRefused {
			t.Errorf("non-public literal %q returned %v", raw, err)
		}
	}
	if idx.Load() != 0 {
		t.Error("attempted a connection to a non-public address")
	}
}

func TestFakeDocuments(t *testing.T) {
	fake := NewFakeDocuments()
	shared := fake
	if _, err := shared.Get(t.Context(), documentURL); err != ErrFetchPermanent {
		t.Errorf("unknown fixture returned %v", err)
	}
	input := []byte("{}")
	fake.Set(documentURL, input, nil)
	input[0] = '!'
	data, err := shared.Get(t.Context(), documentURL)
	if err != nil || string(data) != "{}" {
		t.Fatalf("stored fixture was not copied: %q, %v", data, err)
	}
	data[0] = '!'
	if data, err := fake.Get(t.Context(), documentURL); err != nil || string(data) != "{}" {
		t.Errorf("returned fixture was not copied: %q, %v", data, err)
	}
	fake.Set(documentURL, nil, ErrFetchTransient)
	if _, err := shared.Get(t.Context(), documentURL); err != ErrFetchTransient {
		t.Errorf("updated response returned %v", err)
	}
}

func TestHTTPDocumentResponses(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\n"
	const stream = ok + "Connection: close\r\n\r\n"
	full := "{}" + strings.Repeat(" ", MaxDocumentBytes-2)
	for _, tc := range []struct {
		name, wire, want string
		err              error
	}{
		{"created", "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}", "", ErrFetchPermanent},
		{"redirect", "HTTP/1.1 302 Found\r\nLocation: https://target.example/metadata\r\n\r\n", "", ErrFetchPermanent},
		{"malformed redirect", "HTTP/1.1 302 Found\r\nLocation: %q\r\n\r\n", "", ErrFetchPermanent},
		{"not found", "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}", "", ErrFetchPermanent},
		{"unavailable", "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\n{}", "", ErrFetchTransient},
		{"oversized length", fmt.Sprintf("%sContent-Length: %d\r\n\r\n", ok, MaxDocumentBytes+1), "", ErrFetchPermanent},
		{"bad length", ok + "Content-Length: -1\r\n\r\n", "", ErrFetchPermanent},
		{"conflicting length", ok + "Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}", "", ErrFetchPermanent},
		{"bad length list", ok + "Content-Length: 2, 10241\r\n\r\n{}", "", ErrFetchPermanent},
		{"duplicate lengths", ok + "Content-Length: 2, 2\r\nContent-Length: 2\r\n\r\n{}", "{}", nil},
		{"ambiguous framing", ok + "Transfer-Encoding: chunked\r\nContent-Length: 10241\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "", ErrFetchPermanent},
		{"unsupported gzip", ok + "Transfer-Encoding: gzip\r\n\r\n{}", "", ErrFetchPermanent},
		{"unsupported identity", ok + "Transfer-Encoding: identity\r\n\r\n{}", "", ErrFetchPermanent},
		{"non-HTTP transfer whitespace", ok + "Transfer-Encoding: chunked\u00a0\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "", ErrFetchPermanent},
		{"empty transfer encoding", ok + "Transfer-Encoding: \r\n\r\n{}", "", ErrFetchPermanent},
		{"chunked list", ok + "Transfer-Encoding: chunked, chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "", ErrFetchPermanent},
		{"repeated headers", ok + "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "", ErrFetchPermanent},
		{"mixed case chunked", ok + "Transfer-Encoding: ChUnKeD \t\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "{}", nil},
		{"valid chunked", ok + "Transfer-Encoding: chunked\r\n\r\n1\r\n \r\n2\r\n{}\r\n0\r\n\r\n", " {}", nil},
		{"informational before final", "HTTP/1.1 103 Early Hints\r\n\r\n" + stream + "{}", "{}", nil},
		{"informational transfer encoding", "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: gzip\r\n\r\n" + stream + "{}", "", ErrFetchPermanent},
		{"informational chunked", "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\n" + stream + "{}", "", ErrFetchPermanent},
		{"informational content length", "HTTP/1.1 103 Early Hints\r\nContent-Length: 2\r\n\r\n" + stream + "{}", "", ErrFetchPermanent},
		{"short sized body", ok + "Content-Length: 10\r\n\r\n{}", "", ErrFetchTransient},
		{"maximum streamed", stream + full, full, nil},
		{"oversized streamed", stream + full + " ", "", ErrFetchPermanent},
		{"object with whitespace", stream + " \t\r\n{}\n", " \t\r\n{}\n", nil},
		{"empty", stream, "", ErrFetchPermanent},
		{"only whitespace", stream + " \r\n", "", ErrFetchPermanent},
		{"HTML", stream + "<html>", "", ErrFetchPermanent},
		{"array", stream + "[]", "", ErrFetchPermanent},
		{"NUL", stream + "\x00{}", "", ErrFetchPermanent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			documents := wireDocuments(t, tc.wire)
			data, err := documents.Get(t.Context(), "https://example.com/metadata")
			if err != tc.err || string(data) != tc.want {
				t.Fatalf("Get returned %d bytes and %v, want %d bytes and %v", len(data), err, len(tc.want), tc.err)
			}
		})
	}
}

func wireDocuments(t *testing.T, wire string) *HTTPDocuments {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.URL.Path != "/metadata" || r.Method != "GET" ||
			r.Header.Get("Accept") != "application/json" || r.Header.Get("Accept-Encoding") != "identity" || !r.Close {
			t.Errorf("unexpected wire request: %s %s %s %v", r.Method, r.Host, r.URL.Path, r.Header)
		}
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if _, err := buf.WriteString(wire); err != nil {
			t.Error(err)
			return
		}
		if err := buf.Flush(); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "8.8.8.8:443" {
			t.Errorf("unexpected dial %q", addr)
			return nil, errors.New("unexpected dial endpoint")
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	resolver := resolverFunc(func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host != "example.com" {
			t.Errorf("unexpected lookup for %q", host)
			return nil, errors.New("unexpected resolver hostname")
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	})
	return newHTTPDocuments(resolver, dial, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
}
