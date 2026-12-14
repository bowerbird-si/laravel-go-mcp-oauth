package mcpoauth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxDocumentHeaderBytes = 32 * 1024
	documentTimeout        = 5 * time.Second
)

// DocumentFetcher retrieves the raw bytes of a client metadata document.
type DocumentFetcher interface {
	Get(ctx context.Context, rawURL string) ([]byte, error)
}

// Resolver resolves IP addresses for the checked HTTPS dialer. A net.Resolver satisfies this interface.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// HTTPDocuments fetches client metadata over HTTPS using checked and pinned addresses.
// Its zero value uses the system resolver.
type HTTPDocuments struct {
	client *http.Client
}

// NewHTTPDocuments creates a fetcher with the system resolver.
func NewHTTPDocuments() *HTTPDocuments {
	return NewHTTPDocumentsWithResolver(net.DefaultResolver)
}

// NewHTTPDocumentsWithResolver creates a fetcher with the supplied resolver.
// A nil resolver uses the system resolver.
func NewHTTPDocumentsWithResolver(resolver Resolver) *HTTPDocuments {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dialer := &net.Dialer{}
	return newHTTPDocuments(resolver, dialer.DialContext, &tls.Config{MinVersion: tls.VersionTLS12})
}

type dialContextFunc func(context.Context, string, string) (net.Conn, error)

func newHTTPDocuments(resolver Resolver, dial dialContextFunc, tlsConfig *tls.Config) *HTTPDocuments {
	pinnedDial := func(ctx context.Context, network, endpoint string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil || port == "" || nondefaultPort(port, 443) != "" || isLocalDNSName(host) {
			return nil, ErrFetchRefused
		}
		var addresses []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addresses = []netip.Addr{ip}
		} else {
			addresses, err = resolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
		}
		dialErr := ErrFetchRefused
		for _, address := range addresses {
			if IsPublicIP(address) {
				conn, err := dial(ctx, network, net.JoinHostPort(address.Unmap().String(), "443"))
				if err == nil {
					return conn, nil
				}
				dialErr = err
			}
		}
		return nil, dialErr
	}

	transport := &http.Transport{
		Proxy: nil, DisableCompression: true, DisableKeepAlives: true,
		MaxResponseHeaderBytes: maxDocumentHeaderBytes, TLSClientConfig: tlsConfig,
		DialContext: pinnedDial,
	}
	// Inspect Content-Length on the wire. The standard transport removes the field
	// when Transfer-Encoding is present and rejects legal comma-separated duplicates.
	// Use HTTP/1.1 so the check can run after TLS and before net/http parses the response.
	transport.DialTLSContext = func(ctx context.Context, network, endpoint string) (net.Conn, error) {
		// The transport can detach the dial context from request cancellation.
		ctx, cancel := context.WithTimeout(ctx, documentTimeout)
		defer cancel()
		conn, err := transport.DialContext(ctx, network, endpoint)
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(endpoint)
		config := tlsConfig.Clone()
		config.ServerName = host
		config.NextProtos = []string{"http/1.1"}
		tlsConn := tls.Client(conn, config)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return &metadataConn{Conn: tlsConn, reader: bufio.NewReaderSize(tlsConn, maxDocumentHeaderBytes)}, nil
	}
	return &HTTPDocuments{client: &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       documentTimeout,
	}}
}

var defaultHTTPDocuments = NewHTTPDocuments()

// Get fetches a metadata document subject to the public-address, time, size, and response policy.
func (d *HTTPDocuments) Get(ctx context.Context, rawURL string) ([]byte, error) {
	if !IsFetchableURL(rawURL) {
		return nil, ErrFetchRefused
	}
	client := d.client
	if client == nil {
		client = defaultHTTPDocuments.client
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, ErrFetchPermanent
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "laravel-go-mcp-oauth/"+Version)
	response, err := client.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, ErrFetchRefused):
			return nil, ErrFetchRefused
		case errors.Is(err, ErrFetchPermanent):
			return nil, ErrFetchPermanent
		default:
			return nil, ErrFetchTransient
		}
	}
	defer response.Body.Close()
	return readDocument(response)
}

func readDocument(response *http.Response) ([]byte, error) {
	switch {
	case response.StatusCode >= 500 && response.StatusCode <= 599:
		return nil, ErrFetchTransient
	case response.StatusCode != http.StatusOK:
		return nil, ErrFetchPermanent
	}
	if _, _, err := contentLength(response.Header); err != nil || response.ContentLength > MaxDocumentBytes {
		return nil, ErrFetchPermanent
	}

	body := make([]byte, 0, MaxDocumentBytes)
	var buffer [4096]byte
	startsWithObject := false
	for {
		n, err := response.Body.Read(buffer[:min(len(buffer), MaxDocumentBytes+1-len(body))])
		if n > MaxDocumentBytes-len(body) {
			return nil, ErrFetchPermanent
		}
		if !startsWithObject {
			if first := bytes.TrimLeft(buffer[:n], " \t\r\n"); len(first) > 0 {
				if first[0] != '{' {
					return nil, ErrFetchPermanent
				}
				startsWithObject = true
			}
		}
		body = append(body, buffer[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrFetchTransient
		}
	}
	if !startsWithObject {
		return nil, ErrFetchPermanent
	}
	return body, nil
}

func contentLength(headers http.Header) (length uint64, present bool, err error) {
	for _, header := range headers.Values("Content-Length") {
		for part := range strings.SplitSeq(header, ",") {
			n, err := strconv.ParseUint(strings.Trim(part, " \t"), 10, 64)
			if err != nil || n > MaxDocumentBytes || present && n != length {
				return 0, false, ErrFetchPermanent
			}
			length, present = n, true
		}
	}
	return length, present, nil
}

// metadataConn checks response headers before the transport applies HTTP framing rules.
type metadataConn struct {
	net.Conn
	reader  *bufio.Reader
	header  bytes.Reader
	started bool
}

func (c *metadataConn) Read(p []byte) (int, error) {
	if !c.started {
		c.started = true
		if err := c.readHeaders(); err != nil {
			return 0, err
		}
	}
	if c.header.Len() != 0 {
		return c.header.Read(p)
	}
	return c.reader.Read(p)
}

func (c *metadataConn) readHeaders() error {
	var wire, checked bytes.Buffer
	remaining := maxDocumentHeaderBytes
	for {
		line, err := c.reader.ReadSlice('\n')
		if len(line) > remaining || err == bufio.ErrBufferFull {
			return ErrFetchPermanent
		}
		if err != nil {
			return err
		}
		remaining -= len(line)
		wire.Write(line)
		if !bytes.Equal(line, []byte("\r\n")) && !bytes.Equal(line, []byte("\n")) {
			continue
		}
		reader := textproto.NewReader(bufio.NewReader(&wire))
		status, err := reader.ReadLine()
		if err != nil {
			return ErrFetchPermanent
		}
		protocol, rest, _ := strings.Cut(status, " ")
		codeText, _, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
		code, codeErr := strconv.Atoi(codeText)
		if _, _, valid := http.ParseHTTPVersion(protocol); !valid || codeErr != nil || len(codeText) != 3 || code < 100 {
			return ErrFetchPermanent
		}
		if code >= 500 && code <= 599 {
			return ErrFetchTransient
		}
		informational := code >= 100 && code < 200 && code != 101
		if code != http.StatusOK && !informational {
			// Classify the status before net/http parses Location or body framing.
			return ErrFetchPermanent
		}
		headers, err := reader.ReadMIMEHeader()
		if err != nil {
			return ErrFetchPermanent
		}
		header := http.Header(headers)
		if informational && (len(header.Values("Transfer-Encoding")) > 0 || len(header.Values("Content-Length")) > 0) {
			return ErrFetchPermanent
		}
		if code == http.StatusOK {
			length, present, err := contentLength(header)
			encodings := header.Values("Transfer-Encoding")
			if err != nil || len(encodings) > 1 || len(encodings) == 1 &&
				(present || !asciiEqualFold(strings.Trim(encodings[0], " \t"), "chunked")) {
				return ErrFetchPermanent
			}
			if present {
				header.Set("Content-Length", strconv.FormatUint(length, 10))
			}
		}
		checked.WriteString(status + "\r\n")
		if err := header.Write(&checked); err != nil {
			return ErrFetchPermanent
		}
		checked.WriteString("\r\n")
		if informational {
			wire.Reset()
			continue
		}
		c.header.Reset(checked.Bytes())
		return nil
	}
}

// IsFetchableURL checks the URL and any IP literal before attempting DNS resolution.
func IsFetchableURL(raw string) bool {
	u, ok := parseHTTPSURL(raw)
	if !ok || !httpsDefaultPort(u) {
		return false
	}
	host := u.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		return IsPublicIP(address)
	}
	return !isLocalDNSName(host)
}

func isLocalDNSName(host string) bool {
	host = strings.ToLower(strings.TrimRight(host, "."))
	for _, suffix := range []string{"localhost", "local", "internal", "home.arpa"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

var blockedIPv4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var (
	nat64       = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour   = netip.MustParsePrefix("2002::/16")
	globalIPv6  = netip.MustParsePrefix("2000::/3")
	blockedIPv6 = [...]netip.Prefix{
		netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("3fff::/20"),
	}
)

// IsPublicIP reports whether an address is eligible for a public HTTPS connection.
// IPv4-mapped, well-known NAT64, and 6to4 addresses are checked against the embedded IPv4 address.
func IsPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	switch {
	case nat64.Contains(ip):
		raw := ip.As16()
		ip = netip.AddrFrom4([4]byte(raw[12:16]))
	case sixToFour.Contains(ip):
		raw := ip.As16()
		ip = netip.AddrFrom4([4]byte(raw[2:6]))
	}
	if ip.Is4() {
		for _, prefix := range blockedIPv4 {
			if prefix.Contains(ip) {
				return false
			}
		}
		return true
	}
	for _, prefix := range blockedIPv6 {
		if prefix.Contains(ip) {
			return false
		}
	}
	return globalIPv6.Contains(ip)
}

// FakeDocuments is a concurrent in-memory document fetcher for tests. An unknown URL returns ErrFetchPermanent.
type FakeDocuments struct {
	mu        sync.RWMutex
	responses map[string]fakeDocument
}

type fakeDocument struct {
	body []byte
	err  error
}

// NewFakeDocuments creates an empty in-memory fetcher.
func NewFakeDocuments() *FakeDocuments { return &FakeDocuments{} }

// Set replaces the response for an exact URL. It copies body before storing it.
func (f *FakeDocuments) Set(rawURL string, body []byte, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.responses == nil {
		f.responses = make(map[string]fakeDocument)
	}
	f.responses[rawURL] = fakeDocument{body: bytes.Clone(body), err: err}
}

// Get returns a copy of the stored bytes or the configured error.
func (f *FakeDocuments) Get(_ context.Context, rawURL string) ([]byte, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	response, ok := f.responses[rawURL]
	if !ok {
		return nil, ErrFetchPermanent
	}
	return bytes.Clone(response.body), response.err
}
