package csrf

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Headers used by reverse proxies to describe the client-facing request. A
// TLS-terminating proxy forwards an ordinary HTTP request to the application,
// so r.TLS alone cannot tell us which scheme the browser used. These headers
// carry that missing piece of the request origin.
const (
	headerForwarded       = "Forwarded"
	headerXForwardedHost  = "X-Forwarded-Host"
	headerXForwardedPort  = "X-Forwarded-Port"
	headerXForwardedProto = "X-Forwarded-Proto"
	headerXForwardedSSL   = "X-Forwarded-Ssl"
)

// requestOrigin reconstructs the origin at which the client made the request.
// The origin is the scheme and authority (host and optional port), not the
// path or query of r.URL.
func requestOrigin(r *http.Request) *url.URL {
	return &url.URL{
		Scheme: requestScheme(r),
		Host:   requestHost(r),
	}
}

// requestScheme returns the scheme used by the client, independently of how
// the request reached this process. Explicit context markers win, followed by
// a direct TLS connection. When a proxy terminates TLS, the forwarded protocol
// is the only reliable signal; without one, the request URL and finally a
// loopback/development host are used to distinguish proxy, origin and
// development requests.
func requestScheme(r *http.Request) string {
	if r == nil {
		return "https"
	}

	if plaintext, ok := contextBool(r, PlaintextHTTPContextKey); ok && plaintext {
		return "http"
	}
	if tls, ok := contextBool(r, TLSHTTPContextKey); ok && tls {
		return "https"
	}

	// A request that completed a TLS handshake with this process is HTTPS even
	// if a forwarded header claims otherwise.
	if r.TLS != nil {
		return "https"
	}

	if proto := forwardedProto(r); proto != "" {
		return proto
	}

	if r.URL != nil {
		if scheme := normalizeScheme(r.URL.Scheme); isHTTPScheme(scheme) {
			// An explicitly http URL can describe the proxy hop while the
			// browser-facing Origin or Referer identifies an https page for
			// the same host.
			if scheme == "http" {
				if external := schemeForSameHost(r.Header.Get("Origin"), requestHost(r)); external == "https" {
					return external
				}
				if external := schemeForSameHost(r.Referer(), requestHost(r)); external == "https" {
					return external
				}
			}
			return scheme
		}
	}

	// Local development servers normally speak plain HTTP. Requiring a
	// Referer on them rejects ordinary same-origin form posts while adding no
	// protection, because there is no TLS-terminating hop to protect.
	if isLocalHost(requestHost(r)) {
		return "http"
	}
	if isLocalHost(r.RemoteAddr) {
		return "http"
	}

	// Default to the safe assumption: the application is either served over
	// TLS or is behind a proxy that failed to set a forwarded protocol.
	return "https"
}

// requestHost returns the authority used by the client. A reverse proxy may
// preserve the public Host header or may replace it with an internal address
// and expose the original authority through X-Forwarded-Host.
func requestHost(r *http.Request) string {
	if r == nil {
		return ""
	}

	host := ""
	if forwarded := forwardedHost(r); forwarded != "" {
		if _, _, ok := splitHost(forwarded); ok {
			host = forwarded
			if port := forwardedPort(r); port != "" && !hostHasPort(host) {
				if hostname, _, ok := splitHost(host); ok {
					withPort := net.JoinHostPort(hostname, port)
					if _, _, ok := splitHost(withPort); ok {
						host = withPort
					}
				}
			}
		} else if r.Host != "" {
			host = r.Host
		} else if r.URL != nil {
			host = r.URL.Host
		}
	} else if r.Host != "" {
		host = r.Host
	} else if r.URL != nil {
		host = r.URL.Host
	}

	return strings.TrimSpace(host)
}

// forwardedProto extracts the client-facing protocol from Forwarded or the
// X-Forwarded-* headers. Only http and https are accepted.
func forwardedProto(r *http.Request) string {
	if r == nil {
		return ""
	}

	if proto := forwardedParameter(r.Header.Get(headerForwarded), "proto"); proto != "" {
		if scheme := normalizeScheme(proto); isHTTPScheme(scheme) {
			return scheme
		}
	}

	if proto := firstHeaderValue(r.Header.Get(headerXForwardedProto)); proto != "" {
		if scheme := normalizeScheme(proto); isHTTPScheme(scheme) {
			return scheme
		}
	}

	switch strings.ToLower(strings.TrimSpace(r.Header.Get(headerXForwardedSSL))) {
	case "on", "1", "true":
		return "https"
	case "off", "0", "false":
		return "http"
	}

	return ""
}

// forwardedHost extracts the client-facing authority from Forwarded or
// X-Forwarded-Host.
func forwardedHost(r *http.Request) string {
	if r == nil {
		return ""
	}

	if host := forwardedParameter(r.Header.Get(headerForwarded), "host"); host != "" {
		return host
	}

	return firstHeaderValue(r.Header.Get(headerXForwardedHost))
}

func forwardedPort(r *http.Request) string {
	if r == nil {
		return ""
	}

	if port := forwardedParameter(r.Header.Get(headerForwarded), "port"); port != "" {
		return port
	}

	return firstHeaderValue(r.Header.Get(headerXForwardedPort))
}

// forwardedParameter returns the value of the named parameter in the first
// Forwarded element. Proxies prepend their own element, so the first element
// is the one closest to the client.
func forwardedParameter(header, parameter string) string {
	if header == "" {
		return ""
	}

	for _, element := range strings.Split(firstHeaderValue(header), ",") {
		for _, pair := range strings.Split(element, ";") {
			parts := strings.SplitN(strings.TrimSpace(pair), "=", 2)
			if len(parts) != 2 || !strings.EqualFold(strings.TrimSpace(parts[0]), parameter) {
				continue
			}
			return strings.Trim(strings.TrimSpace(parts[1]), `"`)
		}
	}

	return ""
}

func firstHeaderValue(value string) string {
	if value == "" {
		return ""
	}
	return strings.TrimSpace(strings.Split(value, ",")[0])
}

// schemeForSameHost returns the header's scheme when the header describes the
// same authority as requestHost.
func schemeForSameHost(header, requestHost string) string {
	if header == "" || requestHost == "" {
		return ""
	}

	u, err := url.Parse(header)
	if err != nil || u.Host == "" {
		return ""
	}

	scheme := normalizeScheme(u.Scheme)
	if !isHTTPScheme(scheme) {
		return ""
	}

	requestKey, ok := canonicalHostKey(requestHost, scheme)
	if !ok {
		return ""
	}
	headerKey, ok := canonicalHostKey(u.Host, scheme)
	if !ok || requestKey != headerKey {
		return ""
	}

	return scheme
}

// sameOrigin reports whether a and b have the same scheme, host and effective
// port. Schemes and host names are case-insensitive and the default port for
// the scheme is ignored.
func sameOrigin(a, b *url.URL) bool {
	keyA, okA := originKey(a)
	keyB, okB := originKey(b)
	return okA && okB && keyA == keyB
}

// originKey canonicalizes a URL to a scheme://host[:port] key.
func originKey(u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}

	scheme := normalizeScheme(u.Scheme)
	if !isHTTPScheme(scheme) || u.Host == "" || u.User != nil {
		return "", false
	}

	host, ok := canonicalHostKey(u.Host, scheme)
	if !ok {
		return "", false
	}

	return scheme + "://" + host, true
}

// canonicalHostKey normalizes an authority for comparison. It rejects userinfo
// and paths, lower-cases the host name and drops the scheme's default port.
func canonicalHostKey(host, scheme string) (string, bool) {
	hostname, port, ok := splitHost(host)
	if !ok {
		return "", false
	}

	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if defaultPort(normalizeScheme(scheme)) == port {
		port = ""
	}

	if port == "" {
		return hostname, true
	}
	return net.JoinHostPort(hostname, port), true
}

// splitHost parses an authority without interpreting it as a URL path.
func splitHost(host string) (hostname, port string, ok bool) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", "", false
	}

	u, err := url.Parse("//" + host)
	if err != nil || u.Host == "" || u.User != nil {
		return "", "", false
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}

	hostname = u.Hostname()
	if hostname == "" {
		return "", "", false
	}

	return hostname, u.Port(), true
}

func hostHasPort(host string) bool {
	_, port, ok := splitHost(host)
	return ok && port != ""
}

// isTrustedOrigin reports whether the parsed Origin or Referer host matches
// one of the configured trusted hosts. The TrustedOrigins option historically
// accepts bare host names (for example "ui.example.com"), so absolute URLs are
// deliberately not interpreted as trusted entries here.
func isTrustedOrigin(trusted []string, u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}

	requestHost, ok := canonicalHostKey(u.Host, normalizeScheme(u.Scheme))
	if !ok {
		return false
	}

	for _, entry := range trusted {
		entry = strings.TrimSpace(entry)
		if entry == "" || strings.Contains(entry, "://") {
			continue
		}
		if strings.ContainsAny(entry, "/?#*@") {
			continue
		}

		trustedHost, ok := canonicalTrustedHost(entry)
		if ok && trustedHost == requestHost {
			return true
		}
	}

	return false
}

// canonicalTrustedHost normalizes a bare host from TrustedOrigins. A bare host
// does not carry a scheme, so both scheme-default ports are treated as
// equivalent to no port.
func canonicalTrustedHost(entry string) (string, bool) {
	hostname, port, ok := splitHost(entry)
	if !ok {
		return "", false
	}

	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if port == "80" || port == "443" {
		port = ""
	}

	if port == "" {
		return hostname, true
	}
	return net.JoinHostPort(hostname, port), true
}

func normalizeScheme(scheme string) string {
	return strings.ToLower(strings.TrimSpace(scheme))
}

func defaultPort(scheme string) string {
	switch scheme {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func isHTTPScheme(scheme string) bool {
	return scheme == "http" || scheme == "https"
}

func contextBool(r *http.Request, key contextKey) (bool, bool) {
	if r == nil {
		return false, false
	}
	value, ok := r.Context().Value(key).(bool)
	return value, ok
}

func isLocalHost(host string) bool {
	hostname, _, ok := splitHost(host)
	if !ok {
		return false
	}

	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") {
		return true
	}

	if ip := net.ParseIP(hostname); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}

	return false
}
