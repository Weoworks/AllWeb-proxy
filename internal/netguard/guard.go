// Package netguard blocks requests to private, loopback and link-local
// addresses so the proxy cannot be used to reach internal services (SSRF).
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

var ErrBlocked = errors.New("netguard: target address is not allowed")

var blockedNets = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "100::/64", "2001:db8::/32", "fc00::/7",
		"fe80::/10", "ff00::/8", "64:ff9b::/96",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// Guard validates and dials upstream connections.
type Guard struct {
	AllowPrivate bool
	dialer       net.Dialer
	resolver     *net.Resolver
}

func New(allowPrivate bool) *Guard {
	return &Guard{
		AllowPrivate: allowPrivate,
		dialer:       net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second},
		resolver:     net.DefaultResolver,
	}
}

// CheckIP reports whether ip may be dialled.
func (g *Guard) CheckIP(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("%w: empty address", ErrBlocked)
	}
	if g.AllowPrivate {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return fmt.Errorf("%w: %s", ErrBlocked, ip)
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return fmt.Errorf("%w: %s", ErrBlocked, ip)
		}
	}
	return nil
}

// CheckURL validates scheme, host and (when it is a literal) the address.
func (g *Guard) CheckURL(u *url.URL) error {
	if u == nil {
		return errors.New("netguard: nil url")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: scheme %q not supported", ErrBlocked, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in URL are not allowed", ErrBlocked)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: empty host", ErrBlocked)
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return g.CheckIP(ip)
	}
	if !g.AllowPrivate {
		lower := strings.ToLower(host)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
			lower == "metadata" || strings.HasSuffix(lower, ".internal") {
			return fmt.Errorf("%w: %s", ErrBlocked, host)
		}
	}
	return nil
}

// DialContext resolves the host, rejects blocked addresses and connects to a
// verified IP, which also defeats DNS rebinding between check and connect.
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := g.CheckIP(ip); err != nil {
			return nil, err
		}
		return g.dialer.DialContext(ctx, network, addr)
	}
	addrs, err := g.resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("netguard: no address for %s", host)
	}
	var lastErr error
	for _, a := range addrs {
		if err := g.CheckIP(a.IP); err != nil {
			lastErr = err
			continue
		}
		conn, derr := g.dialer.DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = ErrBlocked
	}
	return nil, lastErr
}
