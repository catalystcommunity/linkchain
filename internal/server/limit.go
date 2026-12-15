package server

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// rateLimit counts the begin-login calls of each client IP (section 8.4):
// at most startsInMinute in each minute and startsInHour in each hour, in
// sliding windows. The counts are in the process: linkchain runs one
// replica (section 13).
type rateLimit struct {
	mu     sync.Mutex
	starts map[netip.Addr][]time.Time // the starts of the last hour, oldest first
	swept  time.Time
}

// allow records a start of ip at now and reports whether it is within the
// limits. A refused start does not count.
func (l *rateLimit) allow(ip netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.starts == nil {
		l.starts = map[netip.Addr][]time.Time{}
	}
	// Each hour, forget the addresses with no start in the last hour.
	if now.Sub(l.swept) >= time.Hour {
		for a, ts := range l.starts {
			if now.Sub(ts[len(ts)-1]) >= time.Hour {
				delete(l.starts, a)
			}
		}
		l.swept = now
	}
	ts := l.starts[ip]
	for len(ts) > 0 && now.Sub(ts[0]) >= time.Hour {
		ts = ts[1:]
	}
	inMinute := 0
	for _, t := range ts {
		if now.Sub(t) < time.Minute {
			inMinute++
		}
	}
	if len(ts) >= startsInHour || inMinute >= startsInMinute {
		l.starts[ip] = ts
		return false
	}
	l.starts[ip] = append(ts, now)
	return true
}

type clientIPKey struct{}

// withClientIP puts the client IP of each request in its context.
func (s *Service) withClientIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r, s.cfg.TrustedProxies)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPKey{}, ip)))
	})
}

// clientIPFrom gives the client IP of the request of ctx. An unknown
// address is the zero address: all such requests count as one client.
func clientIPFrom(ctx context.Context) netip.Addr {
	ip, _ := ctx.Value(clientIPKey{}).(netip.Addr)
	return ip
}

// clientIP is the address of the peer. When the peer is a trusted proxy,
// it is the rightmost address of X-Forwarded-For that is not a trusted
// proxy (section 8.4): a client can put any address on the left, but each
// trusted proxy appends the address of its own peer. When all addresses are
// trusted, or an address does not parse, it is the last trusted one.
func clientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := ap.Addr().Unmap()
	if !isTrusted(ip, trusted) {
		return ip
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return ip
		}
		ip = a.Unmap()
		if !isTrusted(ip, trusted) {
			return ip
		}
	}
	return ip
}

func isTrusted(ip netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
