// Command linkchain is the linkchain server. It serves GET /healthz and GET
// /readyz (docs/design.md section 14), the sign-in (section 8): the
// TokenService at /rpc/, and /login/start, /login/forget, and /login/callback, and the key
// routes /jwks/<audience>.json and /.well-known/jwks.json (section 4.3). Its
// configuration is the LINKCHAIN_* variables of section 13; secrets come
// from files.
// "linkchain keygen --alg ML-DSA-44|EdDSA [--aud AUDIENCE] --out FILE"
// writes a new signing key file and prints its kid; an EdDSA key needs the
// audience that it signs for.
// "linkchain grant-role --database-url-file FILE --subject S --role R" adds
// one role in the database (granted_by "bootstrap"), so the first admin can
// get linkchain.admin before any admin exists.
// "linkchain allow-domain --database-url-file FILE --audience A --domain D"
// adds one domain to allowed_domains of an audience in the database, so the
// first admin can sign in before any admin can call put-audience.
// LINKCHAIN_BOOTSTRAP_DOMAINS does the same for the audience linkchain at
// start, only while its allowed_domains is empty.
// "linkchain import-magi --from-url-file FILE [--database-url-file FILE]"
// copies the roles and machines of Magi's identity database (section 12.3,
// step 3). With LINKCHAIN_LEGACY_KEYS and LINKCHAIN_LEGACY_UNTIL, a renewal
// also takes a magi1. token of an imported machine (step 5).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/catalystcommunity/linkchain/internal/linkkeys"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/token"
)

const defaultListen = ":8080"

func main() {
	if len(os.Args) > 1 {
		if err := command(os.Args[1:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "linkchain:", err)
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signalContext()
	defer stop()
	if err := run(ctx, os.Getenv, log); err != nil {
		log.Error("linkchain stopped", "err", err)
		os.Exit(1)
	}
}

// signalContext ends when the process gets SIGTERM or SIGINT.
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
}

// listenAddr is LINKCHAIN_LISTEN, or :8080 when it is empty.
func listenAddr(getenv func(string) string) string {
	if a := getenv("LINKCHAIN_LISTEN"); a != "" {
		return a
	}
	return defaultListen
}

// config is the configuration of section 13.
type config struct {
	listen      string
	databaseURL string
	runtime     linkkeys.Runtime
	// signin is the sign-in configuration with no database, LinkKeys
	// client, or log yet.
	signin server.Config
	// bootstrapDomains (LINKCHAIN_BOOTSTRAP_DOMAINS) go into allowed_domains
	// of the audience linkchain at start when it has none.
	bootstrapDomains []string
}

// loadConfig reads the LINKCHAIN_* variables and the files that they name.
func loadConfig(getenv func(string) string) (config, error) {
	c := config{listen: listenAddr(getenv)}
	for _, v := range []string{"LINKCHAIN_PUBLIC_URL", "LINKCHAIN_DATABASE_URL", "LINKCHAIN_KEYS_DIR",
		"LINKCHAIN_SIGNING_KIDS", "LINKCHAIN_LINKKEYS_RUNTIME"} {
		if getenv(v) == "" {
			return c, fmt.Errorf("%s is required", v)
		}
	}
	c.signin.PublicURL = getenv("LINKCHAIN_PUBLIC_URL")
	c.databaseURL = getenv("LINKCHAIN_DATABASE_URL")
	if hasPassword(c.databaseURL) {
		return c, errors.New("LINKCHAIN_DATABASE_URL has a password: secrets come from files, so put it in a passfile (PGPASSFILE)")
	}
	var err error
	if c.signin.Keys, err = loadKeys(getenv("LINKCHAIN_KEYS_DIR")); err != nil {
		return c, fmt.Errorf("LINKCHAIN_KEYS_DIR: %w", err)
	}
	if c.signin.SigningKIDs, err = parseSigningKIDs(getenv("LINKCHAIN_SIGNING_KIDS")); err != nil {
		return c, fmt.Errorf("LINKCHAIN_SIGNING_KIDS: %w", err)
	}
	// LoadRuntime errors never have the API key.
	if c.runtime, err = linkkeys.LoadRuntime(getenv("LINKCHAIN_LINKKEYS_RUNTIME")); err != nil {
		return c, fmt.Errorf("LINKCHAIN_LINKKEYS_RUNTIME: %w", err)
	}
	if c.signin.SessionIdle, err = duration(getenv, "LINKCHAIN_SESSION_IDLE", 24*time.Hour); err != nil {
		return c, err
	}
	if c.signin.SessionMax, err = duration(getenv, "LINKCHAIN_SESSION_MAX", 720*time.Hour); err != nil {
		return c, err
	}
	if c.signin.TrustedProxies, err = parseProxies(getenv("LINKCHAIN_TRUSTED_PROXIES")); err != nil {
		return c, fmt.Errorf("LINKCHAIN_TRUSTED_PROXIES: %w", err)
	}
	if c.bootstrapDomains, err = parseDomains(getenv("LINKCHAIN_BOOTSTRAP_DOMAINS")); err != nil {
		return c, fmt.Errorf("LINKCHAIN_BOOTSTRAP_DOMAINS: %w", err)
	}
	if c.signin.LegacyKeys, c.signin.LegacyUntil, err = loadLegacy(getenv("LINKCHAIN_LEGACY_KEYS"), getenv("LINKCHAIN_LEGACY_UNTIL")); err != nil {
		return c, err
	}
	return c, nil
}

// loadLegacy reads LINKCHAIN_LEGACY_KEYS (the path of Magi's public key
// file; empty: no legacy renewal) and LINKCHAIN_LEGACY_UNTIL (RFC 3339, the
// end of the legacy renewal; required with the keys) of section 12.3,
// step 5.
func loadLegacy(path, until string) ([]server.LegacyKey, time.Time, error) {
	if path == "" {
		if until != "" {
			return nil, time.Time{}, errors.New("LINKCHAIN_LEGACY_UNTIL is set, but LINKCHAIN_LEGACY_KEYS is not")
		}
		return nil, time.Time{}, nil
	}
	if until == "" {
		return nil, time.Time{}, errors.New("LINKCHAIN_LEGACY_UNTIL is required with LINKCHAIN_LEGACY_KEYS: the legacy renewal must end")
	}
	end, err := time.Parse(time.RFC3339, until)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("LINKCHAIN_LEGACY_UNTIL: %q is not an RFC 3339 time", until)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("LINKCHAIN_LEGACY_KEYS: %w", err)
	}
	keys, err := server.ParseLegacyKeys(b)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("LINKCHAIN_LEGACY_KEYS: %s: %w", path, err)
	}
	return keys, end, nil
}

// parseDomains reads a comma-separated list of domains, each by the rule of
// allowed_domains of put-audience.
func parseDomains(s string) ([]string, error) {
	var out []string
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if err := server.CheckDomain(entry); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, nil
}

var dsnPassword = regexp.MustCompile(`(^|\s)password\s*=`)

// hasPassword reports whether a PostgreSQL URL or key=value string has a
// password.
func hasPassword(dsn string) bool {
	if u, err := url.Parse(dsn); err == nil && u.Scheme != "" {
		_, set := u.User.Password()
		return set || u.Query().Has("password")
	}
	return dsnPassword.MatchString(dsn)
}

// loadKeys reads each key file of dir (section 4.3). Names that start with
// "." are not key files (a Kubernetes secret volume has "..data").
func loadKeys(dir string) ([]*token.Key, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var keys []*token.Key
	seen := map[string]bool{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if fi, err := os.Stat(path); err != nil || fi.IsDir() {
			continue
		}
		k, err := token.LoadKeyFile(path)
		if err != nil {
			return nil, err
		}
		if seen[k.KID()] {
			return nil, fmt.Errorf("kid %s is in two files", k.KID())
		}
		seen[k.KID()] = true
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no key files in %s", dir)
	}
	return keys, nil
}

// parseSigningKIDs reads "ML-DSA-44=<kid>,<audience>=<kid>,…": the active
// key of ML-DSA-44, and of each EdDSA audience (section 4.3).
func parseSigningKIDs(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, kid, ok := strings.Cut(entry, "=")
		name, kid = strings.TrimSpace(name), strings.TrimSpace(kid)
		if !ok || name == "" || kid == "" {
			return nil, fmt.Errorf("entry %q is not NAME=KID", entry)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%s comes twice", name)
		}
		out[name] = kid
	}
	if out[token.MLDSA44] == "" {
		return nil, fmt.Errorf("no %s=<kid> entry", token.MLDSA44)
	}
	return out, nil
}

// duration reads the duration variable name, with def when it is empty.
func duration(getenv func(string) string, name string, def time.Duration) (time.Duration, error) {
	v := getenv(name)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Second {
		return 0, fmt.Errorf("%s: %q is not a duration of at least 1s", name, v)
	}
	return d, nil
}

// parseProxies reads a comma-separated list of addresses and CIDR prefixes.
func parseProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if p, err := netip.ParsePrefix(entry); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address or a CIDR prefix", entry)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func run(ctx context.Context, getenv func(string) string, log *slog.Logger) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}
	return runOn(ctx, l, cfg, log)
}

// runOn opens the database, and serves the routes of linkchain on l until
// ctx ends.
func runOn(ctx context.Context, l net.Listener, cfg config, log *slog.Logger) error {
	db, err := store.Open(ctx, cfg.databaseURL)
	if err != nil {
		l.Close()
		return fmt.Errorf("database: %w", err)
	}
	defer db.Close()
	if err := bootstrapDomains(ctx, db, cfg.bootstrapDomains, log); err != nil {
		l.Close()
		return err
	}
	sc := cfg.signin
	sc.DB = db
	sc.LinkKeys = &linkkeys.Client{RP: linkkeys.NewRpClient(cfg.runtime.Transport()), RPDomain: cfg.runtime.RPDomain}
	sc.Log = log
	svc, err := server.New(sc)
	if err != nil {
		l.Close()
		return err
	}
	if len(sc.LegacyKeys) > 0 {
		log.Info("legacy renewal of magi1. tokens on", "keys", len(sc.LegacyKeys), "until", sc.LegacyUntil.UTC().Format(time.RFC3339))
	}
	return serve(ctx, l, log, newHandler(svc.Handler(), readiness(db, svc.KeysLoaded)))
}

// bootstrapDomains adds domains to allowed_domains of the audience
// linkchain when it has none, so the first admin can sign in. An audience
// that allows a domain already stays as it is: put-audience changes it from
// then on. It logs what changed.
func bootstrapDomains(ctx context.Context, db *store.DB, domains []string, log *slog.Logger) error {
	if len(domains) == 0 {
		return nil
	}
	a, added, err := db.AddAllowedDomains(ctx, server.Audience, domains, true)
	if err != nil {
		return fmt.Errorf("LINKCHAIN_BOOTSTRAP_DOMAINS: %w", err)
	}
	if len(added) == 0 {
		log.Info("bootstrap domains not added: the audience allows domains already", "audience", a.Name, "allowed_domains", a.AllowedDomains)
		return nil
	}
	log.Info("bootstrap domains added", "audience", a.Name, "added", added, "allowed_domains", a.AllowedDomains)
	return nil
}

// readyTimeout is the longest wait for the database ping of GET /readyz.
const readyTimeout = 2 * time.Second

// pinger is the database of GET /readyz.
type pinger interface {
	Ping(ctx context.Context) error
}

// readiness gives the check of GET /readyz (section 14): nil when the
// signing keys loaded and the database answers a ping within readyTimeout,
// and otherwise an error with a short reason. The check returns by the
// deadline also when the ping does not.
func readiness(db pinger, keysLoaded func() bool) func(context.Context) error {
	return func(ctx context.Context) error {
		if keysLoaded == nil || !keysLoaded() {
			return errors.New("signing keys not loaded")
		}
		if db == nil {
			return errors.New("no database")
		}
		ctx, cancel := context.WithTimeout(ctx, readyTimeout)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- db.Ping(ctx) }()
		var err error
		select {
		case err = <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		switch {
		case err == nil:
			return nil
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			return fmt.Errorf("database did not answer within %s", readyTimeout)
		default:
			return errors.New("database does not answer")
		}
	}
}

// serve serves h on l until ctx ends. Then it drains open requests and
// returns.
func serve(ctx context.Context, l net.Listener, log *slog.Logger, h http.Handler) error {
	log.Info("linkchain listening", "addr", l.Addr().String())
	err := rpc.Serve(ctx, l, h)
	if err == nil {
		log.Info("linkchain stopped cleanly")
	}
	return err
}

// newHandler gives the HTTP routes of linkchain: /healthz, /readyz with the
// check ready (nil: not ready), and the routes of signin (/rpc/, /login/,
// /jwks/, and /.well-known/jwks.json) when it is not nil. /healthz is 200
// while the process runs; /readyz is 200 only when ready gives nil, and
// otherwise 503 with the reason.
func newHandler(signin http.Handler, ready func(context.Context) error) http.Handler {
	if ready == nil {
		ready = readiness(nil, nil)
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok"))
	})
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		if err := ready(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("not ready: " + err.Error()))
			return
		}
		w.Write([]byte("ready"))
	})
	if signin != nil {
		m.Handle("/rpc/", signin)
		m.Handle("/login/", signin)
		m.Handle("/jwks/", signin)
		m.Handle("/.well-known/jwks.json", signin)
	}
	return m
}
