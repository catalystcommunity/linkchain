package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
)

// allowDomain adds one domain to allowed_domains of an audience directly in
// the database: the people of the first domain can then sign in to the
// audience linkchain, before any admin exists that could call
// put-audience. It refuses a domain that put-audience refuses before it
// reads the database URL. A domain that the audience already allows stays
// as it is, and the other domains stay too.
func allowDomain(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("allow-domain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	urlFile := fs.String("database-url-file", "", "a file with the PostgreSQL URL of linkchain")
	audience := fs.String("audience", "", "the audience, for example "+server.Audience)
	domain := fs.String("domain", "", "the LinkKeys domain whose people can sign in, for example example.local")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("allow-domain: unexpected argument %q", fs.Arg(0))
	}
	if *urlFile == "" || *audience == "" || *domain == "" {
		return errors.New("usage: linkchain allow-domain --database-url-file FILE --audience AUDIENCE --domain DOMAIN")
	}
	if err := server.CheckDomain(*domain); err != nil {
		return fmt.Errorf("allow-domain: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), grantTimeout)
	defer cancel()
	db, err := openURLFile(ctx, "allow-domain", *urlFile)
	if err != nil {
		return err
	}
	defer db.Close()
	a, added, err := db.AddAllowedDomains(ctx, *audience, []string{*domain}, false)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("allow-domain: the audience %s does not exist", *audience)
	}
	if err != nil {
		return fmt.Errorf("allow-domain: %w", err)
	}
	if len(added) == 0 {
		_, err = fmt.Fprintf(stdout, "the audience %s already allows %s; nothing changed\n", a.Name, *domain)
		return err
	}
	_, err = fmt.Fprintf(stdout, "added the domain %s to the audience %s (allowed_domains: %s)\n", *domain, a.Name, strings.Join(a.AllowedDomains, ","))
	return err
}
