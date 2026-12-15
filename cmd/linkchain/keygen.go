package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/catalystcommunity/linkchain/internal/token"
)

// command runs the subcommand of args[0].
func command(args []string, stdout, stderr io.Writer) error {
	switch args[0] {
	case "keygen":
		return keygen(args[1:], stdout, stderr)
	case "grant-role":
		return grantRole(args[1:], stdout, stderr)
	case "allow-domain":
		return allowDomain(args[1:], stdout, stderr)
	case "import-magi":
		return importMagi(args[1:], stdout, stderr, os.Getenv)
	}
	return fmt.Errorf("unknown command %q (commands: keygen, grant-role, allow-domain, import-magi)", args[0])
}

// keygen writes a new signing key to a new key file of mode 600 and prints
// its kid. It does not replace a file that exists. An EdDSA key signs for
// exactly one audience (section 4.3): --aud names it, and the key file
// keeps it in linkchain_aud. An ML-DSA-44 key signs for all ML-DSA
// audiences, so it takes no --aud.
func keygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	alg := fs.String("alg", "", "the algorithm: "+token.MLDSA44+" or "+token.EdDSA)
	aud := fs.String("aud", "", "the audience of an "+token.EdDSA+" key (required for "+token.EdDSA+")")
	out := fs.String("out", "", "the key file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("keygen: unexpected argument %q", fs.Arg(0))
	}
	if *alg == "" || *out == "" {
		return errors.New("usage: linkchain keygen --alg " + token.MLDSA44 + "|" + token.EdDSA + " [--aud AUDIENCE] --out FILE")
	}
	switch {
	case *alg == token.EdDSA && *aud == "":
		return errors.New("keygen: an " + token.EdDSA + " key signs for exactly one audience: give --aud AUDIENCE")
	case *alg == token.MLDSA44 && *aud != "":
		return errors.New("keygen: an " + token.MLDSA44 + " key signs for all " + token.MLDSA44 + " audiences: it takes no --aud")
	}
	k, err := token.GenerateKey(*alg)
	if err != nil {
		return err
	}
	if *aud != "" {
		if k, err = k.ForAudience(*aud); err != nil {
			return err
		}
	}
	if err := token.WriteKeyFile(*out, k); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, k.KID())
	return err
}
