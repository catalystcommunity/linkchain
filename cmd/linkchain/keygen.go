package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/catalystcommunity/linkchain/internal/token"
)

// command runs the subcommand of args[0].
func command(args []string, stdout, stderr io.Writer) error {
	switch args[0] {
	case "keygen":
		return keygen(args[1:], stdout, stderr)
	}
	return fmt.Errorf("unknown command %q (commands: keygen)", args[0])
}

// keygen writes a new signing key to a new key file of mode 600 and prints
// its kid. It does not replace a file that exists.
func keygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	alg := fs.String("alg", "", "the algorithm: "+token.MLDSA44+" or "+token.EdDSA)
	out := fs.String("out", "", "the key file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("keygen: unexpected argument %q", fs.Arg(0))
	}
	if *alg == "" || *out == "" {
		return errors.New("usage: linkchain keygen --alg " + token.MLDSA44 + "|" + token.EdDSA + " --out FILE")
	}
	k, err := token.GenerateKey(*alg)
	if err != nil {
		return err
	}
	if err := token.WriteKeyFile(*out, k); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, k.KID())
	return err
}
