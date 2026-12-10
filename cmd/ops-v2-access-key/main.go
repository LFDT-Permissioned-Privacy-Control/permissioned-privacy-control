// ops-v2-access-key generates an RFC 9964 key for the V2 identity broker.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"privacy-proxy/internal/identity"
)

func run(args []string, out, messages io.Writer) error {
	options := flag.NewFlagSet("ops-v2-access-key", flag.ContinueOnError)
	options.SetOutput(messages)
	path := options.String("private-file", "", "new owner-only file for the base64url signing seed")
	kid := options.String("kid", "", "key ID for the public catalog entry")
	if err := options.Parse(args); err != nil {
		return err
	}
	if *path == "" || *kid == "" || len(*kid) > identity.DefaultLimits().MaxKidBytes || options.NArg() != 0 {
		return errors.New("set -private-file and -kid")
	}
	for _, c := range *kid {
		if c < 33 || c > 126 {
			return errors.New("kid must contain only visible ASCII")
		}
	}
	public, private, err := mldsa65.GenerateKey(nil)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(*path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	seed := private.Seed()
	encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(seed)))
	base64.RawURLEncoding.Encode(encoded, seed)
	_, writeErr := file.Write(encoded)
	clear(encoded)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return errors.Join(err, os.Remove(*path))
	}
	return json.NewEncoder(out).Encode(identity.PublicKey{Kid: *kid, Alg: identity.AccessAlgorithm, Kty: identity.AccessKeyType, Pub: base64.RawURLEncoding.EncodeToString(public.Bytes())})
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
