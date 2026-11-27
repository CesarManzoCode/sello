// Command sello is the conformance and concurrency verifier for supabase/auth.
package main

import (
	"os"

	"github.com/CesarManzoCode/sello/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
