// Command sealrun runs commands with secrets injected as environment
// variables while keeping the secret values out of the caller's view.
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var version = "dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "sealrun:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "sealrun",
		Short:         "Run commands with secrets injected, without exposing the values",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	return cmd
}
