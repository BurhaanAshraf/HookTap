package cmd

import (
	"github.com/spf13/cobra"
)

// Version is set at build time via -ldflags or defaults to dev.
var Version = "0.1.0-dev"

var rootCmd = &cobra.Command{
	Use:     "hooktap",
	Short:   "HookTap — Webhook Tunnel, Live Inspector & Replay CLI",
	Long:    "HookTap tunnels live webhooks to your local development server with full raw-byte capture, offline buffering, and replay.",
	Version: Version,
}

// Execute runs the root CLI command.
func Execute() error {
	return rootCmd.Execute()
}
