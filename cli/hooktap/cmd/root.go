package cmd

import (
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hooktap/hooktap/cli/hooktap/internal/config"
)

// Version is set at build time via -ldflags or defaults to dev.
var Version = "0.1.0-dev"

var flagServerURL string

var rootCmd = &cobra.Command{
	Use:          "hooktap",
	Short:        "HookTap — Webhook Tunnel, Live Inspector & Replay CLI",
	Long:         "HookTap tunnels live webhooks to your local development server with full raw-byte capture, offline buffering, and replay.",
	Version:      Version,
	SilenceUsage: true,
}

func init() {
	rootCmd.PersistentFlags().StringVar(
		&flagServerURL,
		"server",
		"",
		"HookTap server base URL (overrides HOOKTAP_SERVER_URL and saved config)",
	)
}

// Execute runs the root CLI command.
func Execute() error {
	return rootCmd.Execute()
}

func resolveServerURL(saved string) string {
	if s := strings.TrimSpace(flagServerURL); s != "" {
		return strings.TrimRight(s, "/")
	}
	if s := strings.TrimSpace(os.Getenv("HOOKTAP_SERVER_URL")); s != "" {
		return strings.TrimRight(s, "/")
	}
	if s := strings.TrimSpace(saved); s != "" {
		return strings.TrimRight(s, "/")
	}
	return config.DefaultServerURL
}
