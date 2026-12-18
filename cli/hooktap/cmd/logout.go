package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/hooktap/hooktap/cli/hooktap/internal/client"
	"github.com/hooktap/hooktap/cli/hooktap/internal/config"
)

var logoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Revoke the active CLI token and remove local credentials",
	RunE:  runLogout,
}

func init() {
	rootCmd.AddCommand(logoutCmd)
}

func runLogout(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	errOut := cmd.ErrOrStderr()

	cfg, err := config.Load()
	if err != nil {
		if errors.Is(err, config.ErrNotLoggedIn) {
			_ = config.Remove()
			fmt.Fprintln(out, "Already logged out.")
			return nil
		}
		return err
	}

	serverURL := resolveServerURL(cfg.ServerURL)
	rest := client.NewRESTClient(serverURL, cfg.Token)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := rest.Logout(ctx); err != nil {
		fmt.Fprintf(errOut, "warning: could not revoke token on server (%v); removing local credentials anyway\n", err)
	}

	if err := config.Remove(); err != nil {
		return fmt.Errorf("remove local config: %w", err)
	}

	fmt.Fprintln(out, "Logged out and removed local credentials.")
	return nil
}
