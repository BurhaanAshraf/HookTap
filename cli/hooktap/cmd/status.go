package cmd

import (
	"context"
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/hooktap/hooktap/cli/hooktap/internal/client"
	"github.com/hooktap/hooktap/cli/hooktap/internal/config"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show authenticated user, active endpoints, and tunnel online/offline state",
	RunE:  runStatus,
}

func init() {
	rootCmd.AddCommand(statusCmd)
}

func runStatus(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()

	cfg, err := config.Load()
	if err != nil {
		if errors.Is(err, config.ErrNotLoggedIn) {
			fmt.Fprintf(out, "Server: %s\n", resolveServerURL(""))
			fmt.Fprintln(out, "Not logged in. Run 'hooktap login' to authenticate.")
			return nil
		}
		return err
	}

	serverURL := resolveServerURL(cfg.ServerURL)
	rest := client.NewRESTClient(serverURL, cfg.Token)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	user, err := rest.Me(ctx)
	if err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			return errors.New("CLI token is invalid or revoked — run 'hooktap login'")
		}
		return fmt.Errorf("fetch user profile: %w", err)
	}

	endpoints, err := rest.ListEndpoints(ctx)
	if err != nil {
		return fmt.Errorf("list endpoints: %w", err)
	}

	fmt.Fprintf(out, "Server: %s\n", serverURL)
	fmt.Fprintf(out, "User:   @%s\n\n", user.GitHubHandle)

	if len(endpoints) == 0 {
		fmt.Fprintln(out, "No endpoints yet. Create one in the HookTap dashboard.")
		return nil
	}

	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SLUG\tNAME\tSTATUS\tINGRESS URL")
	for _, ep := range endpoints {
		state := "OFFLINE"
		if ep.TunnelOnline {
			state = "ONLINE"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", sanitizeTerminal(ep.Slug), sanitizeTerminal(ep.Name), state, sanitizeTerminal(ep.IngressURL))
	}
	return tw.Flush()
}
