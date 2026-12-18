package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hooktap/hooktap/cli/hooktap/internal/client"
	"github.com/hooktap/hooktap/cli/hooktap/internal/config"
)

var (
	flagReplayBody   string
	flagReplayResign bool
)

var replayCmd = &cobra.Command{
	Use:   "replay <event_id>",
	Short: "Replay a captured webhook event through the active CLI tunnel",
	Example: `  hooktap replay <event_id>
  hooktap replay <event_id> --body '{"amount":500}' --resign`,
	Args: cobra.ExactArgs(1),
	RunE: runReplay,
}

func init() {
	replayCmd.Flags().StringVar(&flagReplayBody, "body", "", "Optional replacement payload body (triggers edited_replay)")
	replayCmd.Flags().BoolVar(&flagReplayResign, "resign", false, "Re-sign payload with the endpoint's configured HMAC secret")
	rootCmd.AddCommand(replayCmd)
}

func runReplay(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	eventID := strings.TrimSpace(args[0])
	if eventID == "" {
		return errors.New("event_id is required")
	}

	cfg, err := config.Load()
	if err != nil {
		if errors.Is(err, config.ErrNotLoggedIn) {
			return errors.New("not logged in — run 'hooktap login' first")
		}
		return err
	}

	serverURL := resolveServerURL(cfg.ServerURL)
	rest := client.NewRESTClient(serverURL, cfg.Token)

	var opts *client.ReplayRequest
	bodySet := cmd.Flags().Changed("body")
	if bodySet || flagReplayResign {
		opts = &client.ReplayRequest{
			ResignWithSecret: flagReplayResign,
		}
		if bodySet {
			b := flagReplayBody
			opts.EditedBody = &b
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	attempt, err := rest.ReplayEvent(ctx, eventID, opts)
	if err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			return errors.New("CLI token is invalid or revoked — run 'hooktap login'")
		}
		if errors.Is(err, client.ErrTunnelOffline) {
			return errors.New("tunnel is offline (409 TUNNEL_OFFLINE) — run 'hooktap connect <port>' first")
		}
		return err
	}

	statusStr := attempt.Status
	if attempt.ResponseStatusCode != nil {
		code := *attempt.ResponseStatusCode
		statusStr = fmt.Sprintf("%d %s (%s)", code, http.StatusText(code), attempt.Status)
	}
	fmt.Fprintf(out, "Replayed event %s\n", attempt.EventID)
	fmt.Fprintf(out, "  Attempt:  %s\n", attempt.ID)
	fmt.Fprintf(out, "  Trigger:  %s\n", attempt.TriggerType)
	fmt.Fprintf(out, "  Result:   %s\n", statusStr)
	fmt.Fprintf(out, "  Duration: %dms\n", attempt.DurationMS)
	if attempt.ErrorMessage != nil && *attempt.ErrorMessage != "" {
		fmt.Fprintf(out, "  Error:    %s\n", *attempt.ErrorMessage)
	}
	return nil
}
