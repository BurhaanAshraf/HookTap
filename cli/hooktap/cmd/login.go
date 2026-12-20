package cmd

import (
	"context"
	"errors"
	"fmt"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hooktap/hooktap/cli/hooktap/internal/client"
	"github.com/hooktap/hooktap/cli/hooktap/internal/config"
)

const slowDownBackoffStep = 5 * time.Second

type devicePoller interface {
	DevicePoll(ctx context.Context, deviceCode string) (*client.DevicePollResponse, error)
}

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate the CLI via browser Device Code flow",
	RunE:  runLogin,
}

func init() {
	rootCmd.AddCommand(loginCmd)
}

func runLogin(cmd *cobra.Command, _ []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	savedServer := ""
	if existing, err := config.Load(); err == nil {
		savedServer = existing.ServerURL
	}
	serverURL := resolveServerURL(savedServer)

	rest := client.NewRESTClient(serverURL, "")
	started, err := rest.DeviceStart(ctx)
	if err != nil {
		return fmt.Errorf("start device login against %s: %w", serverURL, err)
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "\nTo authenticate HookTap CLI, open this URL in your browser:\n")
	fmt.Fprintf(out, "  %s\n\n", started.VerificationURL)
	fmt.Fprintf(out, "Enter code: %s\n\n", started.UserCode)
	fmt.Fprintf(out, "Waiting for approval...\n")

	interval := time.Duration(started.IntervalSec) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	deadline := time.Now().Add(time.Duration(started.ExpiresIn) * time.Second)
	if started.ExpiresIn <= 0 {
		deadline = time.Now().Add(15 * time.Minute)
	}

	res, err := pollForDeviceToken(ctx, rest, started.DeviceCode, interval, slowDownBackoffStep, deadline, sleepWithContext)
	if err != nil {
		return err
	}

	cfg := &config.Config{
		ServerURL:    serverURL,
		Token:        res.Token,
		GitHubHandle: res.GitHubHandle,
	}
	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("save CLI credentials: %w", err)
	}

	cfgPath, _ := config.Path()
	fmt.Fprintf(out, "Logged in as @%s (saved to %s)\n", res.GitHubHandle, cfgPath)
	return nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// pollForDeviceToken polls the device endpoint until approval, denial, expiry, or cancellation.
// Per RFC 8628, receiving client.ErrSlowDown increases the polling interval by slowDownStep (+5s)
// and continues polling rather than aborting login.
func pollForDeviceToken(
	ctx context.Context,
	poller devicePoller,
	deviceCode string,
	initialInterval time.Duration,
	slowDownStep time.Duration,
	deadline time.Time,
	sleepFn func(context.Context, time.Duration) error,
) (*client.DevicePollResponse, error) {
	interval := initialInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if slowDownStep <= 0 {
		slowDownStep = slowDownBackoffStep
	}
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}

	for {
		if err := sleepFn(ctx, interval); err != nil {
			return nil, errors.New("login canceled")
		}
		if time.Now().After(deadline) {
			return nil, errors.New("device code expired — run 'hooktap login' again")
		}

		res, err := poller.DevicePoll(ctx, deviceCode)
		if err != nil {
			if errors.Is(err, client.ErrAuthPending) {
				continue
			}
			if errors.Is(err, client.ErrSlowDown) {
				interval += slowDownStep
				continue
			}
			if errors.Is(err, client.ErrTokenExpired) {
				return nil, errors.New("device code expired — run 'hooktap login' again")
			}
			if errors.Is(err, client.ErrAccessDenied) {
				return nil, errors.New("login request was denied")
			}
			return nil, err
		}
		return res, nil
	}
}
