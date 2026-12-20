package cmd

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hooktap/hooktap/cli/hooktap/internal/client"
)

type sequencePoller struct {
	results []struct {
		res *client.DevicePollResponse
		err error
	}
	idx int
}

func (p *sequencePoller) DevicePoll(_ context.Context, _ string) (*client.DevicePollResponse, error) {
	if p.idx >= len(p.results) {
		return nil, client.ErrTokenExpired
	}
	r := p.results[p.idx]
	p.idx++
	return r.res, r.err
}

func TestPollForDeviceTokenBacksOffOnSlowDown(t *testing.T) {
	poller := &sequencePoller{
		results: []struct {
			res *client.DevicePollResponse
			err error
		}{
			{err: client.ErrAuthPending},
			{err: client.ErrSlowDown},
			{err: client.ErrSlowDown},
			{res: &client.DevicePollResponse{Token: "ht_live_backed_off", GitHubHandle: "alice"}},
		},
	}

	var observedIntervals []time.Duration
	fakeSleep := func(_ context.Context, d time.Duration) error {
		observedIntervals = append(observedIntervals, d)
		return nil
	}

	res, err := pollForDeviceToken(
		context.Background(),
		poller,
		"device-code-xyz",
		5*time.Second,
		5*time.Second,
		time.Now().Add(time.Minute),
		fakeSleep,
	)
	if err != nil {
		t.Fatalf("expected slow_down backoff to succeed, got err: %v", err)
	}
	if res.Token != "ht_live_backed_off" || res.GitHubHandle != "alice" {
		t.Fatalf("unexpected poll response: %+v", res)
	}

	want := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 15 * time.Second}
	if len(observedIntervals) != len(want) {
		t.Fatalf("observed intervals %v, want %v", observedIntervals, want)
	}
	for i := range want {
		if observedIntervals[i] != want[i] {
			t.Fatalf("interval[%d] = %v, want %v (all=%v)", i, observedIntervals[i], want[i], observedIntervals)
		}
	}
}

func TestPollForDeviceTokenStopsOnAccessDenied(t *testing.T) {
	poller := &sequencePoller{
		results: []struct {
			res *client.DevicePollResponse
			err error
		}{
			{err: client.ErrAccessDenied},
		},
	}
	_, err := pollForDeviceToken(
		context.Background(),
		poller,
		"device-code-denied",
		5*time.Second,
		5*time.Second,
		time.Now().Add(time.Minute),
		func(context.Context, time.Duration) error { return nil },
	)
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected denied error, got %v", err)
	}
}
