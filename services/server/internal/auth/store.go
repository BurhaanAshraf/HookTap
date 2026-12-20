package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/db"
)

// Store defines the persistence methods required by the auth package.
type Store interface {
	UpsertUserByGitHub(ctx context.Context, githubID int64, handle, avatarURL string) (*db.User, error)
	CreateSession(ctx context.Context, tokenHash []byte, userID string, expiresAt time.Time) error
	GetUserBySessionHash(ctx context.Context, tokenHash []byte) (*db.User, error)
	DeleteSessionByHash(ctx context.Context, tokenHash []byte) error
	GetUserByCLITokenHash(ctx context.Context, tokenHash []byte) (*db.User, error)
	RevokeCLITokenByHash(ctx context.Context, tokenHash []byte) error
	CreateDeviceCode(ctx context.Context, deviceCodeHash []byte, userCode string, expiresAt time.Time) error
	ApproveDeviceCodeWithToken(ctx context.Context, userCode, userID, tokenName, tokenPrefix string, tokenHash, issuedTokenEnc []byte) error
	DenyDeviceCode(ctx context.Context, userCode, userID string) error
	ConsumeDeviceCode(ctx context.Context, deviceCodeHash []byte) (issuedTokenEnc []byte, githubHandle string, err error)
}

// GitHubUser holds the profile fields returned by GitHub's /user endpoint.
type GitHubUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	AvatarURL string `json:"avatar_url"`
}

// GitHubClient abstracts GitHub OAuth token exchange and user profile fetch.
type GitHubClient interface {
	ExchangeCode(ctx context.Context, code, redirectURI string) (string, error)
	GetUser(ctx context.Context, accessToken string) (*GitHubUser, error)
}

// HTTPGitHubClient talks to GitHub's OAuth and REST APIs.
type HTTPGitHubClient struct {
	clientID     string
	clientSecret string
	httpClient   *http.Client
}

// NewHTTPGitHubClient creates a production GitHub OAuth client.
func NewHTTPGitHubClient(clientID, clientSecret string) *HTTPGitHubClient {
	return &HTTPGitHubClient{
		clientID:     clientID,
		clientSecret: clientSecret,
		httpClient:   &http.Client{Timeout: 10 * time.Second},
	}
}

func (g *HTTPGitHubClient) ExchangeCode(ctx context.Context, code, redirectURI string) (string, error) {
	body, err := json.Marshal(map[string]string{
		"client_id":     g.clientID,
		"client_secret": g.clientSecret,
		"code":          code,
		"redirect_uri":  redirectURI,
	})
	if err != nil {
		return "", fmt.Errorf("github: marshal token request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/login/oauth/access_token", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("github: build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("github: exchange code: %w", err)
	}
	defer resp.Body.Close()

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return "", fmt.Errorf("github: decode token response: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return "", fmt.Errorf("github: oauth error: %s (%s)", tokenResp.Error, tokenResp.ErrorDesc)
	}
	return tokenResp.AccessToken, nil
}

func (g *HTTPGitHubClient) GetUser(ctx context.Context, accessToken string) (*GitHubUser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		return nil, fmt.Errorf("github: build user request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "HookTap")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github: fetch user: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github: /user returned HTTP %d", resp.StatusCode)
	}
	var u GitHubUser
	if err := json.NewDecoder(resp.Body).Decode(&u); err != nil {
		return nil, fmt.Errorf("github: decode user: %w", err)
	}
	if u.ID == 0 || u.Login == "" {
		return nil, fmt.Errorf("github: incomplete user profile")
	}
	return &u, nil
}
