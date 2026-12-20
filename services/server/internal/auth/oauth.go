package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
)

const (
	sessionTTL    = 7 * 24 * time.Hour
	oauthStateTTL = 10 * time.Minute
)

// Options configures the auth Handler.
type Options struct {
	AppEnv                       string
	WebOrigin                    string
	SessionSecret                string
	GitHubClientID               string
	GitHubCallbackURL            string
	DevLoginBypass               bool
	DeviceStartRateLimitPerHr    int
	DevicePollRateLimitPerMin    int
	DevicePollMinInterval        time.Duration
	DeviceApproveRateLimitPerMin int
	DeviceApproveMaxFailures     int
	DeviceApproveLockoutWindow   time.Duration
}

// Handler serves GitHub OAuth, session management, and CLI Device Code endpoints.
type Handler struct {
	store   Store
	cipher  *crypto.Cipher
	github  GitHubClient
	limiter ratelimit.RateLimiter
	opts    Options
}

// NewHandler creates an auth Handler.
func NewHandler(store Store, cipher *crypto.Cipher, githubClient GitHubClient, opts Options) *Handler {
	opts.WebOrigin = strings.TrimRight(opts.WebOrigin, "/")
	if opts.DeviceStartRateLimitPerHr <= 0 {
		opts.DeviceStartRateLimitPerHr = defaultDeviceStartLimitPerHr
	}
	if opts.DevicePollRateLimitPerMin <= 0 {
		opts.DevicePollRateLimitPerMin = defaultDevicePollLimitPerMin
	}
	if opts.DevicePollMinInterval <= 0 {
		opts.DevicePollMinInterval = defaultDevicePollMinInterval
	}
	if opts.DeviceApproveRateLimitPerMin <= 0 {
		opts.DeviceApproveRateLimitPerMin = defaultDeviceApproveLimitPerMin
	}
	if opts.DeviceApproveMaxFailures <= 0 {
		opts.DeviceApproveMaxFailures = defaultDeviceApproveMaxFailures
	}
	if opts.DeviceApproveLockoutWindow <= 0 {
		opts.DeviceApproveLockoutWindow = defaultDeviceApproveLockoutWindow
	}
	return &Handler{
		store:  store,
		cipher: cipher,
		github: githubClient,
		opts:   opts,
	}
}

// WithRateLimiter attaches a RateLimiter used for fail-closed device-code auth throttling and lockouts.
func (h *Handler) WithRateLimiter(limiter ratelimit.RateLimiter) *Handler {
	h.limiter = limiter
	return h
}

// GitHubLogin handles GET /api/v1/auth/github/login.
func (h *Handler) GitHubLogin(c *gin.Context) {
	if h.opts.GitHubClientID == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "GitHub OAuth is not configured"})
		return
	}

	nonce, err := crypto.RandomTokenHex(16)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate oauth state"})
		return
	}

	nextPath := validateRelativeNext(c.Query("next"))
	signedCookie := h.signOAuthState(nonce, nextPath)
	h.setCookie(c, OAuthStateCookieName, signedCookie, int(oauthStateTTL.Seconds()))

	params := url.Values{}
	params.Set("client_id", h.opts.GitHubClientID)
	params.Set("redirect_uri", h.opts.GitHubCallbackURL)
	params.Set("scope", "read:user")
	params.Set("state", nonce)

	c.Redirect(http.StatusFound, "https://github.com/login/oauth/authorize?"+params.Encode())
}

// GitHubCallback handles GET /api/v1/auth/github/callback.
func (h *Handler) GitHubCallback(c *gin.Context) {
	cookieVal, cookieErr := c.Cookie(OAuthStateCookieName)
	// Expire ht_oauth_state immediately on callback regardless of outcome.
	h.clearCookie(c, OAuthStateCookieName)

	if cookieErr != nil || cookieVal == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing oauth state cookie"})
		return
	}

	queryState := c.Query("state")
	code := c.Query("code")
	if queryState == "" || code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing oauth state or code"})
		return
	}

	expectedNonce, nextPath, ok := h.verifyOAuthState(cookieVal)
	if !ok || !hmac.Equal([]byte(expectedNonce), []byte(queryState)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid oauth state"})
		return
	}

	ctx := c.Request.Context()
	accessToken, err := h.github.ExchangeCode(ctx, code, h.opts.GitHubCallbackURL)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "github token exchange failed"})
		return
	}

	ghUser, err := h.github.GetUser(ctx, accessToken)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to fetch github user profile"})
		return
	}

	user, err := h.store.UpsertUserByGitHub(ctx, ghUser.ID, ghUser.Login, ghUser.AvatarURL)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist user"})
		return
	}

	if err := h.issueSessionCookie(c, user.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create session"})
		return
	}

	c.Redirect(http.StatusFound, h.opts.WebOrigin+validateRelativeNext(nextPath))
}

// Logout handles POST /api/v1/auth/logout.
func (h *Handler) Logout(c *gin.Context) {
	ctx := c.Request.Context()

	if cookieVal, err := c.Cookie(SessionCookieName); err == nil && cookieVal != "" {
		_ = h.store.DeleteSessionByHash(ctx, crypto.HashToken(cookieVal))
		h.clearCookie(c, SessionCookieName)
	}

	if token := extractBearerToken(c.GetHeader("Authorization")); token != "" {
		_ = h.store.RevokeCLITokenByHash(ctx, crypto.HashToken(token))
	}

	c.JSON(http.StatusOK, gin.H{"status": "logged_out"})
}

// Me handles GET /api/v1/auth/me.
func (h *Handler) Me(c *gin.Context) {
	user, ok := UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": user})
}

// DevLogin handles POST /api/v1/auth/dev-login strictly when APP_ENV=test and DEV_LOGIN_BYPASS=true.
func (h *Handler) DevLogin(c *gin.Context) {
	if h.opts.AppEnv != "test" || !h.opts.DevLoginBypass {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}

	var req struct {
		GitHubID     int64  `json:"github_id"`
		GitHubHandle string `json:"github_handle"`
		AvatarURL    string `json:"avatar_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "github_id and github_handle are required"})
		return
	}
	if req.GitHubID == 0 || req.GitHubHandle == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "github_id and github_handle are required"})
		return
	}

	user, err := h.store.UpsertUserByGitHub(c.Request.Context(), req.GitHubID, req.GitHubHandle, req.AvatarURL)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to upsert dev user"})
		return
	}
	if err := h.issueSessionCookie(c, user.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create session"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"user": user})
}

func (h *Handler) issueSessionCookie(c *gin.Context, userID string) error {
	rawToken, err := crypto.RandomTokenHex(32)
	if err != nil {
		return err
	}
	hash := crypto.HashToken(rawToken)
	expiresAt := time.Now().UTC().Add(sessionTTL)
	if err := h.store.CreateSession(c.Request.Context(), hash, userID, expiresAt); err != nil {
		return err
	}
	h.setCookie(c, SessionCookieName, rawToken, int(sessionTTL.Seconds()))
	return nil
}

// setCookie writes a host-only cookie (Domain is intentionally left empty so session and
// OAuth state cookies are never shared across sibling/ingress subdomains).
func (h *Handler) setCookie(c *gin.Context, name, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.isSecureCookie(c),
		SameSite: http.SameSiteLaxMode,
	})
}

// clearCookie expires a host-only cookie (Domain intentionally omitted to match setCookie).
func (h *Handler) clearCookie(c *gin.Context, name string) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.isSecureCookie(c),
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) isSecureCookie(c *gin.Context) bool {
	if c.Request.TLS != nil {
		return true
	}
	if strings.HasPrefix(strings.ToLower(h.opts.WebOrigin), "https://") {
		return true
	}
	return h.opts.AppEnv == "production"
}

func (h *Handler) signOAuthState(nonce, nextPath string) string {
	exp := time.Now().UTC().Add(oauthStateTTL).Unix()
	encodedNext := base64.RawURLEncoding.EncodeToString([]byte(nextPath))
	payload := fmt.Sprintf("%s|%d|%s", nonce, exp, encodedNext)
	mac := hmac.New(sha256.New, []byte(h.opts.SessionSecret))
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func (h *Handler) verifyOAuthState(cookieVal string) (nonce, nextPath string, ok bool) {
	dotIdx := strings.LastIndex(cookieVal, ".")
	if dotIdx <= 0 || dotIdx >= len(cookieVal)-1 {
		return "", "", false
	}
	payload := cookieVal[:dotIdx]
	sigHex := cookieVal[dotIdx+1:]

	gotSig, err := hex.DecodeString(sigHex)
	if err != nil {
		return "", "", false
	}
	mac := hmac.New(sha256.New, []byte(h.opts.SessionSecret))
	mac.Write([]byte(payload))
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return "", "", false
	}

	parts := strings.SplitN(payload, "|", 3)
	if len(parts) != 3 || parts[0] == "" {
		return "", "", false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().UTC().Unix() > expUnix {
		return "", "", false
	}
	nextBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", false
	}
	return parts[0], validateRelativeNext(string(nextBytes)), true
}

func isMaxBytesError(err error) bool {
	var maxBytesErr *http.MaxBytesError
	return errors.As(err, &maxBytesErr)
}

// validateRelativeNext ensures the post-login redirect is strictly a relative path
// starting with "/" and not "//" (preventing open redirects).
func validateRelativeNext(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/dashboard"
	}
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") {
		return "/dashboard"
	}
	if strings.ContainsAny(trimmed, "\\\r\n") {
		return "/dashboard"
	}
	return trimmed
}

// VerificationURL returns the full browser verification URL for CLI Device Code login.
func (h *Handler) VerificationURL(userCode string) string {
	return fmt.Sprintf("%s/device?code=%s", h.opts.WebOrigin, url.QueryEscape(userCode))
}
