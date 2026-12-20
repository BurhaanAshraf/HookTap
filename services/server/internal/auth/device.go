package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
)

const (
	deviceCodeTTL         = 15 * time.Minute
	devicePollIntervalSec = 5
	userCodeAlphabet      = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	maxTokenNameRunes     = 64

	defaultDeviceStartLimitPerHr      = 20
	defaultDevicePollLimitPerMin      = 60
	defaultDevicePollMinInterval      = 3 * time.Second
	defaultDeviceApproveLimitPerMin   = 10
	defaultDeviceApproveMaxFailures   = 5
	defaultDeviceApproveLockoutWindow = 300 * time.Second
)

// DeviceStart handles POST /api/v1/auth/device/start.
func (h *Handler) DeviceStart(c *gin.Context) {
	ctx := c.Request.Context()
	rlKey := fmt.Sprintf("rl:device:start:%s", c.ClientIP())
	if !h.enforceFailClosedRateLimit(c, ctx, rlKey, h.opts.DeviceStartRateLimitPerHr, time.Hour, "device start rate limit exceeded") {
		return
	}

	deviceCode, err := crypto.RandomTokenHex(32)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate device code"})
		return
	}
	userCode, err := generateUserCode()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate user code"})
		return
	}

	expiresAt := time.Now().UTC().Add(deviceCodeTTL)
	if err := h.store.CreateDeviceCode(ctx, crypto.HashToken(deviceCode), userCode, expiresAt); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store device code"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"device_code":      deviceCode,
		"user_code":        userCode,
		"verification_url": h.VerificationURL(userCode),
		"interval_sec":     devicePollIntervalSec,
		"expires_in":       int(deviceCodeTTL.Seconds()),
	})
}

// DeviceApprove handles POST /api/v1/auth/device/approve (requires browser session).
func (h *Handler) DeviceApprove(c *gin.Context) {
	user, ok := UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "browser session required"})
		return
	}

	ctx := c.Request.Context()
	if !h.enforceApproveLimitsAndLockout(c, ctx, user.ID) {
		return
	}

	var req struct {
		UserCode  string `json:"user_code"`
		TokenName string `json:"token_name"`
		Name      string `json:"name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	normalizedCode := strings.ToUpper(strings.TrimSpace(req.UserCode))
	if normalizedCode == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "user_code is required"})
		return
	}

	rawName := req.TokenName
	if strings.TrimSpace(rawName) == "" {
		rawName = req.Name
	}
	tokenName := sanitizeTokenName(rawName)

	randHex, err := crypto.RandomTokenHex(24)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate cli token"})
		return
	}
	rawToken := "ht_live_" + randHex
	tokenPrefix := rawToken[:12] // e.g. "ht_live_a1b2"
	tokenHash := crypto.HashToken(rawToken)

	encToken, err := h.cipher.Encrypt([]byte(rawToken))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encrypt cli token"})
		return
	}

	err = h.store.ApproveDeviceCodeWithToken(
		ctx,
		normalizedCode,
		user.ID,
		tokenName,
		tokenPrefix,
		tokenHash,
		encToken,
	)
	if err != nil {
		if errors.Is(err, db.ErrDeviceCodeInvalidOrExpired) {
			if !h.recordInvalidCodeFailure(c, ctx, user.ID) {
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid, expired, or already used code"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to approve device code"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status":     "approved",
		"user_code":  normalizedCode,
		"token_name": tokenName,
	})
}

// DeviceDeny handles POST /api/v1/auth/device/deny (requires browser session).
func (h *Handler) DeviceDeny(c *gin.Context) {
	user, ok := UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "browser session required"})
		return
	}

	ctx := c.Request.Context()
	if !h.enforceApproveLimitsAndLockout(c, ctx, user.ID) {
		return
	}

	var req struct {
		UserCode string `json:"user_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	normalizedCode := strings.ToUpper(strings.TrimSpace(req.UserCode))
	if normalizedCode == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "user_code is required"})
		return
	}

	if err := h.store.DenyDeviceCode(ctx, normalizedCode, user.ID); err != nil {
		if errors.Is(err, db.ErrDeviceCodeInvalidOrExpired) {
			if !h.recordInvalidCodeFailure(c, ctx, user.ID) {
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid, expired, or already used code"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to deny device code"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status":    "denied",
		"user_code": normalizedCode,
	})
}

// DevicePoll handles POST /api/v1/auth/device/poll.
func (h *Handler) DevicePoll(c *gin.Context) {
	ctx := c.Request.Context()
	ipKey := fmt.Sprintf("rl:device:poll:ip:%s", c.ClientIP())
	if !h.enforceFailClosedRateLimit(c, ctx, ipKey, h.opts.DevicePollRateLimitPerMin, time.Minute, "device poll rate limit exceeded") {
		return
	}

	var req struct {
		DeviceCode string `json:"device_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "device_code is required"})
		return
	}
	deviceCode := strings.TrimSpace(req.DeviceCode)
	if deviceCode == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "device_code is required"})
		return
	}

	// Per-device_code_hash cadence enforcing RFC 8628 interval_sec.
	codeKey := fmt.Sprintf("rl:device:poll:code:%s", crypto.HashTokenHex(deviceCode))
	allowed, retryAfter, rlErr := ratelimit.AllowOrDeny(ctx, h.limiter, codeKey, 1, h.opts.DevicePollMinInterval, true)
	if !allowed {
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		if rlErr != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error":       "rate limit service unavailable",
				"retry_after": retryAfter,
			})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "slow_down"})
		return
	}

	encToken, githubHandle, err := h.store.ConsumeDeviceCode(ctx, crypto.HashToken(deviceCode))
	if err != nil {
		switch {
		case errors.Is(err, db.ErrDeviceCodePending):
			c.JSON(http.StatusBadRequest, gin.H{"error": "authorization_pending"})
		case errors.Is(err, db.ErrDeviceCodeExpired):
			c.JSON(http.StatusBadRequest, gin.H{"error": "expired_token"})
		case errors.Is(err, db.ErrDeviceCodeConsumed):
			c.JSON(http.StatusBadRequest, gin.H{"error": "consumed"})
		case errors.Is(err, db.ErrDeviceCodeDenied):
			c.JSON(http.StatusBadRequest, gin.H{"error": "access_denied"})
		case errors.Is(err, db.ErrNotFound), errors.Is(err, db.ErrDeviceCodeInvalidOrExpired):
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_device_code"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to poll device code"})
		}
		return
	}

	rawTokenBytes, err := h.cipher.Decrypt(encToken)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to decrypt issued token"})
		return
	}
	defer clear(rawTokenBytes)

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"token":         string(rawTokenBytes),
		"github_handle": githubHandle,
	})
}

func (h *Handler) enforceFailClosedRateLimit(
	c *gin.Context,
	ctx context.Context,
	key string,
	limit int,
	window time.Duration,
	exceededMsg string,
) bool {
	allowed, retryAfter, err := ratelimit.AllowOrDeny(ctx, h.limiter, key, limit, window, true)
	if allowed {
		return true
	}
	c.Header("Retry-After", strconv.Itoa(retryAfter))
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":       "rate limit service unavailable",
			"retry_after": retryAfter,
		})
		return false
	}
	c.JSON(http.StatusTooManyRequests, gin.H{
		"error":       exceededMsg,
		"retry_after": retryAfter,
	})
	return false
}

func (h *Handler) enforceApproveLimitsAndLockout(c *gin.Context, ctx context.Context, userID string) bool {
	rateKey := fmt.Sprintf("rl:device:approve:%s", userID)
	if !h.enforceFailClosedRateLimit(c, ctx, rateKey, h.opts.DeviceApproveRateLimitPerMin, time.Minute, "too many device approval requests") {
		return false
	}

	failKey := fmt.Sprintf("rl:device:approve:fail:%s", userID)
	allowed, retryAfter, err := ratelimit.CheckOrDeny(ctx, h.limiter, failKey, h.opts.DeviceApproveMaxFailures, h.opts.DeviceApproveLockoutWindow, true)
	if allowed {
		return true
	}
	c.Header("Retry-After", strconv.Itoa(retryAfter))
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":       "rate limit service unavailable",
			"retry_after": retryAfter,
		})
		return false
	}
	c.JSON(http.StatusTooManyRequests, gin.H{
		"error":       "too many invalid device codes; temporarily locked out",
		"retry_after": retryAfter,
	})
	return false
}

func (h *Handler) recordInvalidCodeFailure(c *gin.Context, ctx context.Context, userID string) bool {
	if h.limiter == nil {
		return true
	}
	failKey := fmt.Sprintf("rl:device:approve:fail:%s", userID)
	_, retryAfter, err := ratelimit.AllowOrDeny(ctx, h.limiter, failKey, h.opts.DeviceApproveMaxFailures, h.opts.DeviceApproveLockoutWindow, true)
	if err != nil {
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":       "rate limit service unavailable",
			"retry_after": retryAfter,
		})
		return false
	}
	return true
}

func sanitizeTokenName(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	count := 0
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsControl(r) {
			continue
		}
		if count >= maxTokenNameRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return "cli"
	}
	return cleaned
}

func generateUserCode() (string, error) {
	max := big.NewInt(int64(len(userCodeAlphabet)))
	buf := make([]byte, 8)
	for i := range buf {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("device: rand user code: %w", err)
		}
		buf[i] = userCodeAlphabet[n.Int64()]
	}
	return string(buf[:4]) + "-" + string(buf[4:]), nil
}
