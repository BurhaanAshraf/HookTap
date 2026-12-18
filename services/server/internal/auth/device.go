package auth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
)

const (
	deviceCodeTTL         = 15 * time.Minute
	devicePollIntervalSec = 5
	userCodeAlphabet      = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// DeviceStart handles POST /api/v1/auth/device/start.
func (h *Handler) DeviceStart(c *gin.Context) {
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
	if err := h.store.CreateDeviceCode(c.Request.Context(), crypto.HashToken(deviceCode), userCode, expiresAt); err != nil {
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

	var req struct {
		UserCode string `json:"user_code"`
		Name     string `json:"name"`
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

	tokenName := strings.TrimSpace(req.Name)
	if tokenName == "" {
		tokenName = "cli"
	}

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
		c.Request.Context(),
		normalizedCode,
		user.ID,
		tokenName,
		tokenPrefix,
		tokenHash,
		encToken,
	)
	if err != nil {
		if errors.Is(err, db.ErrDeviceCodeInvalidOrExpired) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid, expired, or already used code"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to approve device code"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status":    "approved",
		"user_code": normalizedCode,
	})
}

// DevicePoll handles POST /api/v1/auth/device/poll.
func (h *Handler) DevicePoll(c *gin.Context) {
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
	if strings.TrimSpace(req.DeviceCode) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "device_code is required"})
		return
	}

	encToken, githubHandle, err := h.store.ConsumeDeviceCode(c.Request.Context(), crypto.HashToken(req.DeviceCode))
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

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"token":         string(rawTokenBytes),
		"github_handle": githubHandle,
	})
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
