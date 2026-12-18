package jobs

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	HeaderSchedulerTimestamp = "X-Scheduler-Timestamp"
	HeaderSchedulerSignature = "X-Scheduler-Signature"

	DefaultMaxWebhookSkew      = 5 * time.Minute
	DefaultMaxWebhookBodyBytes = 1 << 20 // 1 MiB

	rawBodyContextKey = "hooktap.scheduler.raw_body"
)

var (
	ErrMissingSecret    = errors.New("jobs: webhook secret not configured")
	ErrInvalidTimestamp = errors.New("jobs: missing or invalid scheduler timestamp")
	ErrTimestampSkew    = errors.New("jobs: scheduler timestamp outside allowed skew")
	ErrInvalidSignature = errors.New("jobs: invalid scheduler signature")
)

// SignWebhook computes the X-Scheduler-Timestamp and X-Scheduler-Signature headers
// ("sha256=" + hex(HMAC-SHA256(secret, timestamp + "." + rawBody))) over exact raw bytes.
func SignWebhook(secret string, unixTS int64, rawBody []byte) (string, string) {
	tsStr := strconv.FormatInt(unixTS, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return tsStr, sig
}

// VerifyWebhookSignature validates timestamp skew (<= maxSkew) and constant-time HMAC-SHA256
// over exact rawBody bytes.
func VerifyWebhookSignature(
	secret string,
	tsHeader string,
	sigHeader string,
	rawBody []byte,
	now time.Time,
	maxSkew time.Duration,
) error {
	if secret == "" {
		return ErrMissingSecret
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxWebhookSkew
	}

	tsStr := strings.TrimSpace(tsHeader)
	if !isAllASCIIDigits(tsStr) {
		return ErrInvalidTimestamp
	}
	unixTS, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || unixTS <= 0 {
		return ErrInvalidTimestamp
	}

	// Overflow-safe skew check: avoid time.Sub saturation to math.MinInt64 (where -delta == delta < 0).
	nowUTC := now.UTC()
	minAllowed := nowUTC.Add(-maxSkew)
	maxAllowed := nowUTC.Add(maxSkew)
	if unixTS < minAllowed.Unix() || unixTS > maxAllowed.Unix() {
		return ErrTimestampSkew
	}
	tsTime := time.Unix(unixTS, 0).UTC()
	if tsTime.Before(minAllowed) || tsTime.After(maxAllowed) {
		return ErrTimestampSkew
	}

	sigStr := strings.TrimSpace(sigHeader)
	const prefix = "sha256="
	if !strings.HasPrefix(sigStr, prefix) {
		return ErrInvalidSignature
	}
	providedDigest, err := hex.DecodeString(strings.TrimPrefix(sigStr, prefix))
	if err != nil || len(providedDigest) != sha256.Size {
		return ErrInvalidSignature
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expectedDigest := mac.Sum(nil)

	if !hmac.Equal(expectedDigest, providedDigest) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyWebhookMiddleware reads the exact raw request body once (capped at maxBodyBytes),
// verifies X-Scheduler-Timestamp (<= 5m skew) and X-Scheduler-Signature (constant-time HMAC-SHA256),
// and stores the verified raw bytes in Gin context for downstream handlers.
func VerifyWebhookMiddleware(secret string, nowFn func() time.Time, maxBodyBytes int64) gin.HandlerFunc {
	if nowFn == nil {
		nowFn = time.Now
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxWebhookBodyBytes
	}

	return func(c *gin.Context) {
		var rawBody []byte
		if c.Request.Body != nil {
			limited := io.LimitReader(c.Request.Body, maxBodyBytes+1)
			var err error
			rawBody, err = io.ReadAll(limited)
			if err != nil {
				c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "failed to read webhook body"})
				return
			}
			if int64(len(rawBody)) > maxBodyBytes {
				c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{
					"error":     "webhook payload too large",
					"max_bytes": maxBodyBytes,
				})
				return
			}
		}

		if err := VerifyWebhookSignature(
			secret,
			c.GetHeader(HeaderSchedulerTimestamp),
			c.GetHeader(HeaderSchedulerSignature),
			rawBody,
			nowFn(),
			DefaultMaxWebhookSkew,
		); err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized scheduler webhook"})
			return
		}

		c.Set(rawBodyContextKey, rawBody)
		c.Next()
	}
}

// RawBodyFromContext retrieves the verified raw webhook bytes stored by VerifyWebhookMiddleware.
func RawBodyFromContext(c *gin.Context) ([]byte, bool) {
	v, ok := c.Get(rawBodyContextKey)
	if !ok {
		return nil, false
	}
	b, ok := v.([]byte)
	return b, ok
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
