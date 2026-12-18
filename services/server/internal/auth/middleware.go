package auth

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
)

const (
	SessionCookieName    = "ht_session"
	OAuthStateCookieName = "ht_oauth_state"
	contextUserKey       = "auth_user"
	contextAuthMethodKey = "auth_method"
)

// UserFromContext extracts the authenticated user stored by auth middleware.
func UserFromContext(c *gin.Context) (*db.User, bool) {
	v, ok := c.Get(contextUserKey)
	if !ok {
		return nil, false
	}
	u, ok := v.(*db.User)
	return u, ok && u != nil
}

// RequireAuth authenticates either a browser ht_session cookie or a CLI Bearer token.
func (h *Handler) RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		user, method := h.authenticateRequest(c, true)
		if user == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
			return
		}
		c.Set(contextUserKey, user)
		c.Set(contextAuthMethodKey, method)
		c.Next()
	}
}

// RequireSession strictly requires an authenticated browser ht_session cookie.
func (h *Handler) RequireSession() gin.HandlerFunc {
	return func(c *gin.Context) {
		user, method := h.authenticateRequest(c, false)
		if user == nil || method != "session" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "browser session required"})
			return
		}
		c.Set(contextUserKey, user)
		c.Set(contextAuthMethodKey, method)
		c.Next()
	}
}

// OptionalAuth attaches the authenticated user if valid credentials are present without aborting.
func (h *Handler) OptionalAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if user, method := h.authenticateRequest(c, true); user != nil {
			c.Set(contextUserKey, user)
			c.Set(contextAuthMethodKey, method)
		}
		c.Next()
	}
}

func (h *Handler) authenticateRequest(c *gin.Context, allowBearer bool) (*db.User, string) {
	ctx := c.Request.Context()

	if allowBearer {
		if token := extractBearerToken(c.GetHeader("Authorization")); token != "" {
			hash := crypto.HashToken(token)
			if u, err := h.store.GetUserByCLITokenHash(ctx, hash); err == nil && u != nil {
				return u, "cli_token"
			}
			// Explicit invalid Bearer header should not silently fall through.
			return nil, ""
		}
	}

	if cookieVal, err := c.Cookie(SessionCookieName); err == nil && cookieVal != "" {
		hash := crypto.HashToken(cookieVal)
		if u, err := h.store.GetUserBySessionHash(ctx, hash); err == nil && u != nil {
			return u, "session"
		}
	}

	return nil, ""
}

func extractBearerToken(headerVal string) string {
	parts := strings.SplitN(strings.TrimSpace(headerVal), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
