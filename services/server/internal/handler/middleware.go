package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

// DefaultMaxJSONBodyBytes caps control-plane JSON API request bodies at 1 MiB.
const DefaultMaxJSONBodyBytes int64 = 1 << 20

// MaxJSONBodyMiddleware wraps c.Request.Body with http.MaxBytesReader so oversized
// JSON requests cannot exhaust server memory and return 413 Payload Too Large.
func MaxJSONBodyMiddleware(maxBytes int64) gin.HandlerFunc {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxJSONBodyBytes
	}
	return func(c *gin.Context) {
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
		}
		c.Next()
	}
}

func isMaxBytesError(err error) bool {
	var maxBytesErr *http.MaxBytesError
	return errors.As(err, &maxBytesErr)
}
