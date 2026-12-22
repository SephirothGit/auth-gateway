package httpapi

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/SephirothGit/auth-gateway/internal/ratelimit"
	"github.com/SephirothGit/auth-gateway/internal/user"
)

func (s *Server) checkLimit(c *gin.Context, l *ratelimit.Limiter, key string) bool {
	ok, err := l.Allow(c.Request.Context(), key)
	if err != nil {
		s.internal(c, err)
		return false
	}
	if !ok {
		c.Header("Retry-After", "60")
		abortJSON(c, http.StatusTooManyRequests, "too many requests")
		return false
	}
	return true
}

func (s *Server) allowLogin(c *gin.Context, email string) bool {
	return s.checkLimit(c, s.opts.LoginIP, c.ClientIP()) &&
		s.checkLimit(c, s.opts.LoginEmail, user.NormalizeEmail(email))
}