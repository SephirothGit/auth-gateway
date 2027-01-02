package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SephirothGit/auth-gateway/internal/session"
	"github.com/SephirothGit/auth-gateway/internal/user"
)

// authorize определяет роль по сессии или guest, проверяет доступ через Casbin
func (s *Server) authorize(c *gin.Context) {
	role := "guest"

	if h := c.GetHeader("Authorization"); strings.HasPrefix(h, "Bearer ") {
		claims, err := s.opts.Verifier.Verify(strings.TrimPrefix(h, "Bearer "))
		if err != nil {
			abortJSON(c, http.StatusUnauthorized, "invalid token")
			return
		}
		role = claims.Role
		c.Set(ctxUserID, claims.Subject)

	} else if id, err := c.Cookie(cookieName); err == nil {
		d, err := s.sessions.Get(c.Request.Context(), id)
		switch {
		case err == nil:
			role = d.Role
			c.Set(ctxSession, d)
			c.Set(ctxUserID, d.UserID.String())
		case errors.Is(err, session.ErrNotFound):
			s.clearCookie(c)
		default:
			s.internal(c, err)
			return
		}
	}

	ok, err := s.opts.Enforcer.Enforce(role, c.FullPath(), c.Request.Method)
	if err != nil {
		s.internal(c, err)
		return
	}
	if !ok {
		if role == "guest" {
			abortJSON(c, http.StatusUnauthorized, "unauthorized")
		} else {
			abortJSON(c, http.StatusForbidden, "forbidden")
		}
		return
	}
	c.Next()
}

type setRoleRequest struct {
	Role string `json:"role" binding:"required,oneof=admin user"`
}

// PATCH /admin/users/:id/role
func (s *Server) setUserRole(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		abortJSON(c, http.StatusBadRequest, "invalid user id")
		return
	}
	var req setRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		abortJSON(c, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := c.Request.Context()

	if err := s.users.SetRole(ctx, id, req.Role); errors.Is(err, user.ErrNotFound) {
		abortJSON(c, http.StatusNotFound, "user not found")
		return
	} else if err != nil {
		s.internal(c, err)
		return
	}

	if err := s.sessions.DestroyAllForUser(ctx, id); err != nil {
		s.internal(c, err)
		return
	}
	if err := s.tokens.RevokeUser(ctx, id); err != nil {
		s.internal(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
