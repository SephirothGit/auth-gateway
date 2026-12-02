package httpapi

import (
	"errors"
	"net/http"
	"net/mail"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SephirothGit/auth-gateway/internal/password"
	"github.com/SephirothGit/auth-gateway/internal/user"
)

type credentials struct {
	Email string `json:"email" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type userResponse struct {
	ID    uuid.UUID `json:"id"`
	Email string    `json:"email"`
	Role  string    `json:"role"`
}

func toUserResponse(u *user.User) userResponse {
	return userResponse{ID: u.ID, Email: u.Email, Role: u.Role}
}

func validEmail(email string) bool {
	if len(email) > 254 {
		return false
	}
	addr, err := mail.ParseAddress(email)
	return err == nil && addr.Address == email
}

func (s *Server) register(c *gin.Context) {
	var req credentials
	if err := c.ShouldBindJSON(&req); err != nil {
		abortJSON(c, http.StatusBadRequest, "invalid request body")
		return
	}
	email := user.NormalizeEmail(req.Email)
	if !validEmail(email) {
		abortJSON(c, http.StatusBadRequest, "invalid email")
		return
	}
	if err := password.Validate(req.Password); err != nil {
		abortJSON(c, http.StatusBadRequest, err.Error())
		return
	}

	hash, err := password.Hash(req.Password)
	if err != nil {
		s.internal(c, err)
		return
	}
	u, err := s.users.Create(c.Request.Context(), email, hash)
	if errors.Is(err, user.ErrEmailTaken) {
		abortJSON(c, http.StatusConflict, "email already registered")
		return
	}
	if err != nil {
		s.internal(c, err)
		return
	}
	c.JSON(http.StatusCreated, toUserResponse(u))
}

func (s *Server) login(c *gin.Context) {
	var req credentials
	if err := c.ShouldBindJSON(&req); err != nil {
		abortJSON(c, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := c.Request.Context()
	email := user.NormalizeEmail(req.Email)

	if errors.Is(password.Validate(req.Password), password.ErrTooLong) {
		abortJSON(c, http.StatusUnauthorized, "invalid credentials")
		return
	}

	u, err := s.users.GetByEmail(ctx, email)
	if errors.Is(err, user.ErrNotFound) {
		password.DummyVerify(req.Password)
		abortJSON(c, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err != nil {
		s.internal(c, err)
		return
	}
	if u.PasswordHash == nil {
		password.DummyVerify(req.Password)
		abortJSON(c, http.StatusUnauthorized, "invalid credentials")
		return
	}

	ok, err := password.Verify(req.Password, *u.PasswordHash)
	if err != nil {
		s.internal(c, err)
		return
	}
	if !ok {
		abortJSON(c, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if old, err := c.Cookie(cookieName); err == nil {
		if err := s.sessions.Destroy(ctx, old); err != nil {
			s.log.Warn("destroy old session", "err", err)
		}
	}
	id, err := s.sessions.Create(ctx, u.ID, u.Role)
	if err != nil {
		s.internal(c, err)
		return
	}
	s.setCookie(c, id)
	c.JSON(http.StatusOK, toUserResponse(u))
}

func (s *Server) logout(c *gin.Context) {
	if id, err := c.Cookie(cookieName); err == nil {
		if err := s.sessions.Destroy(c.Request.Context(), id); err != nil {
			s.log.Warn("destroy session", "err", err)
		}
	}
	s.clearCookie(c)
	c.Status(http.StatusNoContent)
}

func (s *Server) logoutAll(c *gin.Context) {
	sess := sessionFrom(c)
	if err := s.sessions.DestroyAllForUser(c.Request.Context(), sess.UserID); err != nil {
		s.internal(c, err)
		return
	}
	s.clearCookie(c)
	c.Status(http.StatusNoContent)
}

func (s *Server) me(c *gin.Context) {
	sess := sessionFrom(c)
	u, err := s.users.GetByID(c.Request.Context(), sess.UserID)
	if errors.Is(err, user.ErrNotFound) {
		_ = s.sessions.DestroyAllForUser(c.Request.Context(), sess.UserID)
		s.clearCookie(c)
		abortJSON(c, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		s.internal(c, err)
		return
	}
	c.JSON(http.StatusOK, toUserResponse(u))
}