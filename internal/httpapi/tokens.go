package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/SephirothGit/auth-gateway/internal/password"
	"github.com/SephirothGit/auth-gateway/internal/tokenclient"
	"github.com/SephirothGit/auth-gateway/internal/user"
)

var errInvalidCredentials = errors.New("invalid credentials")

func (s *Server) authenticate(ctx context.Context, email, plain string) (*user.User, error) {
	email = user.NormalizeEmail(email)
	if errors.Is(password.Validate(plain), password.ErrTooLong) {
		return nil, errInvalidCredentials
	}

	u, err := s.users.GetByEmail(ctx, email)
	if errors.Is(err, user.ErrNotFound) {
		password.DummyVerify(plain)
		return nil, errInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	if u.PasswordHash == nil {
		password.DummyVerify(plain)
		return nil, errInvalidCredentials
	}

	ok, err := password.Verify(plain, *u.PasswordHash)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errInvalidCredentials
	}
	return u, nil
}

type tokenResponse struct {
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

func toTokenResponse(p *tokenclient.Pair) tokenResponse {
	return tokenResponse{
		AccessToken:      p.AccessToken,
		RefreshToken:     p.RefreshToken,
		AccessExpiresAt:  p.AccessExpiresAt,
		RefreshExpiresAt: p.RefreshExpiresAt,
	}
}

func (s *Server) issueTokens(c *gin.Context) {
	var req credentials
	if err := c.ShouldBindJSON(&req); err != nil {
		abortJSON(c, http.StatusBadRequest, "invalid request body")
		return
	}

	if !s.allowLogin(c, req.Email) {
		return
	}

	u, err := s.authenticate(c.Request.Context(), req.Email, req.Password)
	if errors.Is(err, errInvalidCredentials) {
		abortJSON(c, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err != nil {
		s.internal(c, err)
		return
	}

	pair, err := s.tokens.Issue(c.Request.Context(), u.ID, u.Role)
	if err != nil {
		s.internal(c, err)
		return
	}
	c.JSON(http.StatusOK, toTokenResponse(pair))
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required"`
}

func (s *Server) refreshTokens(c *gin.Context) {
	var req refreshRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		abortJSON(c, http.StatusBadRequest, "invalid request body")
		return
	}

	pair, err := s.tokens.Refresh(c.Request.Context(), req.RefreshToken)
	if status.Code(err) == codes.Unauthenticated {
		abortJSON(c, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	if err != nil {
		s.internal(c, err)
		return
	}
	c.JSON(http.StatusOK, toTokenResponse(pair))
}