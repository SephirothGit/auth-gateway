package httpapi

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/SephirothGit/auth-gateway/internal/oauthlogin"
	"github.com/SephirothGit/auth-gateway/internal/user"
)

const providerGitHub = "github"

func (s *Server) githubLogin(c *gin.Context) {
	url, err := s.opts.GitHub.Begin(c.Request.Context())
	if err != nil {
		s.internal(c, err)
		return
	}
	c.Redirect(http.StatusFound, url)
}

func (s *Server) githubCallback(c *gin.Context) {
	if c.Query("error") != "" {
		abortJSON(c, http.StatusBadRequest, "github login cancelled")
		return
	}
	ctx := c.Request.Context()

	profile, err := s.opts.GitHub.Complete(ctx, c.Query("state"), c.Query("code"))
	switch {
	case errors.Is(err, oauthlogin.ErrInvalidState):
		abortJSON(c, http.StatusBadRequest, "invalid oauth state")
		return
	case errors.Is(err, oauthlogin.ErrNoVerifiedEmail):
		abortJSON(c, http.StatusBadRequest, "github account has no verified email")
		return
	case err != nil:
		s.internal(c, err)
		return
	}

	u, err := s.users.FindByIdentity(ctx, providerGitHub, profile.ProviderUserID)
	if errors.Is(err, user.ErrNotFound) {
		u, err = s.users.CreateWithIdentity(ctx, profile.Email, providerGitHub, profile.ProviderUserID)
		if errors.Is(err, user.ErrEmailTaken) {
			abortJSON(c, http.StatusConflict, "email already registered, log in with password")
			return
		}
	}
	if err != nil {
		s.internal(c, err)
		return
	}

	if err := s.startSession(c, u); err != nil {
		s.internal(c, err)
		return
	}
	c.JSON(http.StatusOK, toUserResponse(u))
}

func (s *Server) startSession(c *gin.Context, u *user.User) error {
	ctx := c.Request.Context()
	if old, err := c.Cookie(cookieName); err == nil {
		if err := s.sessions.Destroy(ctx, old); err != nil {
			s.log.Warn("destroy old session", "err", err)
		}
	}
	id, err := s.sessions.Create(ctx, u.ID, u.Role)
	if err != nil {
		return err
	}
	s.setCookie(c, id)
	return nil
}