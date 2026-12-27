package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/gin-gonic/gin"

	"github.com/SephirothGit/auth-gateway/internal/oauthlogin"
	"github.com/SephirothGit/auth-gateway/internal/ratelimit"
	"github.com/SephirothGit/auth-gateway/internal/session"
	"github.com/SephirothGit/auth-gateway/internal/tokenclient"
	"github.com/SephirothGit/auth-gateway/internal/user"
)

const (
	cookieName = "sid"
	ctxSession = "session"
)

type Options struct {
	CookieSecure   bool
	CookieMaxAge   time.Duration
	AllowedOrigins []string
	LoginIP        *ratelimit.Limiter
	LoginEmail     *ratelimit.Limiter
	RegisterIP     *ratelimit.Limiter
	GitHub         *oauthlogin.GitHub
	Enforcer       *casbin.Enforcer
}

type Server struct {
	users    *user.Repository
	tokens   *tokenclient.Client
	sessions *session.Store
	opts     Options
	origins  map[string]struct{}
	log      *slog.Logger
}

func NewServer(users *user.Repository, tokens *tokenclient.Client, sessions *session.Store, opts Options, log *slog.Logger) *Server {
	origins := make(map[string]struct{}, len(opts.AllowedOrigins))
	for _, o := range opts.AllowedOrigins {
		origins[o] = struct{}{}
	}
	return &Server{users: users, tokens: tokens, sessions: sessions, opts: opts, origins: origins, log: log}
}

func (s *Server) Router() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(gin.Recovery(), s.requestLog, limitBody, s.csrf, s.authorize)

	r.GET("/healthz", func(c *gin.Context) { c.String(http.StatusOK, "ok") })

	auth := r.Group("/auth")
	auth.POST("/register", s.register)
	auth.POST("/login", s.login)
	auth.POST("/logout", s.logout)
	auth.POST("/token", s.issueTokens)
	auth.POST("/refresh", s.refreshTokens)
	auth.GET("/me", s.me)
	auth.POST("/logout-all", s.logoutAll)
	if s.opts.GitHub != nil {
		auth.GET("/github/login", s.githubLogin)
		auth.GET("/github/callback", s.githubCallback)
	}

	admin := r.Group("/admin")
	admin.PATCH("/users/:id/role", s.setUserRole)

	return r
}

// Middleware

func (s *Server) requestLog(c *gin.Context) {
	start := time.Now()
	c.Next()

	s.log.Info("request",
		"method", c.Request.Method,
		"path", c.Request.URL.Path,
		"status", c.Writer.Status(),
		"duration", time.Since(start))
}

func limitBody(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	c.Next()
}

func (s *Server) csrf(c *gin.Context) {
	switch c.Request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		c.Next()
		return
	}

	if origin := c.GetHeader("Origin"); origin != "" {
		if _, ok := s.origins[origin]; !ok {
			abortJSON(c, http.StatusForbidden, "forbidden origin")
			return
		}
	} else if site := c.GetHeader("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
		abortJSON(c, http.StatusForbidden, "forbidden origin")
		return
	}
	c.Next()
}

func (s *Server) requireSession(c *gin.Context) {
	id, err := c.Cookie(cookieName)
	if err != nil {
		abortJSON(c, http.StatusUnauthorized, "unauthorized")
		return
	}
	data, err := s.sessions.Get(c.Request.Context(), id)
	if err != nil {
		if err == session.ErrNotFound {
			s.clearCookie(c)
			abortJSON(c, http.StatusUnauthorized, "unauthorized")
			return
		}
		s.internal(c, err)
		return
	}
	c.Set(ctxSession, data)
	c.Next()
}

// Helpers

func sessionFrom(c *gin.Context) *session.Data {
	v, _ := c.Get(ctxSession)
	d, _ := v.(*session.Data)
	return d
}

func (s *Server) setCookie(c *gin.Context, id string) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(cookieName, id, int(s.opts.CookieMaxAge.Seconds()), "/", "", s.opts.CookieSecure, true)
}

func (s *Server) clearCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(cookieName, "", -1, "/", "", s.opts.CookieSecure, true)
}

func abortJSON(c *gin.Context, code int, msg string) {
	c.AbortWithStatusJSON(code, gin.H{"error": msg})
}

func (s *Server) internal(c *gin.Context, err error) {
	s.log.Error("request failed", "path", c.FullPath(), "err", err)
	abortJSON(c, http.StatusInternalServerError, "internal error")
}
