package rbac

import (
	_ "embed"
	"strings"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/casbin/casbin/v2/persist"
)

//go:embed model.conf
var modelText string

// Правила: роль, путь, метод
var policies = [][3]string{
	{"guest", "/healthz", "GET"},
	{"guest", "/auth/register", "POST"},
	{"guest", "/auth/login", "POST"},
	{"guest", "/auth/token", "POST"},
	{"guest", "/auth/refresh", "POST"},
	{"guest", "/auth/logout", "POST"},
	{"guest", "/auth/github/*", "GET"},
	{"user", "/auth/me", "GET"},
	{"user", "/auth/logout-all", "POST"},
	{"admin", "/admin/*", "PATCH"},
}

// Наследование: admin получает всё, что есть у user.
var groupings = [][2]string{
	{"admin", "user"},
}

func loadModel() (model.Model, error) {
	text := strings.ReplaceAll(modelText, "\r\n", "\n")
	return model.NewModelFromString(text)
}

// NewEnforcer создаёт enforcer с хранением правил в БД.
func NewEnforcer(adapter persist.Adapter) (*casbin.Enforcer, error) {
	m, err := loadModel()
	if err != nil {
		return nil, err
	}
	e, err := casbin.NewEnforcer(m, adapter)
	if err != nil {
		return nil, err
	}
	return e, seed(e)
}

// NewMemoryEnforcer без базы, для тестов.
func NewMemoryEnforcer() (*casbin.Enforcer, error) {
	m, err := loadModel()
	if err != nil {
		return nil, err
	}
	e, err := casbin.NewEnforcer(m)
	if err != nil {
		return nil, err
	}
	return e, seed(e)
}

// seed добавляет правила, которых ещё нет
func seed(e *casbin.Enforcer) error {
	for _, p := range policies {
		if _, err := e.AddPolicy(p[0], p[1], p[2]); err != nil {
			return err
		}
	}
	for _, g := range groupings {
		if _, err := e.AddGroupingPolicy(g[0], g[1]); err != nil {
			return err
		}
	}
	return nil
}
