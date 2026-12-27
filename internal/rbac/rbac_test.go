package rbac

import "testing"

func TestPolicy(t *testing.T) {
	e, err := NewMemoryEnforcer()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		role, path, method string
		want               bool
	}{
		{"guest", "/auth/login", "POST", true},
		{"guest", "/auth/me", "GET", false},
		{"guest", "/admin/users/:id/role", "PATCH", false},
		{"guest", "/unknown", "GET", false},
		{"user", "/auth/me", "GET", true},
		{"user", "/admin/users/:id/role", "PATCH", false},
		{"admin", "/admin/users/:id/role", "PATCH", true},
		{"admin", "/auth/me", "GET", true},
	}

	for _, tc := range cases {
		got, err := e.Enforce(tc.role, tc.path, tc.method)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("%s %s %s: want %v, got %v", tc.role, tc.method, tc.path, tc.want, got)
		}
	}
}