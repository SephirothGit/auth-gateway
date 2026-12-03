package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestCSRF(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{origins: map[string]struct{}{"http://localhost:8080": {}}}

	r := gin.New()
	r.Use(s.csrf)
	r.GET("/x", func(c *gin.Context) { c.String(http.StatusOK, "ok") })
	r.POST("/x", func(c *gin.Context) { c.String(http.StatusOK, "ok") })

	cases := []struct {
		name    string
		method  string
		headers map[string]string
		want    int
	}{
		{"post allowed origin", http.MethodPost, map[string]string{"Origin": "http://localhost:8080"}, 200},
		{"post evil origin", http.MethodPost, map[string]string{"Origin": "http://evil.example"}, 403},
		{"post null origin", http.MethodPost, map[string]string{"Origin": "null"}, 403},
		{"post no headers (non-browser)", http.MethodPost, nil, 200},
		{"post cross-site fetch", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"get evil origin is safe method", http.MethodGet, map[string]string{"Origin": "http://evil.example"}, 200},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/x", nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("want %d, got %d", tc.want, w.Code)
			}
		})
	}
}
 