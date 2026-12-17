package userperms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-kit/log"

	"github.com/stolostron/mcoa-gateway/authentication"
)

func TestMiddlewareRewritesAdmittedTenant(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	mw := NewMiddleware(Options{
		TTL:    time.Hour,
		Logger: log.NewNopLogger(),
		now:    func() time.Time { return time.Unix(50, 0) },
		loader: funcLoader(func(ctx context.Context, user string, groups []string) (clusterSet, error) {
			calls.Add(1)
			if err := tokenNotVisible(ctx); err != nil {
				return clusterSet{}, err
			}
			if user != "alice" {
				return clusterSet{}, nil
			}
			return newClusterSet([]string{"cluster-a", "cluster-c"}), nil
		}),
	})
	got := runMiddleware(t, mw, "user-token", "THANOS-TENANT", "cluster-b|cluster-a", "alice", []string{"g"})
	if got.code != http.StatusNoContent || !got.next || got.tenant != "cluster-a" {
		t.Fatalf("%+v", got)
	}
	again := runMiddleware(t, mw, "user-token", "THANOS-TENANT", "cluster-b|cluster-a", "alice", nil)
	if again.tenant != "cluster-a" || calls.Load() != 2 {
		t.Fatalf("second tenant=%q calls=%d", again.tenant, calls.Load())
	}
	third := runMiddleware(t, mw, "user-token", "THANOS-TENANT", "cluster-b|cluster-a", "alice", []string{"g"})
	if third.tenant != "cluster-a" || calls.Load() != 2 {
		t.Fatalf("cached tenant=%q calls=%d", third.tenant, calls.Load())
	}
}

func TestMiddlewareFailClosed(t *testing.T) {
	t.Parallel()

	now := func() time.Time { return time.Unix(1, 0) }
	mw := NewMiddleware(Options{
		Logger: log.NewNopLogger(),
		loader: funcLoader(func(ctx context.Context, user string, groups []string) (clusterSet, error) {
			return newClusterSet([]string{"cluster-z"}), nil
		}),
		now: now,
		TTL: time.Hour,
	})
	denied := runMiddleware(t, mw, "user-token", "THANOS-TENANT", "cluster-a", "alice", nil)
	if denied.next || denied.code != http.StatusForbidden || denied.errMsg != "no access to the requested clusters" {
		t.Fatalf("denied = %+v", denied)
	}

	missing := runMiddleware(t, mw, "super-secret-token", "THANOS-TENANT", "cluster-a", "", nil)
	if missing.next || missing.code != http.StatusUnauthorized || missing.errMsg != "subject credential required" {
		t.Fatalf("missing = %+v", missing)
	}

	logger := &captureLogger{}
	hubDenied := NewMiddleware(Options{
		Logger: logger,
		now:    now,
		TTL:    time.Hour,
		loader: funcLoader(func(ctx context.Context, user string, groups []string) (clusterSet, error) {
			if err := tokenNotVisible(ctx); err != nil {
				return clusterSet{}, err
			}
			return clusterSet{}, errHubDenied
		}),
	})
	got := runMiddleware(t, hubDenied, "super-secret-token", "X-Scope-OrgID", "cluster-a", "alice", nil)
	if got.next || got.code != http.StatusForbidden || got.errMsg != "cannot evaluate cluster access" {
		t.Fatalf("hub denied = %+v", got)
	}
	logged := fmt.Sprint(logger.got)
	if !strings.Contains(logged, "alice") || strings.Contains(logged, "super-secret-token") {
		t.Fatalf("log = %s", logged)
	}
}

func TestDeriveMiddleware(t *testing.T) {
	t.Parallel()

	mw := NewMiddleware(Options{
		Mode: ModeDerive,
		TTL:  time.Hour,
		now:  func() time.Time { return time.Unix(1, 0) },
		loader: funcLoader(func(ctx context.Context, user string, groups []string) (clusterSet, error) {
			if user == "dave" {
				return newClusterSet([]string{"cluster-z"}), nil
			}
			return newClusterSet([]string{"cluster-b", "cluster-a"}), nil
		}),
	})
	handler := authentication.WithTenantHeaderName("THANOS-TENANT")(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))

	alice := httptest.NewRequest(http.MethodGet, "/query", nil)
	alice = alice.WithContext(authentication.ContextWithIdentity(alice.Context(), "alice", nil))
	alice.Header.Set("THANOS-TENANT", "client-supplied")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, alice)
	if rec.Code != http.StatusNoContent || alice.Header.Get("THANOS-TENANT") != "cluster-a|cluster-b" {
		t.Fatalf("alice code=%d header=%q body=%s", rec.Code, alice.Header.Get("THANOS-TENANT"), rec.Body.String())
	}

	empty := NewMiddleware(Options{
		Mode: ModeDerive,
		TTL:  time.Hour,
		now:  func() time.Time { return time.Unix(1, 0) },
		loader: funcLoader(func(ctx context.Context, user string, groups []string) (clusterSet, error) {
			return clusterSet{}, nil
		}),
	})
	bobReq := httptest.NewRequest(http.MethodGet, "/query", nil)
	bobReq = bobReq.WithContext(authentication.ContextWithIdentity(bobReq.Context(), "bob", nil))
	bobRec := httptest.NewRecorder()
	authentication.WithTenantHeaderName("THANOS-TENANT")(empty(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("empty grant called next")
	}))).ServeHTTP(bobRec, bobReq)
	if bobRec.Code != http.StatusForbidden || prometheusError(t, bobRec) != "no access to any cluster" {
		t.Fatalf("bob = %d %s", bobRec.Code, bobRec.Body.String())
	}

	over := NewMiddleware(Options{
		Mode:       ModeDerive,
		MaxTenants: 1,
		TTL:        time.Hour,
		now:        func() time.Time { return time.Unix(1, 0) },
		loader: funcLoader(func(ctx context.Context, user string, groups []string) (clusterSet, error) {
			return newClusterSet([]string{"a", "b"}), nil
		}),
	})
	overReq := httptest.NewRequest(http.MethodGet, "/query", nil)
	overReq = overReq.WithContext(authentication.ContextWithIdentity(overReq.Context(), "alice", nil))
	overRec := httptest.NewRecorder()
	authentication.WithTenantHeaderName("THANOS-TENANT")(over(okHandler)).ServeHTTP(overRec, overReq)
	if overRec.Code != http.StatusBadRequest || prometheusError(t, overRec) != "too many tenants (max 1)" {
		t.Fatalf("cap = %d %s", overRec.Code, overRec.Body.String())
	}
}

func TestNewMiddlewarePanicsWithoutHubConfig(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() == nil {
			t.Fatal("missing hub config did not panic")
		}
	}()
	NewMiddleware(Options{
		Name:       "view",
		Kubeconfig: filepath.Join(t.TempDir(), "missing"),
		Logger:     log.NewNopLogger(),
	})
}

func TestChainsPanicOnBadArgs(t *testing.T) {
	t.Parallel()

	pm := authentication.NewProviderManager(log.NewNopLogger(), nil)
	mustPanic := func(want string, fn func()) {
		t.Helper()
		defer func() {
			got := recover()
			if got == nil || !strings.Contains(fmt.Sprint(got), want) {
				t.Fatalf("panic = %v, want %q", got, want)
			}
		}()
		fn()
	}
	mustPanic("nil provider manager", func() { ReadChain(nil, "THANOS-TENANT", Options{Name: "view"}) })
	mustPanic("empty tenant header", func() { ReadChain(pm, "", Options{Mode: ModeDerive, Name: "view"}) })
	mustPanic("unknown mode", func() {
		ReadChain(pm, "THANOS-TENANT", Options{Mode: Mode(99), Name: "view"})
	})
	mustPanic("nil provider manager", func() { HeaderChain(nil, "THANOS-TENANT") })
	mustPanic("empty tenant header", func() { HeaderChain(pm, "") })
	mustPanic("empty userpermission name", func() {
		NewMiddleware(Options{Kubeconfig: filepath.Join(t.TempDir(), "missing")})
	})
}

type httpResult struct {
	code   int
	errMsg string
	next   bool
	tenant string
	header string
}

func runMiddleware(t *testing.T, mw authentication.Middleware, token, header, tenant, subject string, groups []string) httpResult {
	t.Helper()
	var result httpResult
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result.next = true
		result.tenant, _ = authentication.GetTenant(r.Context())
		result.header = r.Header.Get(header)
		w.WriteHeader(http.StatusNoContent)
	})
	handler := authentication.WithAccessToken()(
		authentication.WithTenantFromHeader(header)(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if subject != "" || groups != nil {
					r = r.WithContext(authentication.ContextWithIdentity(r.Context(), subject, groups))
				}
				mw(next).ServeHTTP(w, r)
			}),
		),
	)
	req := httptest.NewRequest(http.MethodGet, "/query", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set(header, tenant)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	result.code = rec.Code
	if rec.Code != http.StatusNoContent {
		result.errMsg = prometheusError(t, rec)
	}
	return result
}

func prometheusError(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("status %d body %q: %v", rec.Code, rec.Body.String(), err)
	}
	return body["error"]
}

func tokenNotVisible(ctx context.Context) error {
	token, ok := authentication.GetAccessToken(ctx)
	if ok && token != "" {
		return fmt.Errorf("loader saw token %q", token)
	}
	return nil
}

type funcLoader func(ctx context.Context, user string, groups []string) (clusterSet, error)

func (f funcLoader) Clusters(ctx context.Context, user string, groups []string) (clusterSet, error) {
	return f(ctx, user, groups)
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
})

type captureLogger struct {
	got []any
}

func (c *captureLogger) Log(keyvals ...any) error {
	c.got = append(c.got, keyvals...)
	return nil
}

func TestHubDeniedWrap(t *testing.T) {
	t.Parallel()
	if !errors.Is(fmt.Errorf("%w: no", errHubDenied), errHubDenied) {
		t.Fatal("wrap")
	}
}
