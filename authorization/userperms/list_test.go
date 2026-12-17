package userperms

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	clusterviewv1alpha1 "github.com/stolostron/cluster-lifecycle-api/clusterview/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"
)

func TestHubListUsesNamedObject(t *testing.T) {
	t.Parallel()

	var continues []string
	var users []string
	var groups []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gateway-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		users = append(users, r.Header.Get(transport.ImpersonateUserHeader))
		groups = append(groups, r.Header.Get(transport.ImpersonateGroupHeader))
		continues = append(continues, r.URL.Query().Get("continue"))
		switch r.URL.Query().Get("continue") {
		case "":
			writeList(w, "page-2",
				permission("admin", "evil"),
				permission("view", "cluster-b", ""),
			)
		case "page-2":
			writeList(w, "", permission("view", "cluster-a", "cluster-b"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	loader := hubLoader{
		base: &rest.Config{Host: srv.URL, BearerToken: "gateway-token"},
		name: "view",
	}
	set, err := loader.Clusters(context.Background(), "alice", []string{"sre", "", "sre"})
	if err != nil {
		t.Fatal(err)
	}
	if set.joined() != "cluster-a|cluster-b" {
		t.Fatalf("clusters = %q", set.joined())
	}
	if len(continues) != 2 || continues[0] != "" || continues[1] != "page-2" {
		t.Fatalf("continues = %#v", continues)
	}
	if len(users) != 2 || users[0] != "alice" || users[1] != "alice" {
		t.Fatalf("users = %#v", users)
	}
	if len(groups) != 2 || groups[0] != "sre" || groups[1] != "sre" {
		t.Fatalf("groups = %#v", groups)
	}
}

func TestHubListMissingObjectIsEmpty(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeList(w, "", permission("admin", "cluster-a"))
	}))
	t.Cleanup(srv.Close)

	set, err := (hubLoader{
		base: &rest.Config{Host: srv.URL},
		name: "view",
	}).Clusters(context.Background(), "bob", nil)
	if err != nil || set.len() != 0 {
		t.Fatalf("set=%#v err=%v", set.names, err)
	}
}

func TestHubListDenied(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)

	_, err := (hubLoader{
		base: &rest.Config{Host: srv.URL},
		name: "view",
	}).Clusters(context.Background(), "alice", nil)
	if !errors.Is(err, errHubDenied) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadHubConfigClearsImpersonation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "kubeconfig")
	body := []byte(`apiVersion: v1
kind: Config
clusters:
- name: hub
  cluster:
    server: https://hub.example
users:
- name: sa
  user:
    token: gateway-token
    as: somebody
    as-groups:
    - leaked
contexts:
- name: ctx
  context:
    cluster: hub
    user: sa
current-context: ctx
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadHubConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BearerToken != "gateway-token" {
		t.Fatalf("token = %q", cfg.BearerToken)
	}
	if cfg.Impersonate.UserName != "" || len(cfg.Impersonate.Groups) != 0 {
		t.Fatalf("impersonation = %#v", cfg.Impersonate)
	}
	if cfg.UserAgent != hubUserAgent {
		t.Fatalf("user agent = %q", cfg.UserAgent)
	}
}

func permission(name string, clusters ...string) clusterviewv1alpha1.UserPermission {
	bindings := make([]clusterviewv1alpha1.ClusterBinding, 0, len(clusters))
	for _, cluster := range clusters {
		bindings = append(bindings, clusterviewv1alpha1.ClusterBinding{
			Cluster:    cluster,
			Scope:      clusterviewv1alpha1.BindingScopeCluster,
			Namespaces: []string{"*"},
		})
	}
	return clusterviewv1alpha1.UserPermission{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     clusterviewv1alpha1.UserPermissionStatus{Bindings: bindings},
	}
}

func writeList(w http.ResponseWriter, cont string, items ...clusterviewv1alpha1.UserPermission) {
	if items == nil {
		items = []clusterviewv1alpha1.UserPermission{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(clusterviewv1alpha1.UserPermissionList{
		TypeMeta: metav1.TypeMeta{
			Kind:       "UserPermissionList",
			APIVersion: clusterviewv1alpha1.SchemeGroupVersion.String(),
		},
		ListMeta: metav1.ListMeta{Continue: cont},
		Items:    items,
	})
}
