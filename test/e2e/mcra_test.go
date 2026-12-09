//go:build integration

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/efficientgo/core/testutil"
	"github.com/efficientgo/e2e"
	mcrav1beta1 "github.com/stolostron/multicluster-role-assignment/api/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/transport"
	clusterv1beta1 "open-cluster-management.io/api/cluster/v1beta1"

	"github.com/stolostron/mcoa-gateway/test/testtls"
)

const mcraTenantsYAML = `tenants:
- name: __mcoa_default__
  id: 1610b0c3-c509-4592-a256-a1871353dbfa
  mTLS: {}
`

const (
	mcraUpstreamBody       = `{"status":"success","data":{"resultType":"vector","result":[]}}`
	mcraTracesTenantHeader = "X-Tenant"
)

func TestMCRAAuthorization(t *testing.T) {
	t.Parallel()

	e, err := e2e.New(e2e.WithName(uniqueE2ENetworkName(t)))
	testutil.Ok(t, err)
	t.Cleanup(e.Close)

	var hub mcraRecorded[mcraHubHit]
	var upstream mcraRecorded[mcraUpstreamHit]
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		t.Logf("hub requests:\n%s", formatHits(hub.copy()))
		t.Logf("upstream requests:\n%s", formatHits(upstream.copy()))
	})

	hubAddr := serveOnHost(t, e, mcraHubHandler(&hub), hubTLSConfig(t))
	upAddr := serveOnHost(t, e, mcraUpstreamHandler(&upstream), nil)
	kubeconfig := writeMCRAKubeconfig(t, e, "https://"+hubAddr)
	writeMCRACerts(t, e)
	writeMCRATenants(t, e)

	api, err := newObservatoriumAPIService(
		e,
		withMetricsEndpoints("http://"+upAddr, "http://"+upAddr),
		withJaegerEndpoint("http://"+upAddr),
		withMCRAKubeconfig(kubeconfig),
	)
	testutil.Ok(t, err)
	testutil.Ok(t, e2e.StartAndWaitReady(api))

	endpoint := api.Endpoint("https")
	metricsURL := "https://" + endpoint + "/api/metrics/v1/api/v1/query?query=up"
	tracesURL := "https://" + endpoint + "/api/traces/v1/api/services"
	alice := mcraClient(t, e, "alice.pem", "alice.key")
	bob := mcraClient(t, e, "bob.pem", "bob.key")
	dave := mcraClient(t, e, "dave.pem", "dave.key")

	t.Run("derive_ignores_client_header", func(t *testing.T) {
		before := upstream.len()
		code, body := mcraDo(t, alice, metricsURL, metricsTenantHeader, "client-supplied")
		testutil.Equals(t, http.StatusOK, code, "%s", body)
		assertMetricsUpstream(t, upstream.after(before), "cluster-a|cluster-b",
			[]string{"cluster-a", "cluster-b"}, []string{"client-supplied"})
		assertHubListedAsItself(t, hub.copy())
	})

	t.Run("derive_without_client_header", func(t *testing.T) {
		before := upstream.len()
		code, body := mcraDo(t, alice, metricsURL, "", "")
		testutil.Equals(t, http.StatusOK, code, "%s", body)
		assertMetricsUpstream(t, upstream.after(before), "cluster-a|cluster-b", nil, nil)
	})

	t.Run("derive_group_from_cert_ou", func(t *testing.T) {
		before := upstream.len()
		code, body := mcraDo(t, dave, metricsURL, "", "")
		testutil.Equals(t, http.StatusOK, code, "%s", body)
		assertMetricsUpstream(t, upstream.after(before), "cluster-z", []string{"cluster-z"}, []string{"cluster-a"})
	})

	t.Run("derive_denies_empty_grant", func(t *testing.T) {
		before := upstream.len()
		code, body := mcraDo(t, bob, metricsURL, metricsTenantHeader, "cluster-a")
		testutil.Equals(t, http.StatusForbidden, code, "%s", body)
		testutil.Equals(t, "no access to any cluster", promError(body), "%s", body)
		testutil.Equals(t, before, upstream.len())
	})

	t.Run("intersect_keeps_request_order", func(t *testing.T) {
		before := upstream.len()
		code, body := mcraDo(t, alice, tracesURL, mcraTracesTenantHeader, "cluster-b|nope|cluster-a")
		testutil.Equals(t, http.StatusOK, code, "%s", body)
		assertTracesUpstream(t, upstream.after(before), "cluster-b|cluster-a")
	})

	t.Run("intersect_denies_unknown_cluster", func(t *testing.T) {
		before := upstream.len()
		code, body := mcraDo(t, alice, tracesURL, mcraTracesTenantHeader, "nope")
		testutil.Equals(t, http.StatusForbidden, code, "%s", body)
		testutil.Equals(t, "no access to the requested clusters", promError(body), "%s", body)
		testutil.Equals(t, before, upstream.len())
	})

	t.Run("intersect_requires_header", func(t *testing.T) {
		before := upstream.len()
		code, body := mcraDo(t, alice, tracesURL, "", "")
		testutil.Equals(t, http.StatusBadRequest, code, "%s", body)
		testutil.Equals(t, before, upstream.len())
	})
}

func serveOnHost(t *testing.T, e e2e.Environment, handler http.Handler, tlsConfig *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	testutil.Ok(t, err)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second, TLSConfig: tlsConfig}
	go func() {
		if tlsConfig == nil {
			_ = srv.Serve(ln)
			return
		}
		_ = srv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() { _ = srv.Close() })
	_, port, err := net.SplitHostPort(ln.Addr().String())
	testutil.Ok(t, err)
	return net.JoinHostPort(e.HostAddr(), port)
}

func hubTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testutil.Ok(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hub"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost", "host.docker.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	testutil.Ok(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	testutil.Ok(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	testutil.Ok(t, err)
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func mcraHubHandler(log *mcraRecorded[mcraHubHit]) http.Handler {
	assignments := mcrav1beta1.MulticlusterRoleAssignmentList{
		TypeMeta: metav1.TypeMeta{
			Kind:       "MulticlusterRoleAssignmentList",
			APIVersion: mcrav1beta1.GroupVersion.String(),
		},
		Items: []mcrav1beta1.MulticlusterRoleAssignment{
			mcraAssignment("User", "alice", "sets", "app"),
			mcraAssignment("User", "bob", "sets", "missing"),
			mcraAssignment("Group", "sre", "sets", "plat"),
		},
	}
	decisions := clusterv1beta1.PlacementDecisionList{
		TypeMeta: metav1.TypeMeta{
			Kind:       "PlacementDecisionList",
			APIVersion: clusterv1beta1.GroupVersion.String(),
		},
		Items: []clusterv1beta1.PlacementDecision{
			placementDecision("sets", "app", "app", "cluster-a", "cluster-b"),
			placementDecision("sets", "plat", "plat", "cluster-z"),
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(mcraHubHit{
			method:           r.Method,
			path:             r.URL.Path,
			authorization:    r.Header.Get("Authorization"),
			impersonateUser:  r.Header.Get(transport.ImpersonateUserHeader),
			impersonateGroup: strings.Join(r.Header.Values(transport.ImpersonateGroupHeader), ","),
		})
		if r.Header.Get("Authorization") != "Bearer gateway-token" ||
			r.Header.Get(transport.ImpersonateUserHeader) != "" ||
			len(r.Header.Values(transport.ImpersonateGroupHeader)) > 0 {
			writeUnauthorized(w)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/multiclusterroleassignments"):
			writeJSON(w, assignments)
		case strings.HasSuffix(r.URL.Path, "/placementdecisions"):
			writeJSON(w, decisions)
		default:
			http.NotFound(w, r)
		}
	})
}

func mcraUpstreamHandler(log *mcraRecorded[mcraUpstreamHit]) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(mcraUpstreamHit{
			method:       r.Method,
			path:         r.URL.Path,
			rawQuery:     r.URL.RawQuery,
			thanosTenant: r.Header.Get(metricsTenantHeader),
			xTenant:      r.Header.Get(mcraTracesTenantHeader),
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(mcraUpstreamBody))
	})
}

func mcraAssignment(kind, name, namespace, placement string) mcrav1beta1.MulticlusterRoleAssignment {
	return mcrav1beta1.MulticlusterRoleAssignment{
		Spec: mcrav1beta1.MulticlusterRoleAssignmentSpec{
			Subject: mcrav1beta1.Subject{Kind: kind, Name: name},
			RoleAssignments: []mcrav1beta1.RoleAssignment{{
				Name:        "view",
				ClusterRole: "view",
				ClusterSelection: mcrav1beta1.ClusterSelection{
					Type: "placements",
					Placements: []mcrav1beta1.PlacementRef{{
						Namespace: namespace,
						Name:      placement,
					}},
				},
			}},
		},
	}
}

func placementDecision(namespace, placement, name string, clusters ...string) clusterv1beta1.PlacementDecision {
	items := make([]clusterv1beta1.ClusterDecision, 0, len(clusters))
	for _, cluster := range clusters {
		items = append(items, clusterv1beta1.ClusterDecision{ClusterName: cluster, Reason: "Selected"})
	}
	return clusterv1beta1.PlacementDecision{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			Labels:    map[string]string{clusterv1beta1.PlacementLabel: placement},
		},
		Status: clusterv1beta1.PlacementDecisionStatus{Decisions: items},
	}
}

func writeMCRAKubeconfig(t *testing.T, e e2e.Environment, server string) string {
	t.Helper()
	if !strings.HasPrefix(server, "https://") {
		t.Fatalf("hub URL %q is not https", server)
	}
	path := filepath.Join(e.SharedDir(), "kubeconfig")
	body := []byte(`apiVersion: v1
kind: Config
clusters:
- name: hub
  cluster:
    server: ` + server + `
    insecure-skip-tls-verify: true
users:
- name: sa
  user:
    token: gateway-token
    as: somebody
contexts:
- name: ctx
  context:
    cluster: hub
    user: sa
current-context: ctx
`)
	testutil.Ok(t, os.WriteFile(path, body, 0o600))
	return path
}

func writeMCRACerts(t *testing.T, e e2e.Environment) {
	t.Helper()
	testutil.Ok(t, testtls.GenerateCertsWithClients(
		filepath.Join(e.SharedDir(), certsSharedDir),
		getContainerName(e, "mcoa-gateway"),
		[]string{
			getContainerName(e, "mcoa-gateway"),
			"127.0.0.1",
			"host.docker.internal",
		},
		testtls.ClientCert{FilePrefix: "alice", CommonName: "alice", OU: "clients"},
		testtls.ClientCert{FilePrefix: "bob", CommonName: "bob", OU: "clients"},
		testtls.ClientCert{FilePrefix: "dave", CommonName: "dave", OU: "sre"},
	))
}

func writeMCRATenants(t *testing.T, e e2e.Environment) {
	t.Helper()
	dir := filepath.Join(e.SharedDir(), configSharedDir)
	testutil.Ok(t, os.MkdirAll(dir, 0o755))
	testutil.Ok(t, os.WriteFile(filepath.Join(dir, "tenants.yaml"), []byte(mcraTenantsYAML), 0o644))
}

func mcraClient(t *testing.T, e e2e.Environment, certFile, keyFile string) *http.Client {
	t.Helper()
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: getTLSClientConfigWithClientCert(t, e, certFile, keyFile),
		},
	}
}

func mcraDo(t *testing.T, client *http.Client, url, header, value string) (int, []byte) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var (
		code int
		body []byte
	)
	for {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		testutil.Ok(t, err)
		if header != "" {
			req.Header.Set(header, value)
		}
		res, err := client.Do(req)
		testutil.Ok(t, err)
		body, err = io.ReadAll(res.Body)
		testutil.Ok(t, res.Body.Close())
		testutil.Ok(t, err)
		code = res.StatusCode
		if promError(body) == "default tenant authenticator is not registered" && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		return code, body
	}
}

func assertMetricsUpstream(t *testing.T, hits []mcraUpstreamHit, tenant string, has, lacks []string) {
	t.Helper()
	testutil.Assert(t, len(hits) > 0, "%+v", hits)
	for _, hit := range hits {
		testutil.Equals(t, tenant, hit.thanosTenant, "%+v", hit)
		for _, part := range has {
			testutil.Assert(t, strings.Contains(hit.rawQuery, part), "%s", hit.rawQuery)
		}
		for _, part := range lacks {
			testutil.Assert(t, !strings.Contains(hit.rawQuery, part), "%s", hit.rawQuery)
		}
	}
}

func assertTracesUpstream(t *testing.T, hits []mcraUpstreamHit, tenant string) {
	t.Helper()
	testutil.Assert(t, len(hits) > 0, "%+v", hits)
	for _, hit := range hits {
		testutil.Equals(t, tenant, hit.xTenant, "%+v", hit)
	}
}

func assertHubListedAsItself(t *testing.T, hits []mcraHubHit) {
	t.Helper()
	saw := map[string]bool{}
	for _, hit := range hits {
		var resource string
		switch {
		case strings.HasSuffix(hit.path, "/multiclusterroleassignments"):
			resource = "/multiclusterroleassignments"
		case strings.HasSuffix(hit.path, "/placementdecisions"):
			resource = "/placementdecisions"
		default:
			continue
		}
		testutil.Equals(t, "Bearer gateway-token", hit.authorization, "%+v", hit)
		testutil.Equals(t, "", hit.impersonateUser, "%+v", hit)
		testutil.Equals(t, "", hit.impersonateGroup, "%+v", hit)
		saw[resource] = true
	}
	testutil.Equals(t, true, saw["/multiclusterroleassignments"], "%+v", hits)
	testutil.Equals(t, true, saw["/placementdecisions"], "%+v", hits)
}

func promError(body []byte) string {
	var parsed struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ""
	}
	return parsed.Error
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(&metav1.Status{
		TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status:   metav1.StatusFailure,
		Message:  http.StatusText(http.StatusUnauthorized),
		Reason:   metav1.StatusReasonUnauthorized,
		Code:     http.StatusUnauthorized,
	})
}

func formatHits[T any](hits []T) string {
	if len(hits) == 0 {
		return "(none)"
	}
	lines := make([]string, len(hits))
	for i, hit := range hits {
		lines[i] = fmt.Sprintf("%+v", hit)
	}
	return strings.Join(lines, "\n")
}

type mcraHubHit struct {
	method           string
	path             string
	authorization    string
	impersonateUser  string
	impersonateGroup string
}

type mcraUpstreamHit struct {
	method       string
	path         string
	rawQuery     string
	thanosTenant string
	xTenant      string
}

type mcraRecorded[T any] struct {
	mu   sync.Mutex
	hits []T
}

func (l *mcraRecorded[T]) add(hit T) {
	l.mu.Lock()
	l.hits = append(l.hits, hit)
	l.mu.Unlock()
}

func (l *mcraRecorded[T]) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.hits)
}

func (l *mcraRecorded[T]) copy() []T {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]T, len(l.hits))
	copy(out, l.hits)
	return out
}

func (l *mcraRecorded[T]) after(n int) []T {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.hits) {
		return nil
	}
	out := make([]T, len(l.hits)-n)
	copy(out, l.hits[n:])
	return out
}
