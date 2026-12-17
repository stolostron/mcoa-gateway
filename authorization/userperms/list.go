package userperms

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	clusterviewclientset "github.com/stolostron/cluster-lifecycle-api/client/clusterview/clientset/versioned"
	clusterviewv1alpha1 "github.com/stolostron/cluster-lifecycle-api/clusterview/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	// listTimeout bounds one hub list. The caller's context is detached first,
	// so a disconnected caller does not cancel the load other waiters share.
	listTimeout = 10 * time.Second

	// pageSize is one UserPermissions page. Continue is followed until it is empty.
	pageSize int64 = 500

	hubQPS   = 50
	hubBurst = 100

	hubUserAgent = "mcoa-gateway-userperms"
)

var (
	// errHubDenied is a 401 or 403 from the apiserver.
	errHubDenied = errors.New("hub denied the userpermissions list")
	// errHubUnavailable is a timeout, a transport error, or any other list failure.
	errHubUnavailable = errors.New("hub userpermissions list failed")
)

// hubLoader lists UserPermissions with the gateway credentials and impersonates
// the authenticated subject. OpenShift cookie tokens are not hub tokens.
// The gateway service account must be allowed to impersonate that user and those groups.
// Only the object named name contributes clusters. A missing object is an empty set.
type hubLoader struct {
	base *rest.Config
	name string
}

func newHubLoader(cfg *rest.Config, name string) hubLoader {
	return hubLoader{base: cfg, name: name}
}

func (h hubLoader) Clusters(ctx context.Context, user string, groups []string) (clusterSet, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), listTimeout)
	defer cancel()

	cfg := rest.CopyConfig(h.base)
	cfg.Impersonate = rest.ImpersonationConfig{
		UserName: user,
		Groups:   uniqueGroups(groups),
	}
	cs, err := clusterviewclientset.NewForConfig(cfg)
	if err != nil {
		return clusterSet{}, fmt.Errorf("%w: %v", errHubUnavailable, err)
	}
	api := cs.ClusterviewV1alpha1().UserPermissions()

	var names []string
	var cont string
	for {
		list, err := api.List(ctx, metav1.ListOptions{Limit: pageSize, Continue: cont})
		if err != nil {
			return clusterSet{}, hubErr(err)
		}
		names = append(names, clustersFrom(list.Items, h.name)...)
		cont = list.Continue
		if cont == "" {
			return newClusterSet(names), nil
		}
	}
}

func clustersFrom(items []clusterviewv1alpha1.UserPermission, name string) []string {
	var names []string
	for i := range items {
		if items[i].Name != name {
			continue
		}
		for _, binding := range items[i].Status.Bindings {
			if binding.Cluster == "" {
				continue
			}
			names = append(names, binding.Cluster)
		}
	}
	return names
}

func hubErr(err error) error {
	if apierrors.IsUnauthorized(err) || apierrors.IsForbidden(err) {
		return fmt.Errorf("%w: %v", errHubDenied, err)
	}
	return fmt.Errorf("%w: %v", errHubUnavailable, err)
}

// uniqueGroups drops empty names, sorts, and de-duplicates.
// The result is what impersonation sends and what the cache key uses.
func uniqueGroups(groups []string) []string {
	if len(groups) == 0 {
		return nil
	}
	out := make([]string, 0, len(groups))
	for _, group := range groups {
		if group != "" {
			out = append(out, group)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// loadHubConfig loads the gateway hub config.
// An empty path uses rest.InClusterConfig. Otherwise path is a kubeconfig file.
// Impersonation from the kubeconfig is cleared. Each list sets its own subject.
func loadHubConfig(path string) (*rest.Config, error) {
	var (
		cfg *rest.Config
		err error
	)
	if path == "" {
		cfg, err = rest.InClusterConfig()
	} else {
		cfg, err = clientcmd.BuildConfigFromFlags("", path)
	}
	if err != nil {
		return nil, err
	}
	cfg.QPS = hubQPS
	cfg.Burst = hubBurst
	cfg.UserAgent = hubUserAgent
	cfg.Impersonate = rest.ImpersonationConfig{}
	return cfg, nil
}
