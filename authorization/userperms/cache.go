package userperms

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

const defaultTTL = 30 * time.Second

// loader returns the cluster set for one impersonated subject.
type loader interface {
	Clusters(ctx context.Context, user string, groups []string) (clusterSet, error)
}

// cache stores one successful cluster set per subject.
// mu guards entries and flights. Do not copy a cache by value.
type cache struct {
	ttl     time.Duration
	now     func() time.Time
	load    loader
	mu      sync.Mutex
	entries map[string]*cacheEntry
	flights map[string]*flight
}

type cacheEntry struct {
	set     clusterSet
	expires time.Time
}

type flight struct {
	done chan struct{}
	set  clusterSet
	err  error
}

func newCache(ttl time.Duration, now func() time.Time, load loader) *cache {
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if now == nil {
		now = time.Now
	}
	return &cache{
		ttl:     ttl,
		now:     now,
		load:    load,
		entries: map[string]*cacheEntry{},
		flights: map[string]*flight{},
	}
}

// clusters returns the allow-list for user and groups.
// One load serves every waiter for that subject. Errors are not cached.
// The load uses a fresh context, so a caller cancel does not cancel it and the
// loader cannot see the request bearer token. listTimeout bounds that load.
func (c *cache) clusters(ctx context.Context, user string, groups []string) (set clusterSet, err error) {
	key := identityKey(user, groups)
	c.mu.Lock()
	if entry, ok := c.entries[key]; ok && c.now().Before(entry.expires) {
		set = entry.set
		c.mu.Unlock()
		return set, nil
	}
	delete(c.entries, key)
	if f, ok := c.flights[key]; ok {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return clusterSet{}, ctx.Err()
		case <-f.done:
			return f.set, f.err
		}
	}
	f := &flight{done: make(chan struct{})}
	c.flights[key] = f
	c.mu.Unlock()

	defer func() {
		if rec := recover(); rec != nil {
			set = clusterSet{}
			err = fmt.Errorf("userperms: list panicked: %v", rec)
			f.set = clusterSet{}
			f.err = err
		}
		c.mu.Lock()
		if c.flights[key] == f {
			delete(c.flights, key)
		}
		c.mu.Unlock()
		close(f.done)
	}()

	loadCtx, cancel := context.WithTimeout(context.Background(), listTimeout)
	defer cancel()

	set, err = c.load.Clusters(loadCtx, user, uniqueGroups(groups))
	if err != nil {
		f.err = err
		set = clusterSet{}
		return set, err
	}
	f.set = set
	c.mu.Lock()
	c.entries[key] = &cacheEntry{set: set, expires: c.now().Add(c.ttl)}
	c.mu.Unlock()
	return set, nil
}

func identityKey(user string, groups []string) string {
	return user + "\x00" + strings.Join(uniqueGroups(groups), "\x00")
}

// cacheKey shares caches across NewMiddleware calls.
// Mode and MaxTenants are not part of the key.
type cacheKey struct {
	kubeconfig string
	ttl        time.Duration
	name       string
}

var (
	cachesMu sync.Mutex
	caches   map[cacheKey]*cache
)

// acquireCache returns the shared cache, or a private one when a test seam is set.
// A non-nil loader or a non-nil now does not call loadHubConfig.
func acquireCache(opts Options) *cache {
	if opts.loader != nil || opts.now != nil {
		return newCache(opts.TTL, opts.now, opts.loader)
	}
	if opts.Name == "" {
		panic("userperms: empty userpermission name")
	}
	cachesMu.Lock()
	defer cachesMu.Unlock()
	if caches == nil {
		caches = make(map[cacheKey]*cache)
	}
	key := cacheKey{kubeconfig: opts.Kubeconfig, ttl: opts.TTL, name: opts.Name}
	if cached, ok := caches[key]; ok {
		return cached
	}
	cfg, err := loadHubConfig(opts.Kubeconfig)
	if err != nil {
		panic(fmt.Errorf("userperms: load hub config: %w", err))
	}
	cached := newCache(opts.TTL, nil, newHubLoader(cfg, opts.Name))
	caches[key] = cached
	return cached
}
