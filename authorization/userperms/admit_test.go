package userperms

import "testing"

func TestClusterSet(t *testing.T) {
	t.Parallel()

	set := newClusterSet([]string{"b", "", "a", "b"})
	if set.len() != 2 || !set.has("a") || !set.has("b") || set.has("") {
		t.Fatalf("set = %#v", set.names)
	}
	if set.joined() != "a|b" {
		t.Fatalf("joined = %q", set.joined())
	}
	if newClusterSet(nil).len() != 0 || newClusterSet([]string{"", ""}).joined() != "" {
		t.Fatal("empty set is not empty")
	}
}

func TestSplitTenant(t *testing.T) {
	t.Parallel()

	got := splitTenant(" b |a| b |")
	if len(got) != 3 || got[0] != "b" || got[1] != "a" || got[2] != "b" {
		t.Fatalf("split = %#v", got)
	}
	if splitTenant("") != nil || splitTenant(" | ") != nil {
		t.Fatal("empty split returned names")
	}
}

func TestDerive(t *testing.T) {
	t.Parallel()

	got, err := derive(newClusterSet([]string{"b", "a", "a"}), 10)
	if err != nil || got.String() != "a|b" {
		t.Fatalf("derive = %q %v", got, err)
	}
	if _, err = derive(clusterSet{}, 10); err != errNoClusters {
		t.Fatalf("empty = %v", err)
	}
	_, err = derive(newClusterSet([]string{"a", "b"}), 1)
	tooMany, ok := err.(*tooManyTenantsError)
	if !ok || tooMany.max != 1 || tooMany.n != 2 {
		t.Fatalf("cap = %#v", err)
	}
	dotted, err := derive(newClusterSet([]string{"cluster.a"}), 10)
	if err != nil || dotted.String() != "cluster.a" {
		t.Fatalf("dotted = %q %v", dotted, err)
	}
}

func TestAdmit(t *testing.T) {
	t.Parallel()

	allowed := newClusterSet([]string{"a", "c"})
	got, ok := admit([]string{"c", "b", "c", "a"}, allowed)
	if !ok || got.String() != "c|a" {
		t.Fatalf("admit = %q %t", got, ok)
	}
	if _, ok = admit(nil, allowed); ok {
		t.Fatal("empty request admitted")
	}
	if _, ok = admit([]string{"b"}, allowed); ok {
		t.Fatal("unknown name admitted")
	}
	if _, ok = admit([]string{"*"}, newClusterSet([]string{"a"})); ok {
		t.Fatal("star matched every cluster")
	}
	star, ok := admit([]string{"*"}, newClusterSet([]string{"*"}))
	if !ok || star.String() != "*" {
		t.Fatalf("literal star = %q %t", star, ok)
	}
}
