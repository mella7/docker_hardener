package diff

import "testing"

func TestUnified(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n"
	b := "1\n2\n3\nfour\n5\n6\n7\n8\n9\n10\n11\n12\nthirteen\n"
	want := `--- a
+++ b
@@ -1,7 +1,7 @@
 1
 2
 3
-4
+four
 5
 6
 7
@@ -10,3 +10,4 @@
 10
 11
 12
+thirteen
`
	if got := Unified("a", "b", a, b, 3); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestEqual(t *testing.T) {
	if d := Unified("a", "b", "x\n", "x\n", 3); d != "" {
		t.Errorf("expected empty diff, got %q", d)
	}
}

func TestInsertAtStart(t *testing.T) {
	want := "--- a\n+++ b\n@@ -0,0 +1 @@\n+new\n"
	if got := Unified("a", "b", "", "new\n", 3); got != want {
		t.Errorf("got %q", got)
	}
}
