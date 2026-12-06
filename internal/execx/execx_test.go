package execx

import (
	"reflect"
	"testing"
)

func TestMergeEnv(t *testing.T) {
	base := []string{"PATH=/bin", "AWS_PROFILE=personal", "AWS_ACCESS_KEY_ID=AKIA..."}
	got := MergeEnv(base, []string{"AWS_PROFILE=acme-dev", "AWS_ACCESS_KEY_ID"})
	want := []string{"PATH=/bin", "AWS_PROFILE=acme-dev"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
