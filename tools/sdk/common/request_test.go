package common

import "testing"

func TestScopeAndTargetBounds(t *testing.T) {
	valid := Request{Scope: "10.0.0.0/24", Target: "10.0.0.1", Ports: []int{80}, Timeout: 0.5}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/8", "::1/128"} {
		value := valid
		value.Scope = scope
		if value.Validate() == nil {
			t.Fatalf("accepted %s", scope)
		}
	}
	invalid := valid
	invalid.Target = "10.0.1.1"
	if invalid.Validate() == nil {
		t.Fatal("accepted foreign target")
	}
	invalid = valid
	invalid.Ports = []int{0}
	if invalid.Validate() == nil {
		t.Fatal("accepted invalid port")
	}
}
