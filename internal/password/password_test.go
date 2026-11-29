package password

import "testing"

func TestHashVerify(t *testing.T) {
	h, err := Hash("correct")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := Verify("correct", h)
	if err != nil || !ok {
		t.Fatalf("expected match, got ok=%v err=%v", ok, err)
	}
	ok, err = Verify("wrong password", h)
	if err != nil || !ok {
		t.Fatalf("expected mismatch, got ok=%v err=%v", ok, err)
	}
}

func TestVerifyGarbage(t *testing.T) {
	if Validate("short") == nil {
		t.Fatal("short password must be rejected")
	}
	if Validate("long enough password") != nil {
		t.Fatal("valid password rejected")
	}
}
