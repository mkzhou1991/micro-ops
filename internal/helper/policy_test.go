package helper

import (
	"context"
	"errors"
	"testing"

	"github.com/mkzhou1991/micro-ops/gen/helperv1"
)

func TestPolicyDefaultIsConservative(t *testing.T) {
	p, err := LoadPolicy("")
	if err != nil {
		t.Fatal(err)
	}
	if p.AllowServiceManage || p.AllowContainerManage || p.AllowCleanup || p.AllowProcessSignal || p.AllowPortACL {
		t.Fatalf("default policy must disable write methods: %+v", p)
	}
	if p.unitAllowed("nginx.service") != true || p.unitAllowed("bash.service") != false {
		t.Fatal("unit allowlist mismatch")
	}
}

func TestMethodWhitelistClosed(t *testing.T) {
	if readMethods["exec"] || writeMethods["exec"] || readMethods["shell"] || writeMethods["docker.pull"] {
		t.Fatal("forbidden generic methods present in whitelist")
	}
	if !readMethods["processes.list"] || !writeMethods["process.signal"] || !writeMethods["port.acl.apply"] {
		t.Fatal("required allowlisted methods missing")
	}
	// Unknown methods have no category.
	if readMethods["nope"] || writeMethods["nope"] {
		t.Fatal("unknown method accepted")
	}
}

func TestCodedErrorCarriesCode(t *testing.T) {
	var err error = codeErr("policy_denied", "denied")
	var ce *codedError
	if !errors.As(err, &ce) || ce.Code != "policy_denied" {
		t.Fatalf("coded error lost: %v", err)
	}
	svc := NewService(DefaultPolicy())
	resp, err := svc.Call(context.Background(), &helperv1.HelperRequest{Method: "service.restart"})
	if err != nil {
		t.Fatalf("Call transport error: %v", err)
	}
	if resp.Ok {
		t.Fatal("unauthenticated/unauthorized helper call succeeded")
	}
}
