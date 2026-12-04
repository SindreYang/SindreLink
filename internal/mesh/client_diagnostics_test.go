package mesh

import "testing"

func TestDiagnosticsDistinguishesActivePaths(t *testing.T) {
	d, err := parseDiagnostics([]byte(`{"BackendState":"Running","TailscaleIPs":["100.64.0.1"],"Peer":{
		"direct":{"Active":true,"CurAddr":"192.0.2.9:40000","Relay":"iad"},
		"derp":{"Active":true,"Relay":"sin"},
		"peer-relay":{"Active":true,"PeerRelay":"100.64.0.3:11:vni:5"},
		"unknown":{"Active":true},
		"idle":{"Active":false,"Relay":"hkg"}
	}}`))
	if err != nil || d != (Diagnostics{VirtualIP: "100.64.0.1", Direct: 1, Relayed: 2, Unknown: 1}) {
		t.Fatalf("unexpected diagnostic summary: %+v, %v", d, err)
	}
}

func TestDiagnosticsNeedsRunningBackend(t *testing.T) {
	for _, raw := range []string{
		`{"BackendState":"NeedsLogin","TailscaleIPs":["100.64.0.1"]}`,
		`{"BackendState":"Running","TailscaleIPs":[]}`,
		`{"BackendState":"Running","TailscaleIPs":["bad address"]}`,
	} {
		if _, err := parseDiagnostics([]byte(raw)); err != ErrLocalService {
			t.Fatal("reported a network address for an unavailable backend")
		}
	}
}
