package mesh

import (
	"context"
	"encoding/json"
	"net/netip"
	"os/exec"
	"time"
)

// Diagnostics is a local, read-only snapshot. It contains no peer endpoints or names.
type Diagnostics struct {
	VirtualIP                string
	Direct, Relayed, Unknown int
}

func readDiagnostics(ctx context.Context, cli string, args ...string) (Diagnostics, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, cli, append(args, "status", "--json")...).Output()
	if err != nil {
		return Diagnostics{}, ErrLocalService
	}
	return parseDiagnostics(b)
}

func parseDiagnostics(b []byte) (Diagnostics, error) {
	var s struct {
		BackendState string
		TailscaleIPs []netip.Addr
		Peer         map[string]struct {
			Active                    bool
			CurAddr, Relay, PeerRelay string
		}
	}
	if json.Unmarshal(b, &s) != nil || s.BackendState != "Running" ||
		len(s.TailscaleIPs) == 0 || !s.TailscaleIPs[0].IsValid() {
		return Diagnostics{}, ErrLocalService
	}
	d := Diagnostics{VirtualIP: s.TailscaleIPs[0].String()}
	for _, p := range s.Peer {
		if !p.Active {
			continue
		}
		// Match upstream CLI precedence. A peer's home relay alone does
		// not establish that an idle peer is sending through it.
		switch {
		case p.CurAddr != "":
			d.Direct++
		case p.PeerRelay != "" || p.Relay != "":
			d.Relayed++
		default:
			d.Unknown++
		}
	}
	return d, nil
}
