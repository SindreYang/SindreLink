package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var ErrNodeNotManaged = errors.New("mesh device not found")

// Device is deliberately limited to fields the SindreLink administrator needs.
type Device struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Addresses []netip.Addr `json:"addresses"`
	Online    bool         `json:"online"`
}

type headscaleNode struct {
	ID          string
	GivenName   string
	IPAddresses []netip.Addr
	Online      bool
	Tags        []string
}

func (n headscaleNode) managed() bool {
	id, err := strconv.ParseUint(n.ID, 10, 64)
	return err == nil && id != 0 && strconv.FormatUint(id, 10) == n.ID &&
		slices.Equal(n.Tags, []string{meshTag})
}

func (h *Headscale) ListDevices(ctx context.Context) ([]Device, error) {
	var out struct{ Nodes []headscaleNode }
	if err := h.requestNodes(ctx, http.MethodGet, "", &out); err != nil {
		return nil, err
	}
	devices := make([]Device, 0, len(out.Nodes))
	for _, n := range out.Nodes {
		if n.managed() {
			devices = append(devices, Device{n.ID, n.GivenName, n.IPAddresses, n.Online})
		}
	}
	return devices, nil
}

// RevokeDevice checks the current Headscale tag before deleting the node.
// Deploy with a dedicated SindreLink tag that other controllers never assign.
func (h *Headscale) RevokeDevice(ctx context.Context, id string) error {
	number, err := strconv.ParseUint(id, 10, 64)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != id {
		return ErrNodeNotManaged
	}
	var out struct{ Node headscaleNode }
	if err := h.requestNodes(ctx, http.MethodGet, "/"+id, &out); err != nil {
		return err
	}
	if out.Node.ID != id || !out.Node.managed() {
		return ErrNodeNotManaged
	}
	return h.requestNodes(ctx, http.MethodDelete, "/"+id, nil)
}

func (h *Headscale) requestNodes(ctx context.Context, method, suffix string, out any) error {
	origin, ok := strings.CutSuffix(h.endpoint, "/api/v1/preauthkey")
	if !ok {
		return errors.New("invalid Headscale endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+"/api/v1/node"+suffix, nil)
	if err != nil {
		return errors.New("invalid Headscale request")
	}
	req.Header.Set("Authorization", "Bearer "+h.apiKey)
	res, err := h.client.Do(req)
	if err != nil {
		return errors.New("Headscale device request failed")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return ErrNodeNotManaged
	}
	if res.StatusCode != http.StatusOK && !(method == http.MethodDelete && res.StatusCode == http.StatusNoContent) {
		return errors.New("Headscale rejected the device request")
	}
	if out == nil {
		return nil
	}
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(b) > limit || json.Unmarshal(b, out) != nil {
		return errors.New("invalid Headscale device response")
	}
	return nil
}
