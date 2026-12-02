// Copyright 2023 NeoSPCC
//
// MIT License.

package dbft

import (
	"encoding/json"
	"testing"
)

func TestNodeInfo(t *testing.T) {
	service := New(nil, nil)
	protocol := service.MakeProtocols()[0]

	assertNodeInfo := func(want string) {
		t.Helper()
		got, err := json.Marshal(protocol.NodeInfo())
		if err != nil {
			t.Fatalf("failed to marshal node info: %v", err)
		}
		if string(got) != want {
			t.Fatalf("unexpected node info: got %s, want %s", got, want)
		}
	}

	assertNodeInfo("{}")
	service.SetNodeInfoCallback(func() *NodeInfo { return nil })
	assertNodeInfo("{}")

	service.SetNodeInfoCallback(func() *NodeInfo {
		return &NodeInfo{Height: 12, View: 3, Index: 1, Role: "Primary"}
	})
	assertNodeInfo(`{"height":12,"view":3,"index":1,"role":"Primary"}`)
}
