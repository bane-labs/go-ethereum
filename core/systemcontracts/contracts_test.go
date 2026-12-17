package systemcontracts

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestPQSystemContractABIs(t *testing.T) {
	if _, err := GovernanceABI.Pack("nextEpochStartHeight"); err != nil {
		t.Fatalf("failed to pack Governance.nextEpochStartHeight: %v", err)
	}
	if _, err := KeyManagementABIBasic.Pack("onPersistV3"); err != nil {
		t.Fatalf("failed to pack KeyManagement.onPersistV3: %v", err)
	}
	if _, err := KeyManagementABIBasic.Pack("pqKemPubkeys", common.HexToAddress("0x1")); err != nil {
		t.Fatalf("failed to pack KeyManagement.pqKemPubkeys: %v", err)
	}
	if _, err := KeyManagementABIBasic.Pack("getPQCommitteeBundle", common.Big1); err != nil {
		t.Fatalf("failed to pack KeyManagement.getPQCommitteeBundle: %v", err)
	}
	pk := make([]byte, 1184)
	if _, err := KeyManagementABIBasic.Pack("registerPQKemKey", common.HexToAddress("0x1"), pk); err != nil {
		t.Fatalf("failed to pack KeyManagement.registerPQKemKey: %v", err)
	}
}
