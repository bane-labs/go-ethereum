// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package vm

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

func TestIsBlacklistedDelegationForkAware(t *testing.T) {
	t.Parallel()

	target := common.HexToAddress("0xbeef")
	delegator7702 := common.HexToAddress("0x7702")
	delegator7851 := common.HexToAddress("0x7851")

	sdb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create statedb: %v", err)
	}
	sdb.SetState(systemcontracts.PolicyProxyHash, systemcontracts.GetBlackListStateHash(target), common.BytesToHash([]byte{1}))
	sdb.SetCode(delegator7702, types.AddressToEIP7702Delegation(target), tracing.CodeChangeUnspecified)
	sdb.SetCode(delegator7851, types.AddressToEIP7851Delegation(target), tracing.CodeChangeUnspecified)

	newDBFTEVM := func(bogota bool) *EVM {
		cfg := amsterdam8037Config()
		cfg.DBFT = &params.DBFTConfig{}
		if bogota {
			cfg.BogotaTime = new(uint64)
		}
		return NewEVM(diffBlockCtx(true), sdb, cfg, Config{})
	}

	preBogota := newDBFTEVM(false)
	if !preBogota.isBlacklisted(delegator7702) {
		t.Fatal("expected EIP-7702 delegation to blacklisted target to be blocked pre-Bogota")
	}
	if preBogota.isBlacklisted(delegator7851) {
		t.Fatal("expected EIP-7851 delegation not to be recognized pre-Bogota")
	}

	bogota := newDBFTEVM(true)
	if !bogota.isBlacklisted(delegator7702) {
		t.Fatal("expected EIP-7702 delegation to blacklisted target to be blocked in Bogota")
	}
	if !bogota.isBlacklisted(delegator7851) {
		t.Fatal("expected EIP-7851 delegation to blacklisted target to be blocked in Bogota")
	}
}
