// Copyright 2022 The go-ethereum Authors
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

package rawdb

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/rlp"
)

// ReadSkeletonSyncStatus retrieves the serialized sync status saved at shutdown.
func ReadSkeletonSyncStatus(db ethdb.KeyValueReader) []byte {
	data, _ := db.Get(skeletonSyncStatusKey)
	return data
}

// WriteSkeletonSyncStatus stores the serialized sync status to save at shutdown.
func WriteSkeletonSyncStatus(db ethdb.KeyValueWriter, status []byte) {
	if err := db.Put(skeletonSyncStatusKey, status); err != nil {
		log.Crit("Failed to store skeleton sync status", "err", err)
	}
}

// DeleteSkeletonSyncStatus deletes the serialized sync status saved at the last
// shutdown
func DeleteSkeletonSyncStatus(db ethdb.KeyValueWriter) {
	if err := db.Delete(skeletonSyncStatusKey); err != nil {
		log.Crit("Failed to remove skeleton sync status", "err", err)
	}
}

// ReadSkeletonHeader retrieves a block header from the skeleton sync store,
func ReadSkeletonHeader(db ethdb.KeyValueReader, number uint64) *types.Header {
	data, _ := db.Get(skeletonHeaderKey(number))
	if len(data) == 0 {
		return nil
	}
	header := new(types.Header)
	if err := rlp.DecodeBytes(data, header); err != nil {
		log.Error("Invalid skeleton header RLP", "number", number, "err", err)
		return nil
	}
	return header
}

// WriteSkeletonHeader stores a block header into the skeleton sync store.
func WriteSkeletonHeader(db ethdb.KeyValueWriter, header *types.Header) {
	data, err := rlp.EncodeToBytes(header)
	if err != nil {
		log.Crit("Failed to RLP encode header", "err", err)
	}
	key := skeletonHeaderKey(header.Number.Uint64())
	if err := db.Put(key, data); err != nil {
		log.Crit("Failed to store skeleton header", "err", err)
	}
}

// DeleteSkeletonHeader removes all block header data associated with a hash.
func DeleteSkeletonHeader(db ethdb.KeyValueWriter, number uint64) {
	if err := db.Delete(skeletonHeaderKey(number)); err != nil {
		log.Crit("Failed to delete skeleton header", "err", err)
	}
}

const (
	StateSyncUnknown  = uint8(0) // flags the state snap sync is unknown
	StateSyncRunning  = uint8(1) // flags the state snap sync is not completed yet
	StateSyncFinished = uint8(2) // flags the state snap sync is completed
)

// ReadSnapSyncStatusFlag retrieves the state snap sync status flag.
func ReadSnapSyncStatusFlag(db ethdb.KeyValueReader) uint8 {
	blob, err := db.Get(snapSyncStatusFlagKey)
	if err != nil || len(blob) != 1 {
		return StateSyncUnknown
	}
	return blob[0]
}

// WriteSnapSyncStatusFlag stores the state snap sync status flag into database.
func WriteSnapSyncStatusFlag(db ethdb.KeyValueWriter, flag uint8) {
	if err := db.Put(snapSyncStatusFlagKey, []byte{flag}); err != nil {
		log.Crit("Failed to store sync status flag", "err", err)
	}
}

// ReadBeaconSyncTrustedHead retrieves the latest trusted head for beacon sync, which is supposed to be the latest finalized block.
func ReadBeaconSyncTrustedHead(db ethdb.KeyValueReader) *types.Block {
	data, _ := db.Get(beaconSyncTrustedHeadKey)
	if len(data) == 0 {
		return nil
	}
	head := new(types.Block)
	if err := rlp.DecodeBytes(data, head); err != nil {
		log.Error("Invalid beacon sync trusted head RLP", "err", err)
		return nil
	}
	return head
}

// WriteBeaconSyncTrustedHead stores the latest trusted head for beacon sync, which is supposed to be the latest finalized block.
func WriteBeaconSyncTrustedHead(db ethdb.KeyValueWriter, head *types.Block) {
	data, err := rlp.EncodeToBytes(head)
	if err != nil {
		log.Crit("Failed to RLP encode head", "err", err)
	}
	if err := db.Put(beaconSyncTrustedHeadKey, data); err != nil {
		log.Crit("Failed to store beacon sync trusted head", "err", err)
	}
}

// commitWitnessKey = commitWitnessPrefix + hash
func commitWitnessKey(hash common.Hash) []byte {
	return append(commitWitnessPrefix, hash.Bytes()...)
}

// ReadCommitWitness retrieves the persisted off-header ExtraV3 commit witness
// for the given block hash, or nil if unavailable.
func ReadCommitWitness(db ethdb.KeyValueReader, hash common.Hash) []byte {
	data, _ := db.Get(commitWitnessKey(hash))
	if len(data) == 0 {
		return nil
	}
	return data
}

// WriteCommitWitness persists the off-header ExtraV3 commit witness for a block
// so a validator can embed it as LastCommit in block H+1 even after a restart.
func WriteCommitWitness(db ethdb.KeyValueWriter, hash common.Hash, witness []byte) {
	if len(witness) == 0 {
		return
	}
	if err := db.Put(commitWitnessKey(hash), witness); err != nil {
		log.Crit("Failed to store commit witness", "hash", hash, "err", err)
	}
}
