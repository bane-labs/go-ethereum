package dbft

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
)

func TestPreCommitPQSharesRLP(t *testing.T) {
	var s1, s2 [pqtpke.VerifiableDecryptionShareBytes]byte
	for i := range s1 {
		s1[i] = byte(i % 251)
		s2[i] = byte((i * 7) % 251)
	}
	encoded := encodeSharesV2([][pqtpke.VerifiableDecryptionShareBytes]byte{s1, s2})
	require.True(t, hasPQSharesPrefix(encoded))
	require.Len(t, encoded, 8+2*pqtpke.VerifiableDecryptionShareBytes)

	pc := &preCommit{dataExt: encoded}
	require.Equal(t, antimev.EnvelopeVersionV2, pc.Version())
	rawRLP, err := rlp.EncodeToBytes(pc)
	require.NoError(t, err)

	var decoded preCommit
	require.NoError(t, rlp.DecodeBytes(rawRLP, &decoded))
	require.Equal(t, antimev.EnvelopeVersionV2, decoded.Version())
	curr := decoded.SharesV2()
	require.Len(t, curr, 2)
	require.Equal(t, s1, curr[0])
	require.Equal(t, s2, curr[1])

	// Empty V2 payload also round-trips cleanly.
	emptyEnc := encodeSharesV2(nil)
	var emptyDec preCommit
	rawEmpty, err := rlp.EncodeToBytes(&preCommit{dataExt: emptyEnc})
	require.NoError(t, err)
	require.NoError(t, rlp.DecodeBytes(rawEmpty, &emptyDec))
	c0 := emptyDec.SharesV2()
	require.Empty(t, c0)
}

func TestPreBlockPQEndToEndDecryption(t *testing.T) {
	const (
		n = 7
		m = 5
	)
	dir := t.TempDir()
	kss := make([]*antimev.PQKeyStore, n)
	valAddrs := make([]common.Address, n)
	bundle := make([]byte, 0, n*pqtpke.KEMPublicKeySize)
	for i := 0; i < n; i++ {
		priv, err := crypto.GenerateKey()
		require.NoError(t, err)
		valAddrs[i] = crypto.PubkeyToAddress(priv.PublicKey)
		ks := antimev.NewPQKeyStore(filepath.Join(dir, "pq-ks"+string(rune('0'+i))))
		require.NoError(t, ks.Init("pwd"))
		pk, err := ks.PQKemPubKey()
		require.NoError(t, err)
		bundle = append(bundle, pk...)
		kss[i] = ks
	}
	committee, err := antimev.PQCommitteeFromBundle(bundle)
	require.NoError(t, err)

	// User creates inner transaction and encrypts it as a V2 PQ Envelope with inline ciphertext.
	userKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	userAddr := crypto.PubkeyToAddress(userKey.PublicKey)
	chainID := big.NewInt(12227332)
	txSigner := types.LatestSignerForChainID(chainID)

	innerTx, err := types.SignNewTx(userKey, txSigner, &types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     0,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       21000,
		To:        &common.Address{0xaa},
		Value:     big.NewInt(12345),
	})
	require.NoError(t, err)
	rawInner, err := innerTx.MarshalBinary()
	require.NoError(t, err)

	const epoch = uint32(3)
	const gasLimit = uint32(30000)
	_, rawSidecar, envHash, txData, envCtx, err := antimev.PQEncryptTx(committee, epoch, gasLimit, userAddr, 0, rawInner)
	require.NoError(t, err)

	outerTx, err := types.SignNewTx(userKey, txSigner, &types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     0,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       uint64(gasLimit) + 25000,
		To:        &systemcontracts.GovernanceRewardProxyHash,
		Value:     big.NewInt(0),
		Data:      txData,
	})
	require.NoError(t, err)
	require.Greater(t, outerTx.Size(), innerTx.Size())

	// Verify sidecar and insert into PQSidecarPool (as eth_uploadPQEnvelope / P2P does).
	parsedEnv, cache, verifiedHash, err := antimev.PQVerifySidecar(committee, rawSidecar, envCtx)
	require.NoError(t, err)
	require.Equal(t, envHash, verifiedHash)

	pool := antimev.NewPQSidecarPool(32, 4, time.Minute)
	require.NoError(t, pool.Add(&antimev.PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    epoch,
		Sender:   userAddr,
		Context:  envCtx,
		Raw:      rawSidecar,
		Envelope: parsedEnv,
		Cache:    cache,
	}))

	nodeIDs := make(map[common.Address]int, len(valAddrs))
	for i, addr := range valAddrs {
		nodeIDs[addr] = i + 1
	}

	// Build a PreBlock with enforceECDSASignatures=true (Phase 1 Commit fallback) and isPQ=true.
	pre := &PreBlock{
		header:                 &types.Header{Number: big.NewInt(100)},
		dkgRound:               epoch,
		enforceECDSASignatures: true,
		isPQ:                   true,
		pqCommitteeCurr:        committee,
		pqNodeIDByAddr:         nodeIDs,
		getPQSidecar:           pool.Get,
		txSigner:               txSigner,
	}
	pre.SetTransactions([]*types.Transaction{outerTx})
	require.Empty(t, pre.envelopesV1)
	require.Len(t, pre.envelopesV2, 1)

	// 5 of 7 validators produce 896-byte PQ decryption shares via PreBlock.SetData
	// using ONLY standalone PQKeyStore (legacy AmevKeystore is nil).
	collectedShares := make([]pqtpke.VerifiableDecryptionShare, 0, m)
	for i := 0; i < m; i++ {
		pre.pqLocalNodeID = i + 1
		signer := &Signer{
			Signer:     valAddrs[i],
			PQKeystore: kss[i],
		}
		require.NoError(t, pre.SetData(signer))
		pub := &PublicKey{Account: valAddrs[i]}
		require.NoError(t, pre.Verify(pub, pre.Data()))

		pc := &preCommit{dataExt: pre.Data()}
		currRaw := pc.SharesV2()
		require.Len(t, currRaw, 1)
		sh, err := pqtpke.UnmarshalSharePayload(i+1, currRaw[0][:])
		require.NoError(t, err)
		collectedShares = append(collectedShares, *sh)
	}

	// Aggregate using cached OpenedXORs and verify recovered inner tx matches verbatim.
	recovered, rejected, err := antimev.PQAggregateAndDecrypt(
		committee,
		pre.envelopesV2[0].entry.Envelope,
		pre.envelopesV2[0].entry.Cache,
		pre.envelopesV2[0].context,
		pre.envelopesV2[0].header.Nonce,
		pre.envelopesV2[0].header.Ciphertext,
		collectedShares,
	)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.True(t, bytes.Equal(rawInner, recovered))

	var recoveredTx types.Transaction
	require.NoError(t, recoveredTx.UnmarshalBinary(recovered))
	require.Equal(t, innerTx.Hash(), recoveredTx.Hash())

	// Confirming block must release sidecar quota using pre-decryption sidecar hashes
	// even though final block transactions replaced outerTx with recoveredTx.
	sidecarHashes := collectPQSidecarHashes(pre.transactions)
	require.Equal(t, []common.Hash{verifiedHash}, sidecarHashes)
	require.Empty(t, collectPQSidecarHashes([]*types.Transaction{&recoveredTx}))
	pool.Remove(sidecarHashes[0])
	require.False(t, pool.Has(verifiedHash))
	require.Equal(t, 0, pool.AccountCount(userAddr))

	// Re-insert sidecar for stale-round check below.
	require.NoError(t, pool.Add(&antimev.PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    epoch,
		Sender:   userAddr,
		Context:  envCtx,
		Raw:      rawSidecar,
		Envelope: parsedEnv,
		Cache:    cache,
	}))

	// Cross-epoch (previous round) envelopes must be ignored rather than decrypted.
	stalePre := &PreBlock{
		header:                 &types.Header{Number: big.NewInt(101)},
		dkgRound:               epoch + 1,
		enforceECDSASignatures: true,
		isPQ:                   true,
		pqCommitteeCurr:        committee,
		getPQSidecar:           pool.Get,
		txSigner:               txSigner,
	}
	stalePre.SetTransactions([]*types.Transaction{outerTx})
	require.Empty(t, stalePre.envelopesV2)
}

type pqTestChainReader struct {
	ChainHeaderReader
	cfg *params.ChainConfig
}

func (r *pqTestChainReader) Config() *params.ChainConfig { return r.cfg }

func TestVerifyPreCommitAndRecoveryGuards(t *testing.T) {
	// Malformed preCommit must not panic in ensureDecoded / SharesV1 / SharesV2.
	badPC := &preCommit{dataExt: []byte{0xff, 0xff}}
	require.NotPanics(t, func() {
		require.Nil(t, badPC.SharesV2())
		c1, p1 := badPC.SharesV1()
		require.Nil(t, c1)
		require.Nil(t, p1)
	})

	// recoveryMessage.DecodeRLP must reject malformed PreCommitPayloads.
	prepHash := common.HexToHash("0x1234")
	prepReq := &message{
		Type:       prepareRequestType,
		BlockIndex: 100,
		msgPayload: &prepareRequest{
			SealingProposal: &types.Header{Number: big.NewInt(100)},
		},
	}
	badRec := &recoveryMessage{
		PreparationHashExt: &prepHash,
		PrepareRequest:     prepReq,
		PreCommitPayloads: []*preCommitCompact{{
			ViewNumber:     0,
			ValidatorIndex: 0,
			Data:           []byte{0x01, 0x02},
		}},
	}
	rawBadRec, err := rlp.EncodeToBytes(badRec)
	require.NoError(t, err)
	var decRec recoveryMessage
	err = rlp.DecodeBytes(rawBadRec, &decRec)
	require.Error(t, err)
	require.Contains(t, err.Error(), "PreCommitPayloads")

	// Valid V2 PreCommit inside recoveryMessage decodes cleanly.
	goodRec := &recoveryMessage{
		PreparationHashExt: &prepHash,
		PrepareRequest:     prepReq,
		PreCommitPayloads: []*preCommitCompact{{
			ViewNumber:     0,
			ValidatorIndex: 0,
			Data:           encodeSharesV2(nil),
		}},
	}
	rawGoodRec, err := rlp.EncodeToBytes(goodRec)
	require.NoError(t, err)
	var decGoodRec recoveryMessage
	require.NoError(t, rlp.DecodeBytes(rawGoodRec, &decGoodRec))

	// verifyPreCommitCb enforces decoding validity and V1/V2 mode matching height.
	cfg := *params.TestChainConfig
	cfg.NeoXDKGBlock = big.NewInt(0)
	cfg.NeoXAMEVBlock = big.NewInt(10)
	cfg.NeoXPQAMEVBlock = big.NewInt(100)
	d := &DBFT{chain: &pqTestChainReader{cfg: &cfg}}

	mkPayload := func(height uint64, data []byte) *Payload {
		return &Payload{
			message: message{
				Type:       preCommitType,
				BlockIndex: height,
				msgPayload: &preCommit{dataExt: data},
			},
		}
	}
	v1Empty := encodeSharesV1(nil, nil)
	v2Empty := encodeSharesV2(nil)

	require.Error(t, d.verifyPreCommitCb(mkPayload(100, []byte{0xff, 0xff})))
	require.Error(t, d.verifyPreCommitCb(mkPayload(100, v1Empty)))
	require.NoError(t, d.verifyPreCommitCb(mkPayload(100, v2Empty)))
	require.Error(t, d.verifyPreCommitCb(mkPayload(50, v2Empty)))
	require.NoError(t, d.verifyPreCommitCb(mkPayload(50, v1Empty)))
}

func TestPreBlockPQUsesExplicitLocalNodeID(t *testing.T) {
	const (
		n = 7
		m = 5
	)
	dir := t.TempDir()
	kss := make([]*antimev.PQKeyStore, n)
	valAddrs := make([]common.Address, n)
	pks := make([][]byte, n)
	for i := 0; i < n; i++ {
		priv, err := crypto.GenerateKey()
		require.NoError(t, err)
		valAddrs[i] = crypto.PubkeyToAddress(priv.PublicKey)
		ks := antimev.NewPQKeyStore(filepath.Join(dir, "pq-dup-ks"+string(rune('0'+i))))
		require.NoError(t, ks.Init("pwd"))
		pk, err := ks.PQKemPubKey()
		require.NoError(t, err)
		kss[i] = ks
		pks[i] = pk
	}

	// Simulate an attacker at slot 0 (NodeID=1) cloning honest validator 5's (NodeID=6) pubkey.
	bundle := make([]byte, 0, n*pqtpke.KEMPublicKeySize)
	bundle = append(bundle, pks[5]...) // slot 0 clones validator 5's pubkey
	for i := 1; i < n; i++ {
		bundle = append(bundle, pks[i]...)
	}
	committee, err := antimev.PQCommitteeFromBundle(bundle)
	require.NoError(t, err)

	userKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	userAddr := crypto.PubkeyToAddress(userKey.PublicKey)
	chainID := big.NewInt(12227332)
	txSigner := types.LatestSignerForChainID(chainID)
	innerTx, err := types.SignNewTx(userKey, txSigner, &types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     0,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       21000,
		To:        &common.Address{0xbb},
		Value:     big.NewInt(42),
	})
	require.NoError(t, err)
	rawInner, err := innerTx.MarshalBinary()
	require.NoError(t, err)

	const epoch = uint32(1)
	_, rawSidecar, _, txData, envCtx, err := antimev.PQEncryptTx(committee, epoch, 30000, userAddr, 0, rawInner)
	require.NoError(t, err)
	outerTx, err := types.SignNewTx(userKey, txSigner, &types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     0,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       55000,
		To:        &systemcontracts.GovernanceRewardProxyHash,
		Value:     big.NewInt(0),
		Data:      txData,
	})
	require.NoError(t, err)

	parsedEnv, cache, verifiedHash, err := antimev.PQVerifySidecar(committee, rawSidecar, envCtx)
	require.NoError(t, err)
	pool := antimev.NewPQSidecarPool(16, 4, time.Minute)
	require.NoError(t, pool.Add(&antimev.PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    epoch,
		Sender:   userAddr,
		Context:  envCtx,
		Raw:      rawSidecar,
		Envelope: parsedEnv,
		Cache:    cache,
	}))

	pre := &PreBlock{
		header:                 &types.Header{Number: big.NewInt(100)},
		dkgRound:               epoch,
		enforceECDSASignatures: true,
		isPQ:                   true,
		pqCommitteeCurr:        committee,
		getPQSidecar:           pool.Get,
		txSigner:               txSigner,
	}
	pre.SetTransactions([]*types.Transaction{outerTx})
	require.Len(t, pre.envelopesV2, 1)

	// Honest validators 1..5 (NodeIDs 2..6) decrypt using explicit pqLocalNodeID;
	// validator 5 (NodeID=6) must NOT be misrouted to NodeID=1.
	shares := make([]pqtpke.VerifiableDecryptionShare, 0, m)
	for i := 1; i <= m; i++ {
		pre.pqLocalNodeID = i + 1
		require.NoError(t, pre.SetData(&Signer{Signer: valAddrs[i], PQKeystore: kss[i]}))
		currRaw := (&preCommit{dataExt: pre.Data()}).SharesV2()
		require.Len(t, currRaw, 1)
		sh, err := pqtpke.UnmarshalSharePayload(i+1, currRaw[0][:])
		require.NoError(t, err)
		shares = append(shares, *sh)
	}
	recovered, rejected, err := antimev.PQAggregateAndDecrypt(
		committee, parsedEnv, cache, envCtx,
		pre.envelopesV2[0].header.Nonce, pre.envelopesV2[0].header.Ciphertext, shares,
	)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.True(t, bytes.Equal(rawInner, recovered))

	// Mismatched local key vs pqLocalNodeID skips share generation cleanly.
	pre.pqLocalNodeID = 1
	require.NoError(t, pre.SetData(&Signer{Signer: valAddrs[0], PQKeystore: kss[0]}))
	require.Empty(t, (&preCommit{dataExt: pre.Data()}).SharesV2())
}

func TestCommitWitnessCacheBoundedAndNoColdBackfill(t *testing.T) {
	memdb := rawdb.NewMemoryDatabase()
	d := &DBFT{db: memdb}

	// Write 100 historical witnesses directly to disk (simulating past blocks).
	for i := 0; i < 100; i++ {
		h := common.BigToHash(big.NewInt(int64(i + 1)))
		rawdb.WriteCommitWitness(memdb, h, []byte{byte(i + 1), 0xaa})
	}

	// Save 80 recent witnesses via SaveCommitWitness; LRU must remain bounded at 64.
	for i := 100; i < 180; i++ {
		h := common.BigToHash(big.NewInt(int64(i + 1)))
		d.SaveCommitWitness(h, []byte{byte(i), 0xbb})
	}
	require.Equal(t, commitWitnessCacheSize, d.commitWitnessCache().Len())
	newest := common.BigToHash(big.NewInt(180))
	require.True(t, d.commitWitnessCache().Contains(newest))

	// Querying all 100 historical witnesses via GetCommitWitness must serve them
	// from disk without growing the LRU or evicting hot tip witnesses.
	for i := 0; i < 100; i++ {
		h := common.BigToHash(big.NewInt(int64(i + 1)))
		w := d.GetCommitWitness(h)
		require.Equal(t, []byte{byte(i + 1), 0xaa}, w)
	}
	require.Equal(t, commitWitnessCacheSize, d.commitWitnessCache().Len())
	require.True(t, d.commitWitnessCache().Contains(newest))
}
