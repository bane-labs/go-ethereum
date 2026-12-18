package dbft

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
)

func TestPreCommitPQSharesRLP(t *testing.T) {
	var s1, s2 [pqtpke.VerifiableDecryptionShareBytes]byte
	for i := range s1 {
		s1[i] = byte(i % 251)
		s2[i] = byte((i * 7) % 251)
	}
	encoded := encodeSharesV2(
		[][pqtpke.VerifiableDecryptionShareBytes]byte{s1},
		[][pqtpke.VerifiableDecryptionShareBytes]byte{s2},
	)
	require.True(t, hasPQSharesPrefix(encoded))
	require.Len(t, encoded, 12+2*pqtpke.VerifiableDecryptionShareBytes)

	pc := &preCommit{dataExt: encoded}
	require.Equal(t, antimev.EnvelopeVersionV2, pc.Version())
	rawRLP, err := rlp.EncodeToBytes(pc)
	require.NoError(t, err)

	var decoded preCommit
	require.NoError(t, rlp.DecodeBytes(rawRLP, &decoded))
	require.Equal(t, antimev.EnvelopeVersionV2, decoded.Version())
	curr, prev := decoded.SharesV2()
	require.Len(t, curr, 1)
	require.Len(t, prev, 1)
	require.Equal(t, s1, curr[0])
	require.Equal(t, s2, prev[0])

	// Empty V2 payload also round-trips cleanly.
	emptyEnc := encodeSharesV2(nil, nil)
	var emptyDec preCommit
	rawEmpty, err := rlp.EncodeToBytes(&preCommit{dataExt: emptyEnc})
	require.NoError(t, err)
	require.NoError(t, rlp.DecodeBytes(rawEmpty, &emptyDec))
	c0, p0 := emptyDec.SharesV2()
	require.Empty(t, c0)
	require.Empty(t, p0)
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

	// User creates inner transaction and encrypts it as a 76-byte V2 PQ Envelope.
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

	// Build a PreBlock with enforceECDSASignatures=true (Phase 1 Commit fallback) and isPQ=true.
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
	require.Empty(t, pre.envelopesV1)
	require.Len(t, pre.envelopesV2, 1)

	// 5 of 7 validators produce 896-byte PQ decryption shares via PreBlock.SetData
	// using ONLY standalone PQKeyStore (legacy AmevKeystore is nil).
	collectedShares := make([]pqtpke.VerifiableDecryptionShare, 0, m)
	for i := 0; i < m; i++ {
		signer := &Signer{
			Signer:     valAddrs[i],
			PQKeystore: kss[i],
		}
		require.NoError(t, pre.SetData(signer))
		pub := &PublicKey{Account: valAddrs[i]}
		require.NoError(t, pre.Verify(pub, pre.Data()))

		pc := &preCommit{dataExt: pre.Data()}
		currRaw, prevRaw := pc.SharesV2()
		require.Len(t, currRaw, 1)
		require.Empty(t, prevRaw)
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
		collectedShares,
	)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.True(t, bytes.Equal(rawInner, recovered))

	var recoveredTx types.Transaction
	require.NoError(t, recoveredTx.UnmarshalBinary(recovered))
	require.Equal(t, innerTx.Hash(), recoveredTx.Hash())
}
