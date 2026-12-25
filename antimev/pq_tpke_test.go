package antimev

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/stretchr/testify/require"
)

func TestPQKeyStoreStandaloneLifecycle(t *testing.T) {
	dir := t.TempDir()
	ksPath := filepath.Join(dir, "pq-antimev-keystore")

	ks := NewPQKeyStore(ksPath)
	require.False(t, ks.IsLoaded())
	require.NoError(t, ks.Init("pass123"))
	require.True(t, ks.IsLoaded())

	pk1, err := ks.PQKemPubKey()
	require.NoError(t, err)
	require.Len(t, pk1, pqtpke.KEMPublicKeySize)
	h1, err := ks.PQKemPubKeyHash()
	require.NoError(t, err)
	require.NoError(t, ks.Persist())

	// Wrong password fails with ErrKeystoreDecryption.
	ksWrong := NewPQKeyStore(ksPath)
	require.ErrorIs(t, ksWrong.Load("wrong-pass"), ErrKeystoreDecryption)
	require.False(t, ksWrong.IsLoaded())

	// Correct password restores exact ML-KEM-768 public key and hash.
	ks2 := NewPQKeyStore(ksPath)
	require.NoError(t, ks2.Load("pass123"))
	require.True(t, ks2.IsLoaded())
	pk2, err := ks2.PQKemPubKey()
	require.NoError(t, err)
	require.Equal(t, pk1, pk2)
	h2, err := ks2.PQKemPubKeyHash()
	require.NoError(t, err)
	require.Equal(t, h1, h2)

	// Password rotation preserves the same ML-KEM-768 keypair.
	ks2.UpdatePassword("newpass456")
	require.NoError(t, ks2.Persist())
	ks3 := NewPQKeyStore(ksPath)
	require.NoError(t, ks3.Load("newpass456"))
	pk3, err := ks3.PQKemPubKey()
	require.NoError(t, err)
	require.Equal(t, pk1, pk3)
}

func TestPQEnvelopeEndToEndAndSidecarPool(t *testing.T) {
	dir := t.TempDir()
	kss := make([]*PQKeyStore, size)
	bundle := make([]byte, 0, size*pqtpke.KEMPublicKeySize)

	for i := 0; i < size; i++ {
		ks := NewPQKeyStore(filepath.Join(dir, "pq-ks"+string(rune('0'+i))))
		require.NoError(t, ks.Init(accounts[i].pwd))
		pk, err := ks.PQKemPubKey()
		require.NoError(t, err)
		bundle = append(bundle, pk...)
		kss[i] = ks
	}
	require.Len(t, bundle, size*pqtpke.KEMPublicKeySize)

	committee, err := PQCommitteeFromBundle(bundle)
	require.NoError(t, err)
	require.Equal(t, threshold, committee.Threshold)
	require.Equal(t, size, committee.Total)

	// Build a sample inner transaction and encrypt it.
	innerTx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   big.NewInt(1),
		Nonce:     7,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       21000,
		To:        &accounts[1].addr,
		Value:     big.NewInt(100),
	})
	rawInner, err := innerTx.MarshalBinary()
	require.NoError(t, err)

	sender := accounts[7].addr
	epoch := uint32(12)
	gasLimit := uint32(50000)
	nonce := uint64(42)

	env, rawSidecar, envHash, txData, ctx, err := PQEncryptTx(committee, epoch, gasLimit, sender, nonce, rawInner)
	require.NoError(t, err)
	require.Len(t, txData, EnvelopeV2HeaderLen+EnvelopeV2NonceLen+len(rawInner)+EnvelopeV2GCMTagLen)
	require.True(t, IsEnvelopeV2Data(txData))
	require.True(t, IsEnvelopeData(txData))
	require.False(t, IsEnvelopeV1Data(txData))
	require.Equal(t, EnvelopeVersionV2, EnvelopeDataVersion(txData))

	hdr, err := DecodeEnvelopeV2Header(txData)
	require.NoError(t, err)
	require.Equal(t, epoch, hdr.Epoch)
	require.Equal(t, gasLimit, hdr.GasLimit)
	require.Equal(t, gasLimit, GetEncryptedGas(txData))
	require.Equal(t, envHash, hdr.SidecarHash)
	require.Equal(t, env.CiphertextHash, hdr.CiphertextHash())

	// Construct outer V2 Envelope transaction targeting GovRewardProxy.
	outerTx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   big.NewInt(1),
		Nonce:     nonce,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       uint64(gasLimit) + 25000,
		To:        &systemcontracts.GovernanceRewardProxyHash,
		Value:     big.NewInt(0),
		Data:      txData,
	})
	require.Greater(t, outerTx.Size(), innerTx.Size())
	require.True(t, IsEnvelope(outerTx))
	require.True(t, IsEnvelopeV2(outerTx))
	require.False(t, IsEnvelopeV1(outerTx))
	require.Equal(t, EnvelopeVersionV2, EnvelopeVersionOf(outerTx))
	require.Equal(t, innerTx.Hash(), GetEncryptedHash(outerTx))

	extractedCtx, err := BuildPQEnvelopeContextFromTx(outerTx, sender)
	require.NoError(t, err)
	require.Equal(t, ctx, extractedCtx)

	// Verify sidecar and cache it in PQSidecarPool.
	parsedEnv, cache, verifiedHash, err := PQVerifySidecar(committee, rawSidecar, extractedCtx)
	require.NoError(t, err)
	require.Equal(t, envHash, verifiedHash)

	pool := NewPQSidecarPool(16, 2, time.Minute)
	require.True(t, pool.CanAcceptAccount(sender))
	require.NoError(t, pool.Add(&PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    epoch,
		Sender:   sender,
		Context:  extractedCtx,
		Raw:      rawSidecar,
		Envelope: parsedEnv,
		Cache:    cache,
	}))
	require.True(t, pool.Has(verifiedHash))
	require.Equal(t, 1, pool.AccountCount(sender))

	// Zero sender address must never bypass per-account quotas.
	require.False(t, pool.CanAcceptAccount(common.Address{}))
	require.ErrorIs(t, pool.Add(&PQSidecarEntry{Hash: common.HexToHash("0x99"), Sender: common.Address{}, Raw: []byte{1}, Envelope: env}), ErrInvalidPQEnvelope)

	// Enforce per-account quota (maxPerAccount = 2).
	h2 := common.HexToHash("0x02")
	h3 := common.HexToHash("0x03")
	require.NoError(t, pool.Add(&PQSidecarEntry{Hash: h2, Sender: sender, AuthSig: []byte{0xaa, 0xbb}, Raw: []byte{1}, Envelope: env}))
	gotH2, okH2 := pool.Get(h2)
	require.True(t, okH2)
	require.Equal(t, []byte{0xaa, 0xbb}, gotH2.AuthSig)
	require.False(t, pool.CanAcceptAccount(sender))
	require.ErrorIs(t, pool.Add(&PQSidecarEntry{Hash: h3, Sender: sender, Raw: []byte{1}, Envelope: env}), ErrPQSidecarAccountQuotaExceeded)

	// Removing frees quota.
	pool.Remove(h2)
	require.True(t, pool.CanAcceptAccount(sender))

	// ReserveAccount atomically closes per-account quota TOCTOU and releases idempotently.
	_, okZero := pool.ReserveAccount(common.Address{})
	require.False(t, okZero)
	rel, okRes := pool.ReserveAccount(sender)
	require.True(t, okRes)
	require.False(t, pool.CanAcceptAccount(sender))
	_, okSecond := pool.ReserveAccount(sender)
	require.False(t, okSecond)
	rel()
	rel() // idempotent
	require.True(t, pool.CanAcceptAccount(sender))

	// 5 of 7 committee members produce decryption shares and aggregate using cache.
	shares := make([]pqtpke.VerifiableDecryptionShare, 0, threshold)
	for i := 0; i < threshold; i++ {
		share, err := kss[i].PQDecryptShare(i+1, committee, extractedCtx, parsedEnv)
		require.NoError(t, err)
		shares = append(shares, *share)
	}
	recovered, rejected, err := PQAggregateAndDecrypt(committee, parsedEnv, cache, extractedCtx, hdr.Nonce, hdr.Ciphertext, shares)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.True(t, bytes.Equal(rawInner, recovered))

	// Tampered inline ciphertext fails CiphertextHash verification.
	badCipher := append([]byte(nil), hdr.Ciphertext...)
	badCipher[0] ^= 0xff
	_, _, err = PQAggregateAndDecrypt(committee, parsedEnv, cache, extractedCtx, hdr.Nonce, badCipher, shares)
	require.ErrorIs(t, err, pqtpke.ErrCiphertextHashMismatch)

	// Test TTL expiry.
	now := time.Now()
	pool.now = func() time.Time { return now.Add(2 * time.Minute) }
	_, ok := pool.Get(verifiedHash)
	require.False(t, ok)
	require.Equal(t, 0, pool.Len())
}

const regeneratePQ = false

// TestInitPQKeyStores generates standalone PQ keystores (pq-antimev-keystore)
// for single, four, and seven privnets, sharing the same ML-KEM-768 keypair per
// node index across networks just like the Ethereum keystore files.
func TestInitPQKeyStores(t *testing.T) {
	if !regeneratePQ {
		return
	}
	sizes := []int{1, 4, 7}
	folders := []string{"single", "four", "seven"}

	// Generate node0..node7 into seven first so nodeK shares the same PQ keypair across privnets.
	for j := 0; j <= 7; j++ {
		dst := filepath.Join("..", "privnet", "seven", fmt.Sprintf("node%d", j), "pq-antimev-keystore")
		ks := NewPQKeyStore(dst)
		require.NoError(t, ks.Init(accounts[j].pwd))
		require.NoError(t, ks.Persist())
	}
	for i, folder := range folders {
		if folder == "seven" {
			continue
		}
		for j := 0; j <= sizes[i]; j++ {
			src := filepath.Join("..", "privnet", "seven", fmt.Sprintf("node%d", j), "pq-antimev-keystore")
			dst := filepath.Join("..", "privnet", folder, fmt.Sprintf("node%d", j), "pq-antimev-keystore")
			raw, err := os.ReadFile(src)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(dst, raw, 0600))
		}
	}
}

// TestGeneratePQEncryptedTx generates, verifies, decrypt-checks, and optionally
// submits a V2 PQ Envelope transaction (eth_uploadPQEnvelope + eth_sendRawTransaction)
// against a running privnet (single, four, or seven).
func TestGeneratePQEncryptedTx(t *testing.T) {
	const (
		skip    = true
		send    = false
		network = "seven" // "single", "four", or "seven"
		rpcURL  = "http://localhost:8562"
		// offlineEpoch is used only when send == false; when send == true, the
		// active (or pending) round is fetched live from eth_pqCommittee.
		offlineEpoch = uint32(3)
	)
	if skip {
		t.Skip()
	}

	netParams := map[string]struct {
		size    int
		chainID int64
	}{
		"single": {size: 1, chainID: 2312051126},
		"four":   {size: 4, chainID: 2312051114},
		"seven":  {size: 7, chainID: magic},
	}
	np, ok := netParams[network]
	require.True(t, ok, "unsupported privnet %q", network)

	// Unlock node0 (watch-only CN) Ethereum account to sign inner tx, upload auth, and outer V2 Envelope.
	ks := keystore.NewKeyStore(filepath.Join("..", "privnet", network, "node0", "keystore"), keystore.StandardScryptN, keystore.StandardScryptP)
	acc := ks.Accounts()[0]
	require.NoError(t, ks.Unlock(acc, accounts[0].pwd))

	var (
		ctx       = context.Background()
		chainID   = big.NewInt(np.chainID)
		nonce     = uint64(0)
		gasPrice  = big.NewInt(400_0000_0000)
		targetEp  = offlineEpoch
		committee *pqtpke.CommitteePublicKey
		pqKss     []*PQKeyStore
		rpcClient *rpc.Client
		ethClient *ethclient.Client
	)

	if send {
		var err error
		rpcClient, err = rpc.DialContext(ctx, rpcURL)
		require.NoError(t, err)
		defer rpcClient.Close()
		ethClient = ethclient.NewClient(rpcClient)

		chainID, err = ethClient.ChainID(ctx)
		require.NoError(t, err)
		nonce, err = ethClient.PendingNonceAt(ctx, acc.Address)
		require.NoError(t, err)
		gasPrice, err = ethClient.SuggestGasPrice(ctx)
		require.NoError(t, err)

		var info PQCommitteeInfo
		require.NoError(t, rpcClient.CallContext(ctx, &info, "eth_pqCommittee"))
		pubKeys := info.PubKeys
		targetEp = info.CurrentRound
		bundle := make([]byte, 0, len(pubKeys)*pqtpke.KEMPublicKeySize)
		for _, pk := range pubKeys {
			bundle = append(bundle, pk...)
		}
		committee, err = PQCommitteeFromBundle(bundle)
		require.NoError(t, err)
		t.Logf("Fetched live PQ committee from %s: round=%d t=%d n=%d committeeID=%s",
			rpcURL, targetEp, committee.Threshold, committee.Total, info.CommitteeID.Hex())
	} else {
		pqKss = make([]*PQKeyStore, np.size)
		bundle := make([]byte, 0, np.size*pqtpke.KEMPublicKeySize)
		for i := range pqKss {
			pqKss[i] = NewPQKeyStore(filepath.Join("..", "privnet", network, fmt.Sprintf("node%d", i+1), "pq-antimev-keystore"))
			require.NoError(t, pqKss[i].Load(accounts[i+1].pwd))
			pk, err := pqKss[i].PQKemPubKey()
			require.NoError(t, err)
			bundle = append(bundle, pk...)
		}
		var err error
		committee, err = PQCommitteeFromBundle(bundle)
		require.NoError(t, err)
	}

	// Build and sign inner transfer transaction (1 wei self-transfer).
	to := acc.Address
	innerTx, err := ks.SignTx(acc, types.NewTx(&types.LegacyTx{
		To:       &to,
		Nonce:    nonce,
		GasPrice: gasPrice,
		Gas:      21000,
		Value:    big.NewInt(1),
	}), chainID)
	require.NoError(t, err)
	rawInner, err := innerTx.MarshalBinary()
	require.NoError(t, err)

	// Encrypt inner tx with 168-bit ML-KEM-768 MPCitH-VE.
	_, rawSidecar, sidecarHash, envelopeData, envCtx, err := PQEncryptTx(
		committee, targetEp, uint32(innerTx.Gas()), acc.Address, nonce, rawInner,
	)
	require.NoError(t, err)

	// Sign eth_uploadPQEnvelope pre-auth digest with node0's ECDSA key.
	authSig, err := ks.SignHash(acc, PQUploadAuthDigest(chainID, targetEp, sidecarHash).Bytes())
	require.NoError(t, err)
	require.NoError(t, VerifyPQUploadAuthSig(acc.Address, chainID, targetEp, sidecarHash, authSig))

	// Locally verify the 168-bit MPCitH-VE proof.
	parsedEnv, cache, verifiedHash, err := PQVerifySidecar(committee, rawSidecar, envCtx)
	require.NoError(t, err)
	require.Equal(t, sidecarHash, verifiedHash)

	t.Logf("network=%s epoch=%d nonce=%d sidecarBytes=%d sidecarHash=%s\nenvelopeData(%dB)=0x%s\ninnerTxHash=%s",
		network, targetEp, nonce, len(rawSidecar), sidecarHash.Hex(), len(envelopeData), hex.EncodeToString(envelopeData), innerTx.Hash().Hex())

	// In offline mode, verify local threshold decryption using privnet PQ keystores.
	if !send {
		hdr, err := DecodeEnvelopeV2Header(envelopeData)
		require.NoError(t, err)
		shares := make([]pqtpke.VerifiableDecryptionShare, 0, committee.Threshold)
		for i := 0; i < committee.Threshold; i++ {
			share, err := pqKss[i].PQDecryptShare(i+1, committee, envCtx, parsedEnv)
			require.NoError(t, err)
			shares = append(shares, *share)
		}
		recovered, rejected, err := PQAggregateAndDecrypt(committee, parsedEnv, cache, envCtx, hdr.Nonce, hdr.Ciphertext, shares)
		require.NoError(t, err)
		require.Empty(t, rejected)
		require.True(t, bytes.Equal(rawInner, recovered))
	}

	// Build and sign outer V2 Envelope transaction targeting GovernanceRewardProxy.
	govReward := systemcontracts.GovernanceRewardProxyHash
	outerTx, err := ks.SignTx(acc, types.NewTx(&types.LegacyTx{
		To:       &govReward,
		Nonce:    nonce,
		GasPrice: gasPrice,
		Gas:      innerTx.Gas() + 35000,
		Value:    big.NewInt(0),
		Data:     envelopeData,
	}), chainID)
	require.NoError(t, err)
	require.True(t, IsEnvelopeV2(outerTx))
	t.Logf("outerEnvelopeTxHash=%s", outerTx.Hash().Hex())

	if !send {
		return
	}

	// Step 1: upload PQSidecar via eth_uploadPQEnvelope.
	var uploadedHash common.Hash
	require.NoError(t, rpcClient.CallContext(ctx, &uploadedHash, "eth_uploadPQEnvelope", UploadPQEnvelopeArgs{
		Epoch:       targetEp,
		GasLimit:    uint32(innerTx.Gas()),
		InnerTxHash: innerTx.Hash(),
		Sender:      acc.Address,
		Nonce:       hexutil.Uint64(nonce),
		AuthSig:     hexutil.Bytes(authSig),
		Sidecar:     hexutil.Bytes(rawSidecar),
	}))
	require.Equal(t, sidecarHash, uploadedHash)
	t.Logf("Uploaded PQSidecar to %s: %s", rpcURL, uploadedHash.Hex())

	// Step 2: submit outer 76-byte V2 Envelope transaction via eth_sendRawTransaction.
	require.NoError(t, ethClient.SendTransaction(ctx, outerTx))
	t.Logf("Submitted V2 PQ Envelope tx %s (inner tx %s)", outerTx.Hash().Hex(), innerTx.Hash().Hex())
}
