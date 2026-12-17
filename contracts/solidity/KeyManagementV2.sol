// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Errors} from "./libraries/Errors.sol";
import {BLS12381} from "./libraries/BLS12381.sol";
import {OneMessageVerifier} from "./libraries/OneMessageVerifier.sol";
import {TwoMessageVerifier} from "./libraries/TwoMessageVerifier.sol";
import {SevenMessageVerifier} from "./libraries/SevenMessageVerifier.sol";
import {IGovernance} from "./interfaces/IGovernance.sol";
import {IKeyManagementV2} from "./interfaces/IKeyManagementV2.sol";
import {IZKDKGV1} from "./interfaces/IZKDKGV1.sol";
import {GovProxyUpgradeable} from "./base/GovProxyUpgradeable.sol";

// KeyManagementV2 preserves the exact storage layout of KeyManagementV1 so it can
// be upgraded in-place behind KeyManagementProxy (0x1212...0008). Post-quantum
// ML-KEM-768 public keys are appended in pqKemPubkeys and packed into
// aggregatedCommitments[round] (n * 1184 bytes) by onPersistV3 without DKG.
contract KeyManagementV2 is GovProxyUpgradeable, IKeyManagementV2, IZKDKGV1 {
    // governance contract
    address public constant GOV = 0x1212000000000000000000000000000000000001;
    address public constant SYS_CALL =
        0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    // 0 - Recover, 1 - Share
    enum Period {
        Recover,
        Share
    }
    uint public constant ZK_VERSION = 1;
    // ML-KEM-768 encapsulation key length in bytes (FIPS 203):
    // 1152 bytes of 768 12-bit coefficients (< 3329) + 32-byte rho seed.
    uint public constant PQ_KEM_PK_SIZE = 1184;
    uint public constant PQ_KEM_MODULUS = 3329;
    uint public constant PQ_KEM_POLY_BYTES = 1152;

    // --- Storage slots inherited verbatim from KeyManagementV1 (DO NOT REORDER) ---

    // succeeded dkg/pq round index, starts from 1, 0 means empty
    uint public roundNumber;
    // height=>round
    mapping(uint => uint) public roundNumberOfEpochs;
    // public key for sharing message encryption
    mapping(address => bytes) public messagePubkeys;
    // round=>index=>shares, the index of msg is the array index, starts from 0
    mapping(uint => mapping(uint => bytes[])) public reshareMsgs;
    mapping(uint => mapping(uint => bytes[])) public shareMsgs;
    // round=>index=>index, the index of msg is the array index, starts from 0
    mapping(uint => mapping(uint => mapping(uint => bytes))) public recoverMsgs;
    // round=>index=>pvss
    mapping(uint => mapping(uint => bytes)) public rpvsses;
    mapping(uint => mapping(uint => bytes)) public spvsses;
    // round for verification and key generation
    mapping(uint => mapping(uint => bytes)) public sharedPubs;
    // aggregated commitments from pvss (96B for legacy BLS rounds) or packed
    // ML-KEM-768 committee public keys (n * 1184B for PQ rounds)
    mapping(uint => bytes) public aggregatedCommitments;
    // hash=>used, this is used to prevent reusing and uploading the same public input
    mapping(bytes32 => bool) public isPubHashUsed;

    // --- Storage slots appended in KeyManagementV2 ---

    // candidate => keccak256 hash of their current ML-KEM-768 public key
    mapping(address => bytes32) public pqKemKeyHashes;
    // keccak256(pubkey) => immutable 1184-byte ML-KEM-768 public key preimage
    mapping(bytes32 => bytes) public pqKemByHash;

    function pqKemPubkeys(address addr) external view returns (bytes memory) {
        bytes32 h = pqKemKeyHashes[addr];
        if (h == bytes32(0)) {
            return new bytes(0);
        }
        return pqKemByHash[h];
    }

    function getPQCommitteeBundle(
        uint round
    ) external view returns (bytes memory) {
        bytes memory hashes = aggregatedCommitments[round];
        if (hashes.length == 0 || hashes.length % 32 != 0) {
            return new bytes(0);
        }
        uint n = hashes.length / 32;
        bytes memory packed = new bytes(n * PQ_KEM_PK_SIZE);
        for (uint i = 0; i < n; i++) {
            bytes32 h;
            uint srcOff = 32 + i * 32;
            assembly {
                h := mload(add(hashes, srcOff))
            }
            bytes memory pk = pqKemByHash[h];
            if (pk.length != PQ_KEM_PK_SIZE) {
                return new bytes(0);
            }
            uint dstOff = i * PQ_KEM_PK_SIZE;
            assembly {
                mcopy(add(add(packed, 32), dstOff), add(pk, 32), 1184)
            }
        }
        return packed;
    }

    function registerMessageKey(
        address candidate,
        bytes calldata pubkey
    ) external {
        if (msg.sender != candidate && msg.sender != GOV)
            revert Errors.SideCallNotAllowed();
        if (tx.origin != candidate) revert Errors.OnlyEOA();
        if (pubkey.length != 65) revert Errors.InvalidMessageKey();
        messagePubkeys[candidate] = pubkey;
    }

    function registerPQKemKey(
        address candidate,
        bytes calldata pubkey
    ) external {
        if (msg.sender != candidate && msg.sender != GOV)
            revert Errors.SideCallNotAllowed();
        if (tx.origin != candidate) revert Errors.OnlyEOA();
        _verifyPQKemPubkey(pubkey);
        bytes32 keyHash = keccak256(pubkey);
        if (pqKemByHash[keyHash].length == 0) {
            pqKemByHash[keyHash] = pubkey;
        }
        pqKemKeyHashes[candidate] = keyHash;
        emit PQKemKeyRegistered(candidate, pubkey);
    }

    // _verifyPQKemPubkey enforces FIPS 203 Section 7.2 encapsulation key validity:
    // exact 1184-byte length and all 768 little-endian 12-bit coefficients strictly < 3329.
    function _verifyPQKemPubkey(bytes calldata pubkey) internal pure {
        if (pubkey.length != PQ_KEM_PK_SIZE) revert Errors.InvalidPQKemKey();
        bool valid = true;
        assembly {
            let ptr := pubkey.offset
            let end := add(ptr, 1152)
            for {} lt(ptr, end) { ptr := add(ptr, 3) } {
                let word := shr(232, calldataload(ptr))
                let b0 := shr(16, word)
                let b1 := and(shr(8, word), 0xff)
                let b2 := and(word, 0xff)
                let c0 := or(b0, shl(8, and(b1, 0x0f)))
                let c1 := or(shr(4, b1), shl(4, b2))
                if or(iszero(lt(c0, 3329)), iszero(lt(c1, 3329))) {
                    valid := 0
                    break
                }
            }
        }
        if (!valid) revert Errors.InvalidPQKemKey();
    }

    function reshare(
        bytes calldata pvss,
        bytes[] calldata messages,
        uint[8] calldata proof,
        uint[2] calldata commitments,
        uint[2] calldata commitmentPok
    ) external {
        _checkPeriodAllowed(Period.Share);
        uint index = indexOfResharing(msg.sender);
        if (index < 1) revert Errors.NotShareMember();

        (uint n, uint t) = numberAndThreshold();
        if (pvss.length != (t + n + 1) * BLS12381.G1_SIZE + BLS12381.G2_SIZE)
            revert Errors.InvalidPVSS();
        if (messages.length != n) revert Errors.InvalidMessageAmount();

        uint round = roundNumber + 1;
        if (round < 2) revert Errors.InvalidRoundNumber();
        if (
            keccak256(sharedPubs[round - 1][index]) !=
            keccak256(pvss[:BLS12381.G1_SIZE])
        ) revert Errors.InvalidPVSS();

        _verifyPVSS(n, t, pvss);

        bytes32 pubHash = _computeVerifierHashInputForShareOrReshare(
            n,
            t,
            pvss,
            messages,
            IGovernance(GOV).getPendingConsensus()
        );
        if (isPubHashUsed[pubHash]) revert Errors.PubHashAlreadyUsed();
        isPubHashUsed[pubHash] = true;

        uint[32] memory input;
        for (uint i = 0; i < 32; i++) {
            input[i] = uint8(pubHash[i]);
        }
        SevenMessageVerifier.verifyProof(
            proof,
            commitments,
            commitmentPok,
            input
        );

        rpvsses[round][index] = pvss;
        reshareMsgs[round][index] = messages;

        emit Reshare(round, index, msg.sender);
    }

    function share(
        bytes calldata pvss,
        bytes[] calldata messages,
        uint[8] calldata proof,
        uint[2] calldata commitments,
        uint[2] calldata commitmentPok
    ) external {
        _checkPeriodAllowed(Period.Share);
        uint index = indexOfSharing(msg.sender);
        if (index < 1) revert Errors.NotShareMember();

        (uint n, uint t) = numberAndThreshold();
        if (pvss.length != (t + n + 1) * BLS12381.G1_SIZE + BLS12381.G2_SIZE)
            revert Errors.InvalidPVSS();
        if (messages.length != n) revert Errors.InvalidMessageAmount();

        _verifyPVSS(n, t, pvss);

        bytes32 pubHash = _computeVerifierHashInputForShareOrReshare(
            n,
            t,
            pvss,
            messages,
            IGovernance(GOV).getPendingConsensus()
        );
        if (isPubHashUsed[pubHash]) revert Errors.PubHashAlreadyUsed();
        isPubHashUsed[pubHash] = true;

        uint[32] memory input;
        for (uint i = 0; i < 32; i++) {
            input[i] = uint8(pubHash[i]);
        }
        SevenMessageVerifier.verifyProof(
            proof,
            commitments,
            commitmentPok,
            input
        );

        uint round = roundNumber + 1;
        spvsses[round][index] = pvss;
        sharedPubs[round][index] = pvss[:BLS12381.G1_SIZE];
        shareMsgs[round][index] = messages;

        emit Share(round, index, msg.sender);
    }

    function recover(
        uint[] calldata idxs,
        bytes[] calldata messages,
        uint[8] calldata proof,
        uint[2] calldata commitments,
        uint[2] calldata commitmentPok
    ) external {
        _checkPeriodAllowed(Period.Recover);
        uint index = indexOfResharing(msg.sender);
        if (index < 1) revert Errors.NotShareMember();

        uint length = idxs.length;
        if (length < 1 || length > 2 || messages.length != length)
            revert Errors.InvalidMessageAmount();

        uint round = roundNumber + 1;
        if (round < 2) revert Errors.InvalidRoundNumber();

        (uint n, uint t) = numberAndThreshold();
        bytes32 pubHash = _computeVerifierHashInputForRecover(
            index,
            t,
            round,
            idxs,
            messages,
            IGovernance(GOV).getPendingConsensus()
        );
        uint[32] memory input;
        for (uint i = 0; i < 32; i++) {
            input[i] = uint8(pubHash[i]);
        }
        if (length == 1) {
            OneMessageVerifier.verifyProof(
                proof,
                commitments,
                commitmentPok,
                input
            );
        } else {
            TwoMessageVerifier.verifyProof(
                proof,
                commitments,
                commitmentPok,
                input
            );
        }

        for (uint i = 0; i < length; i++) {
            if (idxs[i] > n || idxs[i] == 0) revert Errors.IndexOutOfRange();
            if (reshareMsgs[round][idxs[i]].length > 0)
                revert Errors.NoNeedForRecover();
            recoverMsgs[round][index][idxs[i] - 1] = messages[i];
        }

        emit Recover(round, index, msg.sender);
    }

    function reshareRecovered(
        bytes calldata pvss,
        bytes[] calldata messages,
        uint[8] calldata proof,
        uint[2] calldata commitments,
        uint[2] calldata commitmentPok
    ) external {
        _checkPeriodAllowed(Period.Recover);
        uint index = indexOfSharing(msg.sender);
        if (index < 1) revert Errors.NotShareMember();

        (uint n, uint t) = numberAndThreshold();
        if (pvss.length != (t + n + 1) * BLS12381.G1_SIZE + BLS12381.G2_SIZE)
            revert Errors.InvalidPVSS();
        if (messages.length != n) revert Errors.InvalidMessageAmount();

        uint round = roundNumber + 1;
        if (round < 2) revert Errors.InvalidRoundNumber();
        if (
            keccak256(sharedPubs[round - 1][index]) !=
            keccak256(pvss[:BLS12381.G1_SIZE])
        ) revert Errors.InvalidPVSS();

        _verifyPVSS(n, t, pvss);

        bytes32 pubHash = _computeVerifierHashInputForShareOrReshare(
            n,
            t,
            pvss,
            messages,
            IGovernance(GOV).getPendingConsensus()
        );
        if (isPubHashUsed[pubHash]) revert Errors.PubHashAlreadyUsed();
        isPubHashUsed[pubHash] = true;

        uint[32] memory input;
        for (uint i = 0; i < 32; i++) {
            input[i] = uint8(pubHash[i]);
        }
        SevenMessageVerifier.verifyProof(
            proof,
            commitments,
            commitmentPok,
            input
        );

        if (reshareMsgs[round][index].length > 0) revert Errors.MessageExists();
        rpvsses[round][index] = pvss;
        reshareMsgs[round][index] = messages;

        emit Reshare(round, index, msg.sender);
    }

    // onPersistV2 is retained for backward compatibility before NeoXPQAMEV fork.
    function onPersistV2() external {
        if (msg.sender != SYS_CALL) revert Errors.SideCallNotAllowed();
        uint targetHeight = IGovernance(GOV).nextEpochStartHeight();
        if (block.number >= targetHeight) {
            if (aggregatedCommitments[roundNumber + 1].length > 0) {
                _recordAndSetToNewRound(targetHeight);
            } else {
                _dropAndSetToLatestRound(targetHeight);
            }
        }
        uint periodDuration = IGovernance(GOV).sharePeriodDuration();
        if (block.number >= targetHeight - periodDuration) {
            uint round = roundNumber + 1;
            if (aggregatedCommitments[round].length > 0) return;

            uint n = IGovernance(GOV).consensusSize();
            if (reshareMsgs[round][1].length < n && round > 1) return;
            if (shareMsgs[round][1].length < n) return;
            bytes memory output = sharedPubs[round][1];
            for (uint i = 2; i <= n; i++) {
                if (reshareMsgs[round][i].length < n && round > 1) return;
                if (shareMsgs[round][i].length < n) return;
                output = BLS12381.g1Add(output, sharedPubs[round][i]);
            }

            aggregatedCommitments[round] = output;
        }
    }

    // onPersistV3 is called at the beginning of every block starting from
    // NeoXPQAMEV fork (before Governance.onPersistV2). It replaces interactive
    // BLS DKG with compact storage of the pending consensus nodes' ML-KEM-768
    // public key hashes (n * 32 bytes = 224 bytes for n = 7, only 8 SSTOREs)
    // in aggregatedCommitments[round], while immutable 1184-byte preimages live
    // in pqKemByHash and are assembled on demand by getPQCommitteeBundle(round).
    function onPersistV3() external {
        if (msg.sender != SYS_CALL) revert Errors.SideCallNotAllowed();
        uint targetHeight = IGovernance(GOV).nextEpochStartHeight();
        uint n = IGovernance(GOV).consensusSize();

        // If transitioning into a new epoch, ensure the next round's PQ KEM
        // hash list is packed first (handles forks aligned on epoch boundaries).
        if (block.number >= targetHeight) {
            uint nextRound = roundNumber + 1;
            if (!_isPQRoundPacked(nextRound, n)) {
                _tryPackPendingPQKeys(nextRound, n);
            }
            if (_isPQRoundPacked(nextRound, n)) {
                _recordAndSetToNewRound(targetHeight);
            } else {
                _dropAndSetToLatestRound(targetHeight);
            }
            return;
        }

        // During the pre-epoch share window, pre-populate aggregatedCommitments[roundNumber + 1]
        // so clients can query the upcoming PQ committee before epoch rotation.
        uint periodDuration = IGovernance(GOV).sharePeriodDuration();
        if (block.number + periodDuration >= targetHeight) {
            uint nextRound = roundNumber + 1;
            if (!_isPQRoundPacked(nextRound, n)) {
                _tryPackPendingPQKeys(nextRound, n);
            }
        }
    }

    function _isPQRoundPacked(uint round, uint n) internal view returns (bool) {
        if (n == 0) {
            return false;
        }
        bytes memory raw = aggregatedCommitments[round];
        if (raw.length != n * 32) {
            return false;
        }
        bytes32 firstHash;
        assembly {
            firstHash := mload(add(raw, 32))
        }
        return pqKemByHash[firstHash].length == PQ_KEM_PK_SIZE;
    }

    function _tryPackPendingPQKeys(uint round, uint n) internal {
        address[] memory pendingConsensus = IGovernance(GOV)
            .getPendingConsensus();
        if (pendingConsensus.length != n || n == 0) {
            return;
        }
        bytes memory packedHashes = new bytes(n * 32);
        for (uint i = 0; i < n; i++) {
            bytes32 keyHash = pqKemKeyHashes[pendingConsensus[i]];
            if (keyHash == bytes32(0)) {
                return;
            }
            uint dstOff = 32 + i * 32;
            assembly {
                mstore(add(packedHashes, dstOff), keyHash)
            }
        }
        aggregatedCommitments[round] = packedHashes;
    }

    function isRoundNumberIncreased(
        uint epochHeight,
        uint lastEpochHeight
    ) external view returns (bool) {
        return
            roundNumberOfEpochs[epochHeight] >
            roundNumberOfEpochs[lastEpochHeight];
    }

    function _verifyPVSS(uint n, uint t, bytes calldata pvss) internal view {
        _verifyR(t, pvss);
        _verifyBigf(n, t, pvss);
    }

    function _verifyR(uint t, bytes calldata pvss) internal view {
        bytes memory input = new bytes(
            2 * (BLS12381.G1_SIZE + BLS12381.G2_SIZE)
        );
        bytes memory g1One = BLS12381.g1One();
        bytes memory g2One = BLS12381.g2One();
        assembly {
            calldatacopy(add(input, 32), add(pvss.offset, mul(t, 128)), 128)
            mcopy(add(input, 160), add(g2One, 32), 256)
            mcopy(add(input, 416), add(g1One, 32), 128)
            calldatacopy(
                add(input, 544),
                add(add(pvss.offset, 128), mul(t, 128)),
                256
            )
        }
        if (!BLS12381.checkPairing(input)) revert Errors.InvalidPVSS();
    }

    function _verifyBigf(uint n, uint t, bytes calldata pvss) internal view {
        uint bigfiOffset = (t + 1) * BLS12381.G1_SIZE + BLS12381.G2_SIZE;
        for (uint i = 0; i < n; i++) {
            bytes memory bigfi = pvss[(t - 1) * BLS12381.G1_SIZE:t *
                BLS12381.G1_SIZE];
            for (uint j = 1; j < t; j++) {
                bigfi = BLS12381.g1Mul(bigfi, i + 1);
                bigfi = BLS12381.g1Add(
                    bigfi,
                    pvss[(t - j - 1) * BLS12381.G1_SIZE:(t - j) *
                        BLS12381.G1_SIZE]
                );
            }
            if (
                keccak256(bigfi) !=
                keccak256(pvss[bigfiOffset:bigfiOffset + BLS12381.G1_SIZE])
            ) revert Errors.InvalidPVSS();
            bigfiOffset += BLS12381.G1_SIZE;
        }
    }

    function _computeVerifierHashInputForShareOrReshare(
        uint n,
        uint t,
        bytes calldata pvss,
        bytes[] calldata messages,
        address[] memory participants
    ) internal view returns (bytes32) {
        bytes memory sumInput = bytes.concat("DKG_BATCH_HASH_V1", abi.encodePacked(msg.sender, bytes1(bytes32(n)[31])));
        for (uint i = 0; i < n; i++) {
            bytes memory input = new bytes(285);
            bytes memory pubKey = messagePubkeys[participants[i]];
            bytes memory message = messages[i];
            if (message.length != 124) revert Errors.InvalidMessage();
            uint bigFiStart = (t + 1) *
                BLS12381.G1_SIZE +
                BLS12381.G2_SIZE +
                i *
                BLS12381.G1_SIZE;
            assembly {
                mcopy(add(input, 32), add(message, 32), 64)
                mcopy(add(input, 96), add(pubKey, 33), 64)
                calldatacopy(
                    add(input, 160),
                    add(pvss.offset, add(bigFiStart, 16)),
                    48
                )
                calldatacopy(
                    add(input, 208),
                    add(pvss.offset, add(bigFiStart, 80)),
                    48
                )
                mcopy(add(input, 256), add(message, 96), 12)
                mcopy(add(input, 269), add(message, 108), 48)
            }
            input[236] = 0x02;
            sumInput = bytes.concat(sumInput, abi.encodePacked(bytes1(bytes32(i)[31]), bytes1(uint8(32))), sha256(input));
        }
        return sha256(sumInput);
    }

    function _computeVerifierHashInputForRecover(
        uint selfIndex,
        uint t,
        uint round,
        uint[] calldata indexes,
        bytes[] calldata messages,
        address[] memory participants
    ) internal view returns (bytes32) {
        bytes memory sumInput = bytes.concat("DKG_BATCH_HASH_V1", abi.encodePacked(msg.sender, bytes1(bytes32(indexes.length)[31])));
        for (uint i = 0; i < indexes.length; i++) {
            bytes memory input = new bytes(285);
            bytes memory pubKey = messagePubkeys[participants[indexes[i] - 1]];
            bytes memory pvss = spvsses[round - 1][indexes[i]];
            bytes memory message = messages[i];
            if (message.length != 124) revert Errors.InvalidMessage();
            uint bigFiStart = (t + 1) *
                BLS12381.G1_SIZE +
                BLS12381.G2_SIZE +
                (selfIndex - 1) *
                BLS12381.G1_SIZE;
            assembly {
                mcopy(add(input, 32), add(message, 32), 64)
                mcopy(add(input, 96), add(pubKey, 33), 64)
                mcopy(add(input, 160), add(pvss, add(48, bigFiStart)), 48)
                mcopy(add(input, 208), add(pvss, add(112, bigFiStart)), 48)
                mcopy(add(input, 256), add(message, 96), 12)
                mcopy(add(input, 269), add(message, 108), 48)
            }
            input[236] = 0x02;
            sumInput = bytes.concat(sumInput, abi.encodePacked(bytes1(bytes32(i)[31]), bytes1(uint8(32))), sha256(input));
        }
        return sha256(sumInput);
    }

    function numberAndThreshold() public view returns (uint, uint) {
        uint n = IGovernance(GOV).consensusSize();
        return (n, n - (n - 1) / 3);
    }

    function indexOfSharing(address addr) public view returns (uint) {
        address[] memory pendingConsensus = IGovernance(GOV)
            .getPendingConsensus();
        for (uint i = 0; i < pendingConsensus.length; i++) {
            if (pendingConsensus[i] == addr) {
                return i + 1;
            }
        }
        return 0;
    }

    function indexOfResharing(address addr) public view returns (uint) {
        address[] memory currentConsensus = IGovernance(GOV)
            .getCurrentConsensus();
        for (uint i = 0; i < currentConsensus.length; i++) {
            if (currentConsensus[i] == addr) {
                return i + 1;
            }
        }
        return 0;
    }

    function indexCurrentNeedRecovering()
        external
        view
        returns (uint[] memory)
    {
        _checkPeriodAllowed(Period.Recover);

        uint n = IGovernance(GOV).consensusSize();
        uint round = roundNumber + 1;
        uint[] memory idxs;
        if (round < 2) return idxs;
        for (uint i = 1; i <= n; i++) {
            if (reshareMsgs[round][i].length == 0) {
                assembly {
                    mstore(idxs, add(mload(idxs), 1))
                    mstore(0x40, add(mload(0x40), 0x20))
                }
                idxs[idxs.length - 1] = i;
            }
        }
        return idxs;
    }

    function isShareReady() external view returns (bool) {
        uint n = IGovernance(GOV).consensusSize();
        uint round = roundNumber + 1;
        for (uint i = 1; i <= n; i++) {
            if (shareMsgs[round][i].length < n) {
                return false;
            }
        }
        return true;
    }

    function _checkPeriodAllowed(Period period) internal view {
        uint targetHeight = IGovernance(GOV).nextEpochStartHeight();
        uint periodDuration = IGovernance(GOV).sharePeriodDuration();
        if (block.number < targetHeight - (uint(period) + 1) * periodDuration)
            revert Errors.PeriodNotStarted();
        if (block.number >= targetHeight - uint(period) * periodDuration)
            revert Errors.PeriodEnded();
    }

    function _recordAndSetToNewRound(uint targetHeight) internal {
        uint round = roundNumber + 1;
        roundNumberOfEpochs[targetHeight] = round;
        roundNumber = round;
    }

    function _dropAndSetToLatestRound(uint targetHeight) internal {
        uint n = IGovernance(GOV).consensusSize();
        uint round = roundNumber + 1;
        for (uint i = 1; i <= n; i++) {
            delete rpvsses[round][i];
            delete reshareMsgs[round][i];
            delete spvsses[round][i];
            delete shareMsgs[round][i];
            for (uint j = 1; j <= n; j++) {
                delete recoverMsgs[round][i][j];
            }
        }
        roundNumberOfEpochs[targetHeight] = roundNumber;
    }

    function getShareMsgs(
        uint round,
        uint index
    ) external view override returns (bytes[] memory) {
        return shareMsgs[round][index];
    }

    function getReshareMsgs(
        uint round,
        uint index
    ) external view override returns (bytes[] memory) {
        return reshareMsgs[round][index];
    }
}
