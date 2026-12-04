// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SignatureReplayVulnerable
/// @notice Deliberately vulnerable teaching example. Never deploy.
/// @dev Pays out ETH to anyone holding a payment voucher signed by `signer`.
///      The signed message is only `(to, amount)`. Nothing records that a
///      voucher was used, and nothing ties it to this contract or this chain,
///      so the same signature can be claimed again and again, and on any
///      other deployment that trusts the same signer.
contract SignatureReplayVulnerable {
    error InvalidSignature();
    error SendFailed();

    event Claimed(address indexed to, uint256 amount);

    address public immutable signer;

    constructor(address signer_) payable {
        signer = signer_;
    }

    function claim(address to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest =
            keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", keccak256(abi.encodePacked(to, amount))));
        if (ecrecover(digest, v, r, s) != signer) revert InvalidSignature();

        // Missing: any record that this voucher has been used.
        emit Claimed(to, amount);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }
}

/// @title SignatureReplaySafer
/// @notice Same voucher idea, with replay protection.
/// @dev The signed message is EIP-712 typed data. It includes:
///      - a per-recipient nonce, so each voucher works once;
///      - a deadline, so an unused voucher expires;
///      - a domain with this contract's address and the chain ID, so a voucher
///        for one deployment or chain is useless on another.
///      It also rejects the high-s form of a signature (malleability) and a
///      zero recovered address. Teaching aid, not an audited template.
contract SignatureReplaySafer {
    error InvalidSignature();
    error Expired();
    error SendFailed();

    event Claimed(address indexed to, uint256 amount, uint256 nonce);

    bytes32 public constant CLAIM_TYPEHASH =
        keccak256("Claim(address to,uint256 amount,uint256 nonce,uint256 deadline)");

    /// @dev Half the secp256k1 curve order. Signatures with s above this are
    ///      the malleable twin of a valid low-s signature.
    uint256 private constant HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    address public immutable signer;
    mapping(address => uint256) public nonces;

    constructor(address signer_) payable {
        signer = signer_;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("SignatureReplaySafer"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    function claimDigest(address to, uint256 amount, uint256 nonce, uint256 deadline) public view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(CLAIM_TYPEHASH, to, amount, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function claim(address to, uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        // Checks
        if (block.timestamp > deadline) revert Expired();
        if (uint256(s) > HALF_ORDER) revert InvalidSignature();

        uint256 nonce = nonces[to];
        address recovered = ecrecover(claimDigest(to, amount, nonce, deadline), v, r, s);
        if (recovered == address(0) || recovered != signer) revert InvalidSignature();

        // Effects: the voucher is spent before any ETH moves.
        nonces[to] = nonce + 1;
        emit Claimed(to, amount, nonce);

        // Interactions
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }
}
