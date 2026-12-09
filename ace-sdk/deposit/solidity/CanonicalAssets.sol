// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @notice Canonical ids of the oAssets ACE mints for bridged deposits (`ace-defi/src/canonical.rs`).
///         id = sha256("omni-canonical-asset:v1:" || u16le(len(symbol)) || symbol || u8(decimals))
///         The ERC-20 each id is served as on ACE is deployment configuration, not part of this library.
library CanonicalAssets {
    bytes32 internal constant OUSDC = 0x47254440d2fa1e21b301fdf7678746965c821dce3cba48b12468369761baa6b3; // oUSDC, 6
    bytes32 internal constant OBTC = 0x24a092a62e4c6b28eaf6cd6adcd5ee7d96269a7efeeb3457bd14c2469f128d68; // oBTC, 8
    bytes32 internal constant OETH = 0xb63c15bd975a265a98bd91a110dbedf85522b7942d895024d6eb9c86374cb0f2; // oETH, 9
    bytes32 internal constant OSOL = 0x66ebd809faf39d210d8b5f4ab663116319d81dd020e370850fde3e885255663a; // oSOL, 9
    bytes32 internal constant OUSDT = 0x67d1fc3303130e5cca3bca198a478af6786e38213ee2d5453d925355cbae713f; // oUSDT, 6
}
