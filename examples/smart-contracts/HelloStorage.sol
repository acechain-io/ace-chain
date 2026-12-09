// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// Minimal storage contract — the "hello world" of EVM deployment on ACE.
///
/// ACE runs EVM bytecode as one of its N-VM execution domains, so any standard
/// Solidity contract deploys unchanged. Deploy with an EVM-create transaction
/// (n-VM opcode 0x11) or via the `eth_sendRawTransaction` RPC path.
contract HelloStorage {
    uint256 private value;

    event ValueChanged(address indexed by, uint256 newValue);

    function set(uint256 newValue) external {
        value = newValue;
        emit ValueChanged(msg.sender, newValue);
    }

    function get() external view returns (uint256) {
        return value;
    }
}
