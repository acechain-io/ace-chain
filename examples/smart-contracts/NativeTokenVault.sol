// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// Standard ERC-20 interface.
interface IERC20 {
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// Demonstrates the defining N-VM property of ACE: a *native* token created
/// through the SVM (examples/tokens/mint_token.rs) is automatically reachable
/// from EVM as a standard ERC-20 at a synthetic contract address — no bridge,
/// no wrapper. This vault holds and releases that same native token; deposits
/// made here are the *same* balance an SVM program or a native transfer sees.
///
/// `token` is the synthetic ERC-20 address of the native mint, derived on-chain
/// by `ace_n_vm::token_runtime::runtime_erc20_address_for_mint(mint_id)`.
contract NativeTokenVault {
    IERC20 public immutable token;

    mapping(address => uint256) public deposits;

    event Deposited(address indexed from, uint256 amount);
    event Withdrawn(address indexed to, uint256 amount);

    constructor(address nativeTokenErc20Address) {
        token = IERC20(nativeTokenErc20Address);
    }

    /// Pull `amount` of the native token into the vault. The caller must first
    /// `approve` this contract on the token (ERC-20 allowance), which the ACE
    /// runtime ERC-20 shim honours just like a normal token.
    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom failed");
        deposits[msg.sender] += amount;
        emit Deposited(msg.sender, amount);
    }

    /// Return previously deposited tokens to the caller.
    function withdraw(uint256 amount) external {
        uint256 bal = deposits[msg.sender];
        require(bal >= amount, "insufficient deposit");
        unchecked {
            deposits[msg.sender] = bal - amount;
        }
        require(token.transfer(msg.sender, amount), "transfer failed");
        emit Withdrawn(msg.sender, amount);
    }

    /// Total native tokens currently custodied by the vault.
    function totalHeld() external view returns (uint256) {
        return token.balanceOf(address(this));
    }
}
