// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// The ERC-20 face of an ACE runtime mint. The alias has no deployed code: the node answers these calls from the
/// shared token ledger, the same balances that Move and the other VMs read and write.
interface IAceRuntimeErc20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address owner) external view returns (uint256);
}

/// Seizes a borrower's oBTC collateral for the caller. Demonstration only: it has no price feed or health check,
/// and the borrower must have approved this contract on the oBTC alias.
contract ObtcLiquidator {
    IAceRuntimeErc20 public immutable obtc;

    event Liquidated(address indexed borrower, address indexed liquidator, uint256 amount);

    constructor(IAceRuntimeErc20 token) {
        obtc = token;
    }

    function liquidate(address borrower, uint256 amount) external {
        require(obtc.transferFrom(borrower, msg.sender, amount), "transferFrom failed");
        emit Liquidated(borrower, msg.sender, amount);
    }
}
