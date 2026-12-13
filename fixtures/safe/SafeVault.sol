// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SafeVault {
    address public immutable owner;
    mapping(address => uint256) public balance;

    modifier onlyOwner() {
        require(msg.sender == owner, "owner only");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function mint(
        address recipient,
        uint256 amount
    ) external onlyOwner {
        balance[recipient] += amount;
    }

    function fee(uint256 amount) external pure returns (uint256) {
        return amount * 2 / 100;
    }

    function exampleText() external pure returns (string memory) {
        // tx.origin, delegatecall and apparent call syntax are ignored here.
        return "target.call(); selfdestruct(owner)";
    }
}
