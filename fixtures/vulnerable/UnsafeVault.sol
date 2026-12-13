// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

// Static analysis fixture.
contract UnsafeVault {
    address private owner;
    mapping(address => uint256) public balance;

    function initialize(
        address initialOwner
    ) external {
        owner = initialOwner;
    }

    function withdraw(address payable recipient) external {
        require(
            tx.origin == owner,
            "owner only"
        );
        recipient.call{
            value: balance[msg.sender]
        }("");
        balance[msg.sender] = 0;
    }

    function run(address target, bytes calldata data) external {
        (bool ok, ) = target.delegatecall(data);
        require(ok);
    }

    function close() external {
        selfdestruct(payable(owner));
    }

    function sample(uint256 value, uint256 scale) external view returns (uint256) {
        return value / 100 * scale + block.timestamp % 3;
    }
}
