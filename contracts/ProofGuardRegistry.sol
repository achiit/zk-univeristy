// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.9;

import "@openzeppelin/contracts@4.9.6/access/Ownable.sol";
import "@zk-kit/incremental-merkle-tree.sol@1.7.0/IncrementalBinaryTree.sol";

contract ProofGuardRegistry is Ownable {
    //Events
    event DataAttested(uint32 attestationNo);
    event DataInserted(uint256 leaf, uint256 root);

    //JSON attestation schema
    string public attestationSchema;
    bool public attestationSchemaSet = false;
    address public verifier;
    
    //Merkle Tree
    using IncrementalBinaryTree for IncrementalTreeData;
    IncrementalTreeData public tree;
    uint32 public constant TREE_DEPTH=16;
    uint256[] public leavesArray;

    //Encrypted data register
    string[] public attestationRecords;
    uint32 public attestationCounter = 0;

    //constructor
    constructor(address _verifier){
        tree.init(TREE_DEPTH,0);
        verifier = _verifier;

    }

    function setAttestationSchema(string memory schema) external onlyOwner {
        require(!attestationSchemaSet, "Schema already set");
        attestationSchema = schema;
        attestationSchemaSet = true;
    }

    function attestData(string calldata data, uint256 leaf) external onlyOwner {
        attestationRecords.push(data);
        tree.insert(leaf);
        leavesArray.push(leaf);
        attestationCounter++;

        emit DataInserted(leaf, tree.root);
        emit DataAttested(attestationCounter);
    }

    function viewAttestationData(uint i) external view returns (string memory){
        return attestationRecords[i];
    }

    function getLeavesArray() external view returns (uint256[] memory){
        return leavesArray;
    }

    function getCurrentMerkleRoot() external view returns (uint256){
        return tree.root;
    }
}