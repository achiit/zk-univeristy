// Copyright 2017 Christian Reitwiessner
// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.9;

library VerifierUtils {
    struct G1Point {
        uint X;
        uint Y;
    }
    
    struct G2Point {
        uint[2] X;
        uint[2] Y;
    }

    function getP1() internal pure returns (G1Point memory) {
        return G1Point(1, 2);
    }

    function getP2() internal pure returns (G2Point memory) {
        return G2Point(
            [11559732032986387107991004021392285783925812861821192530917403151452391805634,
             10857046999023057135944570762232829481370756359578518086990519993285655852781],
            [4082367875863433681332203403145435568316851327593401208105741076214120093531,
             8495653923123431417604973247489272438418190587263600148770280649306958101930]
        );
    }
    
    function negatePoint(G1Point memory p) internal pure returns (G1Point memory r) {
        uint q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
        if (p.X == 0 && p.Y == 0)
            return G1Point(0, 0);
        return G1Point(p.X, q - (p.Y % q));
    }

    function addPoints(G1Point memory p1, G1Point memory p2) internal view returns (G1Point memory r) {
        uint[4] memory input;
        input[0] = p1.X;
        input[1] = p1.Y;
        input[2] = p2.X;
        input[3] = p2.Y;
        bool success;
        assembly {
            success := staticcall(sub(gas(), 2000), 6, input, 0xc0, r, 0x60)
            switch success case 0 { invalid() }
        }
        require(success,"verifier-add-failed");
    }

    function scalarMultiply(G1Point memory p, uint s) internal view returns (G1Point memory r) {
        uint[3] memory input;
        input[0] = p.X;
        input[1] = p.Y;
        input[2] = s;
        bool success;
        assembly {
            success := staticcall(sub(gas(), 2000), 7, input, 0x80, r, 0x60)
            switch success case 0 { invalid() }
        }
        require(success,"verifier-mul-failed");
    }

    function pairingCheck(G1Point[] memory p1, G2Point[] memory p2) internal view returns (bool) {
        require(p1.length == p2.length,"verifier-lengths-failed");
        uint elements = p1.length;
        uint inputSize = elements * 6;
        uint[] memory input = new uint[](inputSize);
        for (uint i = 0; i < elements; i++) {
            input[i * 6 + 0] = p1[i].X;
            input[i * 6 + 1] = p1[i].Y;
            input[i * 6 + 2] = p2[i].X[0];
            input[i * 6 + 3] = p2[i].X[1];
            input[i * 6 + 4] = p2[i].Y[0];
            input[i * 6 + 5] = p2[i].Y[1];
        }
        uint[1] memory out;
        bool success;
        assembly {
            success := staticcall(sub(gas(), 2000), 8, add(input, 0x20), mul(inputSize, 0x20), out, 0x20)
            switch success case 0 { invalid() }
        }
        require(success,"verifier-opcode-failed");
        return out[0] != 0;
    }
    
    function pairingProd4(
            G1Point memory a1, G2Point memory a2,
            G1Point memory b1, G2Point memory b2,
            G1Point memory c1, G2Point memory c2,
            G1Point memory d1, G2Point memory d2
        ) internal view returns (bool) {
        G1Point[] memory p1 = new G1Point[](4);
        G2Point[] memory p2 = new G2Point[](4);
        p1[0] = a1;
        p1[1] = b1;
        p1[2] = c1;
        p1[3] = d1;
        p2[0] = a2;
        p2[1] = b2;
        p2[2] = c2;
        p2[3] = d2;
        return pairingCheck(p1, p2);
    }
}

contract ProofGuardCoreVerifier {
    using VerifierUtils for *;

    struct VerifyingKey {
        VerifierUtils.G1Point alfa1;
        VerifierUtils.G2Point beta2;
        VerifierUtils.G2Point gamma2;
        VerifierUtils.G2Point delta2;
        VerifierUtils.G1Point[] IC;
    }

    struct Proof {
        VerifierUtils.G1Point A;
        VerifierUtils.G2Point B;
        VerifierUtils.G1Point C;
    }

    function getVerifyingKey() internal pure returns (VerifyingKey memory vk) {
        vk.alfa1 = VerifierUtils.G1Point(
            20491192805390485299153009773594534940189261866228447918068658471970481763042,
            9383485363053290200918347156157836566562967994039712273449902621266178545958
        );

        vk.beta2 = VerifierUtils.G2Point(
            [4252822878758300859123897981450591353533073413197771768651442665752259397132,
             6375614351688725206403948262868962793625744043794305715222011528459656738731],
            [21847035105528745403288232691147584728191162732299865338377159692350059136679,
             10505242626370262277552901082094356697409835680220590971873171140371331206856]
        );
        vk.gamma2 = VerifierUtils.G2Point(
            [11559732032986387107991004021392285783925812861821192530917403151452391805634,
             10857046999023057135944570762232829481370756359578518086990519993285655852781],
            [4082367875863433681332203403145435568316851327593401208105741076214120093531,
             8495653923123431417604973247489272438418190587263600148770280649306958101930]
        );
        vk.delta2 = VerifierUtils.G2Point(
            [12688758196052935161995568272482343928242033772342811854391418721284928937623,
             11358492385166353398335488288651085412512623907710941594226732030041256972565],
            [933176973321499774558516208329388883684541738118743384447985474790131291769,
             10093965314482622180590994640316163642051302234655863902978093234048701360538]
        );
        vk.IC = new VerifierUtils.G1Point[](13);
        
        vk.IC[0] = VerifierUtils.G1Point( 
            19255885547724994763524989674408102759931912698912923330645092160645317525548,
            19093037828522594339777539521501317972198037931871399023397804197893266906439
        );                      
        
        vk.IC[1] = VerifierUtils.G1Point( 
            15485181725044424960434164298517242559651646366187662710715233973928791070555,
            18361270919433167664398805768115842843063818469782674203689820658000888270642
        );                      
        
        vk.IC[2] = VerifierUtils.G1Point( 
            14663852017727660704081298352475277691359199740492319869163829388709431050811,
            1677088112849147065762514988984867436425281957664929255692930347796920590282
        );                      
        
        vk.IC[3] = VerifierUtils.G1Point( 
            5298564887797890354964684561235552612628865876879746412582628350468899033448,
            1675201705081346582484589774105930243666243240703573577350731296966435159705
        );                      
        
        vk.IC[4] = VerifierUtils.G1Point( 
            3740008574990711419899903814836125891762045546947213667804633449786832975806,
            9644743303343011968663637667272535757767438153889560821649330212358420539797
        );                      
        
        vk.IC[5] = VerifierUtils.G1Point( 
            8560746764726293996238180647194963716969434038026493613335587283166506611790,
            3870173745710623407831500393446587076985913279141017804239773172857913989435
        );                      
        
        vk.IC[6] = VerifierUtils.G1Point( 
            18945974302225877029574412743682780077123432325525395863956241424333075208896,
            12690144993141252349748152031687275770809166443852326472587280498731104142427
        );                      
        
        vk.IC[7] = VerifierUtils.G1Point( 
            5093640235405855102089436674728796247722450874713795892258042535997421664751,
            10909608821062004060734420635489562630628976371039448022137889830296737052216
        );                      
        
        vk.IC[8] = VerifierUtils.G1Point( 
            4543558542466577171068977351854163290899033891155108512297164760345616778713,
            1061131328078436540555672689426620023226822687040179469369946866903551491882
        );                      
        
        vk.IC[9] = VerifierUtils.G1Point( 
            19988379421604157821262986076857562217581768526453969646159312538440791953539,
            2989655669381810395489940292247810649990280995696345434197469289154620819265
        );                      
        
        vk.IC[10] = VerifierUtils.G1Point( 
            3109329589695081179807510205607060657048103296918103480494852152602158031424,
            10065890650268038254082727795055228373283328891458207241759796159990279794976
        );                      
        
        vk.IC[11] = VerifierUtils.G1Point( 
            10431383030508293506846011260080888407154993939088920975560182114219819232261,
            17533348152710538645151770124627316552096982139854511023251554658384106579809
        );                      
        
        vk.IC[12] = VerifierUtils.G1Point( 
            5898923629286910375556172772099715264620462804244841161688174546114610515517,
            17015239463562997258478535125951916226559532613313077298877555518626323543769
        );                      
        
    }
    
    function verifyAttestation(uint[] memory input, Proof memory proof) internal view returns (uint) {
        uint256 snark_scalar_field = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
        VerifyingKey memory vk = getVerifyingKey();
        require(input.length + 1 == vk.IC.length,"verifier-bad-input");
        
        VerifierUtils.G1Point memory vk_x = VerifierUtils.G1Point(0, 0);
        for (uint i = 0; i < input.length; i++) {
            require(input[i] < snark_scalar_field,"verifier-gte-snark-scalar-field");
            vk_x = VerifierUtils.addPoints(vk_x, VerifierUtils.scalarMultiply(vk.IC[i + 1], input[i]));
        }
        vk_x = VerifierUtils.addPoints(vk_x, vk.IC[0]);
        if (!VerifierUtils.pairingProd4(
            VerifierUtils.negatePoint(proof.A), proof.B,
            vk.alfa1, vk.beta2,
            vk_x, vk.gamma2,
            proof.C, vk.delta2
        )) return 1;
        return 0;
    }
    
    function verifyProof(
        uint[2] memory a,
        uint[2][2] memory b,
        uint[2] memory c,
        uint[12] memory input
    ) public view returns (bool r) {
        Proof memory proof;
        proof.A = VerifierUtils.G1Point(a[0], a[1]);
        proof.B = VerifierUtils.G2Point([b[0][0], b[0][1]], [b[1][0], b[1][1]]);
        proof.C = VerifierUtils.G1Point(c[0], c[1]);
        uint[] memory inputValues = new uint[](input.length);
        for(uint i = 0; i < input.length; i++){
            inputValues[i] = input[i];
        }
        if (verifyAttestation(inputValues, proof) == 0) {
            return true;
        } else {
            return false;
        }
    }
}