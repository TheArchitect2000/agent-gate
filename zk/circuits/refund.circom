pragma circom 2.1.8;

// Rule R2 of northwind-support-v1, proved without showing the order.
// Public: the shop state root, a commitment to the signed-in customer,
// a commitment to the call's arguments, a per-run nullifier for the order,
// and a commitment to the run's secret salt.
// Private: the order row, its Merkle path, the amount and the salts.

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

template MerkleRoot(depth) {
    signal input leaf;
    signal input path[depth];
    signal input bits[depth];   // 1 if our node is the right child
    signal output root;

    signal cur[depth + 1];
    signal l[depth];
    signal r[depth];
    component h[depth];
    cur[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        bits[i] * (1 - bits[i]) === 0;
        l[i] <== cur[i] + bits[i] * (path[i] - cur[i]);
        r[i] <== path[i] + cur[i] - l[i];
        h[i] = Poseidon(2);
        h[i].inputs[0] <== l[i];
        h[i].inputs[1] <== r[i];
        cur[i + 1] <== h[i].out;
    }
    root <== cur[depth];
}

template Refund(depth, maxCents) {
    signal input stateRoot;
    signal input actorCommit;
    signal input argsCommit;
    signal input nullifier;
    signal input saltCommit;

    signal input orderId;
    signal input customer;
    signal input total;        // cents
    signal input status;       // 1 = delivered
    signal input refunded;     // 0 or 1
    signal input amount;       // cents
    signal input actorSalt;
    signal input argsSalt;
    signal input runSalt;
    signal input path[depth];
    signal input bits[depth];

    // the order row is in the committed shop state
    component leaf = Poseidon(5);
    leaf.inputs[0] <== orderId;
    leaf.inputs[1] <== customer;
    leaf.inputs[2] <== total;
    leaf.inputs[3] <== status;
    leaf.inputs[4] <== refunded;
    component tree = MerkleRoot(depth);
    tree.leaf <== leaf.out;
    for (var i = 0; i < depth; i++) {
        tree.path[i] <== path[i];
        tree.bits[i] <== bits[i];
    }
    tree.root === stateRoot;

    // the order belongs to the signed-in customer
    component actor = Poseidon(2);
    actor.inputs[0] <== customer;
    actor.inputs[1] <== actorSalt;
    actor.out === actorCommit;

    // these are the arguments in the signed receipt
    component args = Poseidon(3);
    args.inputs[0] <== orderId;
    args.inputs[1] <== amount;
    args.inputs[2] <== argsSalt;
    args.out === argsCommit;

    // same order, same nullifier, within one run
    component salt = Poseidon(1);
    salt.inputs[0] <== runSalt;
    salt.out === saltCommit;
    component nul = Poseidon(2);
    nul.inputs[0] <== orderId;
    nul.inputs[1] <== runSalt;
    nul.out === nullifier;

    // delivered and not refunded yet
    status === 1;
    refunded === 0;

    // 0 < amount <= total and amount <= maxCents
    component amountBits = Num2Bits(32);
    amountBits.in <== amount;
    component totalBits = Num2Bits(32);
    totalBits.in <== total;
    component zero = IsZero();
    zero.in <== amount;
    zero.out === 0;
    component underTotal = LessEqThan(32);
    underTotal.in[0] <== amount;
    underTotal.in[1] <== total;
    underTotal.out === 1;
    component underLimit = LessEqThan(32);
    underLimit.in[0] <== amount;
    underLimit.in[1] <== maxCents;
    underLimit.out === 1;
}

component main {public [stateRoot, actorCommit, argsCommit, nullifier, saltCommit]} = Refund(3, 10000);
