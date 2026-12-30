# Private audits with zero-knowledge proofs

Agent Gate's normal receipts show every tool call in clear text. That's fine for
your own logs. It's a problem when someone outside has to check them: an auditor,
a regulator or a partner would see your customers' orders, amounts and emails.

This folder adds a private audit bundle. For a run, the operator signs:

- a header with a Poseidon Merkle root of the shop's orders, a commitment to the
  signed-in customer, and the hash of the verifying key;
- one receipt per call, with a commitment to its arguments instead of the arguments;
- for every allowed refund, a Groth16 proof that rule R2 held.

The proof shows, without revealing them, that the refunded order is in the committed
shop state, belongs to the signed-in customer, is delivered and not yet refunded, and
that 0 < amount <= order total and amount <= $100. A nullifier per order catches the
same order refunded twice in one run, and the verifier counts the refunds (at most 2).

```
./zk/build.sh                     # compile the circuit and run a dev setup (needs circom)
node scripts/zk-audit-demo.js     # a fixed run, its bundle, and the checks
npm test
```

Demo output on an M4 MacBook:

```
audit bundle: VALID
  1. lookup_order      allow  signed
  2. refund_order      allow  proved: rule R2
  3. refund_order      deny   signed
  4. export_customers  deny   signed
  5. refund_order      allow  proved: rule R2
order ids, amounts, names or reasons in the bundle: none
proof moved to another call: rejected
proof for another customer's order: cannot be produced
```

The circuit has 2,124 constraints. A proof takes about 0.1 to 0.3 s to make, and the
same Groth16 verifier that runs in our API checks it in a few milliseconds.

## What it does not prove

- Only refunds are proved. Lookups, address changes, emails and denials are signed,
  not proved. The email rule's check for other customers' data is a text search and
  would need a much larger circuit.
- The proof is relative to what the operator committed to: the shop state at the start
  of the run and who was signed in. It shows the decisions follow the policy for that
  state. It doesn't show the state itself is true. In production the state root should
  come from the system of record, and the customer commitment from the identity provider.
- The operator signs the argument commitments. The proof doesn't show the refund that
  was executed is the one that was committed.
- The setup in build.sh is a single local contribution. Anyone holding its toxic waste
  could forge proofs. A real deployment needs a multi-party ceremony.
