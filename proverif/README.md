# ProVerif Models

These models ask what is left of each tier's guarantees when an attacker can compute every private key of one or more families, during the handshake or after it. `generate.py` writes the models and derives the expected answer to every query from first principles. `run.py` runs them and compares each verdict with that expectation.

```
python3 proverif/generate.py
python3 proverif/run.py
python3 proverif/run.py --attack
python3 proverif/run.py --reach
```

There is one model per security tier, set of broken families and time of the break. Tiers 0 to 3 draw on four families and get all 16 subsets. Tier 4 uses all eight and gets the 192 subsets that respect the modelled dependency, in which a break of plain LWE also breaks module lattices. With two times of the break this makes 4 × 16 × 2 + 192 × 2 = 512 models, and they pose 1,472 queries. The generator also writes 74 attack models and ten reachability models, both described below.

## What Is Modelled

Tier 0 stands for Tiers 0 and 0m, which differ in bytes only. The Rust test `symbolic_tier_zero_covers_its_landmark_variant` checks that a break costs the two the same.

A broken family is a private key-recovery destructor, for example `kbreakLAT(kpk(LAT, sk)) = sk`, that the attacker can reach only through an oracle process. In the **active** timing the oracle runs from the start, so the attacker holds the break during the handshake. In the **later** timing it starts in phase 1, which begins once the first phase stops, with its sessions finished or not, and models harvest now, decrypt later. Keeping the break behind an oracle means that no phase sits under a replication.

A landmark is abstracted as the authority signing the binding of the server's name to its keys with every required family, and the client accepts only when all of those signatures verify. SHA-3 is ideal, and so are the derivation, MAC and encryption built on it.

The models describe the ordinary CertificateVerify, which a server sends whenever its signer is free. The batched form that a busy server may send instead is not modelled. Its security rests on the reduction in "Batch Signatures, Revisited" (CT-RSA 2024, ePrint 2023/492).

## Queries

| Query | Meaning |
|---|---|
| `attacker(payload)` | A payload sent after the handshake completes stays secret |
| `attacker(earlyPayload)` | In the KEM tiers, data the client sends before the server's Finished stays secret |
| `event(ClientAccept) ==> event(ServerCommit)` | The client accepts only a transcript that the real server committed to |

`expected.csv` holds the expected outcomes, and the Rust test `proverif_expectations_agree_with_this_crate` checks every row against the separate derivation in `caltrop-params`. A query that ProVerif could not decide counts as `unproved`, which is reported apart from a genuine mismatch.

## Attack Models

In 48 active models with a lattice break, ProVerif's search did not finish. Once the attacker can make the client accept keys of its choosing, the clauses ProVerif derives keep growing, partly because the client draws its nonces after it has read the server's flight, which lets the attacker chain one session into the next.

For each of the 74 active scenarios in which an attack is expected, `generate.py` therefore writes an attack model. It is the full model with the honest server left out and with the client's encapsulation nonces drawn when its session starts. Where every family that signs the binding is broken, the client is also held to keys whose secrets the attacker was given. Leaving a process out or holding the client to particular keys only removes behaviour, and drawing a fresh name earlier changes nothing the client sends, so an attack found in an attack model is an attack on the full protocol.

A query proved in an attack model proves nothing about the protocol, and `run.py --attack` reports it as `not shown`. This happens in the eight Tier 4 scenarios in which every key-exchange family is broken, because their attack needs the honest server's signed flight, and the full models settle those.

## Reachability Models

A proof means little if no honest session can ever finish, so the generator also writes ten reachability models, one per tier and timing with no family broken, and `run.py --reach` asks of each whether the client can accept, whether the server can commit, and whether both happen for the same transcript. ProVerif answers such a query "is false" only with a trace, so every answer is expected to be false. Each of the 512 models runs the processes of the reachability model of its tier and timing with only break destructors and an oracle added, which removes no trace, so no proof among them holds merely because no session can finish.

## The Published Runs

The models ran with ProVerif 2.05 on a virtual machine with two dedicated cores and 7.7 GiB of memory. The first pass allowed 900 seconds and 3,500 MiB per model, two at a time, and took about six hours.

| Run | Outcome |
|---|---|
| `results/20261221-153254Z`, first pass | 464 of 512 models settled. All 1,216 properties expected to hold are proved, and 112 of the 256 expected attacks are found |
| the same folder, second pass | The 48 open models again, one at a time with an hour and 7,000 MiB each. None was settled, 40 for lack of time and 8 for lack of memory |
| `results/20261222-035315Z-attack` | All 74 attack models finished within 10 seconds each and found 182 of 206 attacks, among them all 144 that were still open |
| `results/20261229-135216Z-reach` | All 30 reachability queries came out as expected, and no model took longer than 8 seconds. This run used ProVerif 2.05 on another Linux machine, one model at a time |

Together the full and the attack runs answer all 1,472 queries as expected. `summary.csv` lists every verdict, `summary-900s.csv` keeps those of the first pass, and `timings.csv` the seconds per model. ProVerif's raw output for those runs is in the data archive on Zenodo, with the last run of every model in `raw/` and the first pass of the 48 open ones in `raw-900s/`. The reachability run is small enough to keep its raw output in its own `raw/` folder here.
