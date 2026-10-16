# Searching engine memory for ball state by value or motion: both fail, measured

Date: 2026-10-16. Engine writable segment `0x77397ee000`–`0x773a5ec000`, 14,671,872 bytes,
pulled byte-exact (size asserted equal to `hi - lo` before any scan).

## By value — the filter and the output disagreed

Searched for runs of float64 pairs that look like table coordinates (`|x| <= 3.0`,
`|z| <= 2.0`, not NaN, not exactly 0,0) at strides 16/24/32/40/48/64.

The control passed — planting four pairs at stride 16 and recovering them — so the scan
machinery works. But against the real segment it returned **43,232 runs / 820,111
candidate positions at stride 16 alone**, and every printed row showed `(0.0, 0.0)`,
which the filter is supposed to reject.

So the run-detection and the reporting disagreed: the seed pair passed the filter, the run
was recorded, and the printed sample was read from a different offset than the one that
matched. A search returning 820k hits on a heap is not a search that found anything — it
is a search with no discriminative power, and matching on value alone cannot work against
14.7MB of engine heap where small floats occur by the million.

## By motion — the heap is static while the game idles

Two snapshots one second apart, both byte-exact, then diffed.

| width | slots changed in 1s |
|---|---|
| float64 | 2 (both printing `0.0 -> 0.0`, i.e. bytes differing but not as doubles) |
| float32 | 1 (the same address, `0.00000 -> 0.00000`) |
| raw 4-byte words | **1 of 3,667,968** |

One changing word in a second of an idle game. The engine's writable segment is
effectively frozen, so the ball state is present but **static** — a position that does not
change cannot be found by looking for change.

This also rules out float32: I had assumed game engines store transforms as float3/float4
and widened the diff on that basis. The 1-word result shows the assumption was not
load-bearing here either way.

## What this means for the plan

Motion-diffing only works while a ball is in flight, which requires striking one. Doing
that reliably needs screen interaction that is not established here. So the data-driven
route that was going to replace the call graph is currently blocked at its first step.

The remaining routes, in order of what they need:

1. **Watchpoint on a known field** — needs the ball's address, which is the thing being
   hunted. Circular until the address is known by some other means.
2. **Value scan with a better discriminator** — not "small float". A discriminator that
   could work: the table bounds are fixed, so look for a *pair* of positions consistent
   with the 16 balls' starting rack (a triangle, spacing exactly one ball diameter), which
   is a constraint no random heap region satisfies.
3. **Find the ball object from the engine's own data structures** — the hash lookup in the
   hot loop reads a key from `x19`. If that key is a ball id, tracing what is stored under
   it leads to the ball array without needing any stack.

Route 3 is the one that follows from what has already been measured, and it starts from
the loop that is already confirmed hot and confirmed reachable by trap.