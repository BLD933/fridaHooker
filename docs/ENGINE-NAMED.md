# The engine is Cocos2d-x Objective-C++ with a named simulate and plain-float physics

Date: 2026-10-17. Found by searching the engine's own strings after the profiling and
frame-walking routes came up empty.

## How it was found, including what went wrong first

The 70MB main mapping was pulled byte-exact and searched for strings. Two earlier searches
reported **zero** ball-related strings, and both were wrong:

1. **Wrong ranges.** The first search covered only the 0.7MB read-only and 14.7MB
   writable segments. The strings live at `0x773770c740`, ~39MB into the 70MB main
   mapping, which was never searched.
2. **Stale local files.** The second ran byte searches against pull files left over from
   earlier runs, while the live `dd|xxd` path read those addresses correctly.

Neither failure announced itself: `dd` reported success, the pull was exactly `hi - lo`
bytes, and the checksum was fine. Only the positive control caught it — searching for
`isGameStarted`, a string already proven present, also returned zero. A negative is worth
exactly what its control is worth.

## What the engine actually is

Objective-C++ built with Cocos2d-x and SpriteBuilder. Leaked Jenkins build paths give the
module and file:

```
/home/jenkins/agent/workspace/BPM-GooglePlay-Gold-Release-Module/BPM/pool/
    Gameplay/CreatorMode/CreatorModeLoadCustomTablePopupView.mm
```

and the properties are SpriteBuilder serialisations:

```
{FrictionProperties="_coefficientOfSlidingFriction"{MCNumber="mValue"d}
 "_coefficientOfRollingFriction"{MCNumber="mValue"d}
 "_coefficientOfSpinningFriction"{MCNumber="mValue"d}
 "_timeOfequilibriumFactor"{MCNumber="mValue"d}
 "_velocityReductionSlidingFactor"{MCNumber="mValue"d}
 "_velocityReductionRollingFactor"{MCNumber="mValue"d}
 "_deltaSpinFactor"{MCNumber="mValue"d} ...}
```

## The simulate is named

```
simulateShot:time:              <- at 0x773770c740 and 0x77379d1340
simulateRelease
simulateDragWithDistance:
simulateDragToTag:
simulateDrag::
simulateFTUETouch
simulateSpinToRewardNode:
simulateTouch / simulateTouch:
simulateRealNodeTouch
getSimulateDragIndexFromTagPart
canSimulateTouch
_lastLevelSimulated
```

## The state is plain and readable

```
_friction            _velocityReductionSlidingFactor
_frictionProperties  _velocityReductionRollingFactor
_velocity            _deltaSpinFactor
mBalls               mBall
mBallsPotted         mBallRunner
mBallProperties      mTableCollisionBounds
mBallBallCollisionEvent      mBallCushionCollisionEvent
ballBallCollisionEvent       mTable
mBallRunnerDeltaTimeAccumulator
mBallRunnerDistance           getNumBallsOnTable
```

No `Box2D`, no `PhysX`, no `restitution`, no `Rigidbody`. The friction model is
explicit and data-driven, which means the physics is **not** a hidden solver — it reads
its coefficients from memory, so it can be read, and reasoned about, rather than reverse
engineered.

## Why this matters for the goal

Predicting the ball's direction after a hit needs three things, and this finding says all
three are reachable:

1. **The integrate function** — `simulateShot:time:`. It is a named selector, so the
   method is identifiable even with the ObjC metadata stripped (measured: 920,694 code
   pointers in the writable segment, and zero pointing at any selector — the method lists
   are gone, the strings survived).
2. **The ball array** — `mBalls` / `mBall`.
3. **The physics constants** — `_friction`, `_velocityReduction*`, `_deltaSpinFactor`.

And the route to the code is now concrete. Decoding every `adrp`/`add` pair in the text
mapping and resolving it to the bytes it addresses works on this image — all 31 sites into
the selector's page resolve to real, readable strings:

```
site 0x773848c244 -> 'readOnlyDenyConsentFallback'
site 0x77384a109c -> 'CreatorModeEditorOverlay'
site 0x77384c7878 -> 'CCScene'
site 0x7738516054 -> 'sfx_victoryBoxes_box_youGotCard_'
site 0x77385165cc -> 'sfx_WinStreak_milestonePopUp'
site 0x77392e8538 -> 'point'
```

The technique is validated even though `simulateShot:time:` has no direct `adrp/add` — the
packer reached it arithmetically. Two sites land within 54 and 62 bytes of it (`CCScene`,
`VisualEnglishControl`), so a selector table walked by base+index is the likely shape.

## What is still open

- The IMP of `simulateShot:time:`. The ObjC method lists are stripped, and the string is
  not reached by a direct `adrp/add`. Needs either a widened search (base+index tables,
  or the `__objc_methnames` layout the packer left) or the watchpoint route: find `mBalls`,
  arm a data watchpoint on a position field, read the instruction pointer that stores to it.
- Whether a ball is ever struck in a way this harness can observe. Every measurement so
  far was taken with the game idle, and the engine heap is provably static when idle
  (1 changed word in 3,667,968 per second).