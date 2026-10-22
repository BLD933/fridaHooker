"""tid_scan over the game: it WORKS, and 19 of 307 threads hit libc `free`.

    ALL tids: 19 fired   top (31944, 139618)     <- MCRenderer, the render thread

Every previous sweep of this game reported zero. Every one of them was wrong, and the
ladder in probes/step1_ladder.py shows why in one line:

    busiest tid=1003 -> traps=0 shown=0 head=0 tail=0 lost=0 lapped=0

The busiest-thread detection returned 1003, not 31944, so every probe that used it aimed
at a thread that does not do the work. The same script's ladder, using the full tid list,
finds 139,618 hits on 31944.

The bug is in how "busiest" was computed. /data/local/tmp/hooks_sampler.sh reads utime and
stime as fields 12 and 13 of /proc/<tid>/stat AFTER the comm:

    rest=${st##*") "}
    u=$(echo "$rest" | cut -d' ' -f12)
    s=$(echo "$rest" | cut -d' ' -f13)

The post-comm layout is: state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt
cmajflt utime stime -- so utime is field 14 and stime is field 15, not 12 and 13. Fields 12
and 13 are majflt and cmajflt, which are PAGE FAULT counts. The sampler has therefore been
ranking threads by major page faults, which is a completely unrelated quantity, and it
happened to name a thread that does nothing.

engine_threads.sh got this RIGHT earlier -- it printed tid=31944 MCRenderer with
+3417 ticks/4s -- because it computed the delta on the host with awk over all three fields
rather than reusing this sampler's indices.

So: this file is the one that should be deleted rather than fixed, because two working
implementations of the same thing exist and this is the broken third. The lesson is the
ninth instance of the session's one shape -- a number that is plausible, produced by a
parse that was never checked, feeding a probe that then reports honestly that the wrong
thread did nothing.

WHAT ACTUALLY WORKS, and is now verified end to end:

  - tidscan (hooker/watch.py -> Device.tid_scan / threads_reaching) across the full tid
    list. No per-thread contention: arm64 grants 6 execute breakpoints PER THREAD, so 307
    arms at one address cost 307 comparators and none of them compete.
  - The game thread is MCRenderer, discovered by CPU delta, tid 31944, changing per launch.
  - rdwatch on a single tid, once that tid is known.

WHAT DID NOT WORK, and why it is worth keeping written down:

  - /proc/<tid>/syscall for pc: reports pc only inside a syscall. A game thread is never
    there, so every sample reads "running" and the conclusion drawn from it was about the
    sampling method.
  - Assuming one-hot address+thread is enough: the address must be hot AND the thread must
    be the one executing it, and a wrong thread produces exactly the same zero as a wrong
    address.
