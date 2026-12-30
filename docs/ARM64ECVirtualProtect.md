# RFC for ARM64EC data page protection

Should FEX let Wine check and change protection in one syscall when FEX
has no executable code to invalidate? This proposal accompanies
[athei/wine#7](https://github.com/athei/wine/pull/7). It describes a local
experiment. No callback is available in stock FEX.

## Motivation

Changing a 16 KiB private range containing alternating read-only and
read-write pages currently involves four region queries followed by a
protection change. A separate range query reduces this to two calls but
still requires a second transition for a single page. The proposed path
keeps the emulator's decision about translated code in FEX and lets Wine
check the actual pages under the same lock that protects the change.

## Proposed contract

Wine considers only page-aligned requests of 4 KiB through 1 MiB using
the current-process pseudo-handle and targeting read-only or read-write
protection. If the optional export is absent, Wine uses the existing
notification pair.

1. Wine calls the proposed `__wine_begin_data_protect` with the base
   address and byte count. FEX declines if thread or tracker state is
   missing or the thread is handling cross-process work.
2. With `ThreadCreationMutex` held, FEX checks DEP and the tracked
   executable and writable-executable intervals under a shared
   `IntervalsLock`. Disabled DEP or any overlap means decline. A decline
   releases both locks and Wine uses the ordinary path.
3. Acceptance releases the interval lock but keeps the thread creation
   lock held. Wine checks for a committed private range with no executable
   or trapped pages and applies the change under `virtual_mutex`.
4. Each acceptance requires exactly one same-thread post notification
   through `NotifyMemoryProtect`, including on failure. As in
   `NotifyAroundSyscall`, only success updates the tracker. The post
   releases the thread creation lock. Wine must finish this pair before
   starting ordinary notifications on retry or unsupported Unix versions.

A retry must leave protection unchanged. The ordinary path retains
responsibility for code invalidation and lifting write traps.

## Evidence

Eight alternating pairs on an Apple M4 Pro running macOS 27.3.1 used
Mach9 0.9.2 dev, Wine `1b34341` in both configurations and FEX
`76c130ef883` with or without a local adapter. No QPC or exception changes.
Median x64 times were lower in all three workloads, with eight wins each.

| Workload | Stock FEX | Local adapter | Change |
| --- | ---: | ---: | ---: |
| 4 KiB RO/RW toggle | 5,258 ns | 2,905 ns | −44.7% |
| 16 KiB across four regions | 11,645 ns | 3,045 ns | −73.9% |
| Mach9 engine syscalls | 115.97 ms | 99.85 ms | −13.9% |

The [Wine RFC](https://github.com/athei/wine/pull/7) includes ranges,
methodology and the separate-query comparison. The adapter was local
to the experiment. These measurements do not establish game performance.

Stock FEX, the adapter, and the adapter with the old Unix ntdll each
passed three four-thread runs of 16,000 protection changes plus checks
for guarded pages, unaligned ranges, mapped views and decommit/recommit.
The old Unix build retried through the ordinary path.

## Review before implementation

- Is the interval snapshot sufficient after releasing `IntervalsLock`?
  Check simultaneous translation, execution, remote protection changes
  and trap installation against the existing invalidation protocol.
- Can a suspension, exception or thread exit interrupt an accepted pair
  and strand the lock? Review lock ordering and exercise these cases
  before enabling the callback.
- Is the existing post notification appropriate for a speculative begin?
  Prefer reuse if pairing can be guaranteed. Otherwise keep ordinary
  notifications until a safer protocol is available.
