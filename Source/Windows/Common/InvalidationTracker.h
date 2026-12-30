// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/IntervalList.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/fextl/map.h>
#include <FEXCore/fextl/vector.h>
#include <atomic>
#include <bitset>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <string_view>
#include <utility>

namespace FEXCore::Core {
struct InternalThreadState;
}

namespace FEXCore::Context {
class Context;
}

struct _MEMORY_BASIC_INFORMATION;

namespace FEX::Windows {
/**
 * @brief Handles SMC and regular code invalidation
 */
class InvalidationTracker {
public:
  // GuestQueriesFixed is true when Wine passes every query this process makes of its own memory to FixMemoryInfo
  InvalidationTracker(FEXCore::Context::Context& CTX, const std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*>& Threads,
                      bool GuestQueriesFixed = false);
  // Wine reports the trap's protection for a page FEX trapped. Called with a successful MemoryBasicInformation query this
  // process made of its own memory, this makes it the protection the guest gave the page, and the region the one the
  // guest would see.
  void FixMemoryInfo(_MEMORY_BASIC_INFORMATION& Info);
  // Whether the range has RWX intervals once FEX trapped a page, so that a write into it from outside of the JIT needs
  // BeginUntrackedWrite. Takes no lock but IntervalsLock shared.
  bool MayBeTrapped(uint64_t Address, uint64_t Size);
  // CodeLockHeld is true when the caller holds the code invalidation mutex, see ProtectTakesCodeAway
  void HandleMemoryProtectionNotification(uint64_t Address, uint64_t Size, ULONG Prot, bool CodeLockHeld = false);
  // The same for a protect or commit that another process made and queued for this one, see ProcessCrossProcessWork
  void HandleCrossProcessProtectNotification(uint64_t Address, uint64_t Size, ULONG Prot);
  void HandleProcessExecuteFlagsChange(ULONG Flags);
  void HandleImageMap(std::string_view Name, uint64_t Address);
  struct InvalidateContainingSectionResult {
    uint64_t SectionStart;
    uint64_t SectionSize;
  };
  InvalidateContainingSectionResult InvalidateContainingSection(uint64_t Address, bool Free);
  // Called after the syscall of every unmap of this process, with ThreadCreationMutex held since the call of
  // InvalidateContainingSection before it. Ends the range that call kept out of the intervals, if it found a section.
  void FinishSectionUnmap();
  void InvalidateAlignedInterval(uint64_t Address, uint64_t Size, bool Free, bool CodeLockHeld = false);
  // Called when work that other processes queued for this one was lost. It can be any change of any page, so this drops all
  // code and what is known of the pages, which the next compile asks Wine about again. The pages the guest can still
  // write and execute stay in RWXIntervals, as Wine reports the trap's protection for one that is trapped. Called with
  // ThreadCreationMutex held, in a state where the hooks are not called for FEX's syscalls.
  void HandleLostWork();
  // Called after a successful free syscall, with the range it reported
  void HandleMemoryFreeNotification(uint64_t Address, uint64_t Size, bool CodeLockHeld);

  // Called with ThreadCreationMutex held. Wine still checks the actual pages before changing protection.
  bool CanTryDataProtect(uint64_t Begin, uint64_t End) {
    std::shared_lock Lock(IntervalsLock);
    return !DEPDisabled && !RWXIntervals.Intersect({Begin, End}) && !XIntervals.Intersect({Begin, End});
  }

  // Whether a syscall giving the range the protection Prot takes code away, in which case the caller must hold the code
  // invalidation mutex from before the syscall until its intervals are updated after it. A compile reading a page that
  // goes away faults with that mutex held shared, in the middle of the decoder, and the intervals can't protect it: they
  // say what was executable when the compile asked. A compile running after the syscall but before the intervals are
  // updated would also protect a page that just became writable, see ProtectRWXIntervalsInternal. Called with
  // ThreadCreationMutex held, before the syscall, so with the arguments the syscall got, not the range it will use.
  // Also true where the range has RWX intervals, for UntrapForProtect.
  bool ProtectTakesCodeAway(uint64_t Address, uint64_t Size, ULONG Prot);
  // Called after ProtectTakesCodeAway or AllocTakesCodeAway returned true, with the code invalidation mutex held. Makes
  // the pages FEX trapped in the range writable again, so the syscall reports the guest's protection as the old one.
  void UntrapForProtect(uint64_t Address, uint64_t Size);
  // The same for an allocation syscall: a commit over existing memory sets the protection like a protect does
  bool AllocTakesCodeAway(uint64_t Address, uint64_t Size, ULONG Type, ULONG Prot);
  // The same for a free syscall, which takes code away where the range, or the allocation for a size of 0, is in the
  // intervals or has a committed page that is executable, or will be once its guard is used up. Otherwise a compile only
  // reads the range once a protect or commit has made it executable, and those of this process wait for
  // ThreadCreationMutex, which stays held across the syscall. Those of another process don't, as for a protect.
  bool FreeTakesCodeAway(uint64_t Address, uint64_t Size);

  // Code is only compiled from executable intervals and is invalidated when its interval stops being executable, so a
  // write to memory this returns false for can't affect any code.
  bool OverlapsExecutableInterval(uint64_t Address, uint64_t Size);
  void ReprotectRWXIntervals(uint64_t Address, uint64_t Size);
  // The fault a thread last ran again, see HandleFetchFault and HandleRWXAccessViolation
  struct FaultRetry {
    uint64_t Address {};
    uint64_t Generation {};
    bool operator==(const FaultRetry&) const = default;
  };
  // Makes a page FEX trapped writable again after a write fault. A page whose writes keep faulting, see CountWriteFault,
  // isn't trapped again: code compiled from it checks its instructions instead. Returns whether the store runs again. That
  // is also the case where another thread made the page writable, and no longer executable, between the store and here.
  // That takes a query of the page, which only a write needs. LastRetry is per thread, null before the thread has one.
  // Called with ThreadCreationMutex held.
  bool HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, uint64_t FaultAddress, bool IsWrite,
                                FaultRetry* LastRetry);

  // Invalidates code in the input interval and unprotects any RWX intervals in it, which code compiled from it then
  // leaves writable until EndUntrackedWrite. If false is returned there was nothing to unprotect and no write to end.
  bool BeginUntrackedWrite(uint64_t Address, uint64_t Size);
  // Invalidates code compiled from the interval during the write, which left its pages writable.
  void EndUntrackedWrite(uint64_t Address, uint64_t Size);

  FEXCore::HLE::ExecutableRangeInfo QueryExecutableRange(uint64_t Address);

  // What to do about the execute fault of a block that couldn't decode an instruction:
  enum class FetchFault {
    Raise,     // Raise it as it is
    GuardPage, // Raise the guard page's exception instead
    Retry,     // Run the instruction again
  };
  // Address is the first byte the instruction couldn't fetch. A guard page there has its guard used up, as the fault would
  // have on hardware. On a page that is executable now the instruction runs again, unless the thread last ran the same
  // fault again and no compile stopped at the page since. LastRetry is per thread. Called with ThreadCreationMutex held,
  // in a state where the hooks are not called for FEX's syscalls.
  FetchFault HandleFetchFault(uint64_t Address, FaultRetry& LastRetry);
  // A compile's read of guest code faulted at Address, which ends the block there with a fetch fault, see
  // HandleFaultSafeCopyFault. Takes a new generation for the page, as a compile that stops at a page in
  // TrackExecutableMapping does. Called in the compile, which holds the code invalidation mutex shared.
  void HandleCompileReadFault(uint64_t Address);
  // This process's own FlushInstructionCache of a range, not one Wine makes for a write of its own: when the range
  // touches a view another mapping can write, the process's writers flush, so no view of it is checked from now on, see
  // WriterFlushes. Code already compiled with checks is dropped once. Called with ThreadCreationMutex held, in a state
  // where the hooks are not called for FEX's syscalls, before the flush's own invalidation.
  void HandleWriterFlush(uint64_t Address, uint64_t Size);

private:
  // NOTE: These assume IntervalsLock is held: for writing, by the first two and by CheckSharedWrite and
  // ForgetSharedWritePages.
  void AddExecutableInterval(FEXCore::IntervalList<uint64_t>::Interval ProtInterval, ULONG Prot);
  bool TrackExecutableMapping(uint64_t Address);
  // Asks Wine whether another mapping can write the region Info describes, which holds Address, unless that is known, see
  // SharedWriteIntervals. The second form queries the region first.
  void CheckSharedWrite(uint64_t Address, const _MEMORY_BASIC_INFORMATION& Info);
  void CheckSharedWrite(uint64_t Address);
  void ForgetSharedWritePages(FEXCore::IntervalList<uint64_t>::Interval Range);
  FEXCore::HLE::ExecutableRangeInfo QueryExecutableRangeLocked(uint64_t Address);
  // The range by RWXIntervals and ValidatedIntervals alone
  FEXCore::HLE::ExecutableRangeInfo QueryWriteTrackedRangeLocked(uint64_t Address);
  bool ProtIsEffectivelyExecutable(ULONG Prot) const;
  void ForgetFetchFaultPages(uint64_t Begin, uint64_t End);
  // Called wherever a range leaves RWXIntervals, as ValidatedIntervals and WriteFaults only hold pages of it
  void ForgetValidatedPages(FEXCore::IntervalList<uint64_t>::Interval Range);
  // Records a write fault at Address and returns whether its page now goes into ValidatedIntervals. Called with
  // IntervalsLock held.
  bool CountWriteFault(uint64_t Address);

  void DetectMonoBackpatcherBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC);
  void DisableSMCDetection();
  void InvalidateIntervalInternal(uint64_t Address, uint64_t Size, bool CodeLockHeld = false);
  // NOTE: This assumed CodeInvalidationMutex is locked by the caller
  void InvalidateIntervalInternalLocked(uint64_t Address, uint64_t Size);

  // NOTE: If ForWriteLocked is true then this assumes CodeInvalidationMutex is locked by the caller,
  // and any code in the range will be invalidated before protection as RWX, otherwise protects as RX if false.
  bool ProtectRWXIntervalsInternal(uint64_t Address, uint64_t Size, bool ForWriteLocked);
  // The same with IntervalsLock held
  bool ProtectRWXIntervalsLocked(uint64_t Address, uint64_t Size, bool ForWriteLocked);

  // Returns the correct protection for trapping (removing write) or untrapping (restoring write) an RWX interval.
  // For DEP-promoted regions (originally non-exec), uses PAGE_READONLY/PAGE_READWRITE instead of PAGE_EXECUTE_READ/PAGE_EXECUTE_READWRITE.
  // NOTE: Must be called with IntervalsLock held.
  ULONG GetTrapProt(uint64_t Address) const;
  ULONG GetUntrapProt(uint64_t Address) const;

  FEXCore::IntervalList<uint64_t> XIntervals;
  FEXCore::IntervalList<uint64_t> RWXIntervals;
  // Changes whenever a range leaves RWXIntervals, 0 while none did, protected by IntervalsLock, see
  // HandleRWXAccessViolation
  uint64_t RWXRemovalGeneration {};
  // On ARM64EC, an NtQueryVirtualMemory outside of the syscall callback state goes through Wine's wrapper to
  // FixMemoryInfo, which takes this lock shared. So FEX makes every query with this lock held in that state.
  std::shared_mutex IntervalsLock;
  FEXCore::Context::Context& CTX;
  const std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*>& Threads;
  bool SMCDetectionDisabled {false};                    // Protected by IntervalsLock
  bool DEPDisabled {false};                             // Protected by IntervalsLock
  FEXCore::IntervalList<uint64_t> DEPPromotedIntervals; // Protected by IntervalsLock
  // Page aligned [begin, end) of each untracked write in progress, protected by IntervalsLock
  fextl::vector<std::pair<uint64_t, uint64_t>> UntrackedWrites;
  // The parts of RWXIntervals FEX trapped since they entered it, see HandleMemoryProtectionNotification. Changed with
  // IntervalsLock held exclusively, or held shared and TrappedIntervalsLock held, and read with IntervalsLock held
  // exclusively, or held shared and TrappedIntervalsLock held.
  FEXCore::IntervalList<uint64_t> TrappedIntervals;
  std::mutex TrappedIntervalsLock;
  // Set once FEX trapped a page, so FixMemoryInfo has nothing to do before
  std::atomic<bool> AnyTrapped {false};
  const bool GuestQueriesFixed;
  // [begin, end) of the section between its InvalidateContainingSection and FinishSectionUnmap, and whether a compile
  // asked about it meanwhile, protected by IntervalsLock
  std::pair<uint64_t, uint64_t> UnmappingSection {};
  bool UnmappingSectionMissed {false};
  // The pages a compile found not executable, which its block raises a fetch fault for: not committed, not executable or
  // a guard page. Each has a number that the last such compile took from FetchFaultGeneration. Protected by
  // IntervalsLock, see TrackExecutableMapping and HandleFetchFault.
  fextl::map<uint64_t, uint64_t> FetchFaultPages;
  uint64_t FetchFaultGeneration {};

  // The pages of RWXIntervals that FEX leaves writable for good, as their writes kept faulting. Every block compiled
  // from them checks its instructions before it runs them (ValidateCode), so a write needs no fault. A page goes in with
  // the code invalidation mutex held exclusively, after its code was invalidated, so no block that skips the checks is
  // left or being compiled. It leaves with RWXIntervals, before its code is invalidated, so the blocks that check
  // themselves go too. Protected by IntervalsLock.
  FEXCore::IntervalList<uint64_t> ValidatedIntervals;
  // The write faults of each page of RWXIntervals that took one, see CountWriteFault. Protected by IntervalsLock.
  struct WriteFaultHistory {
    // The 8-byte slots of the page that took a write fault
    std::bitset<FEXCore::Utils::FEX_PAGE_SIZE / 8> Slots;
    // When the current window of repeated faults started, in performance counter ticks, and how many it has
    uint64_t WindowStart {};
    uint32_t Repeats {};
  };
  fextl::map<uint64_t, WriteFaultHistory> WriteFaults;

  // The pages of views that another mapping can write, in this process or another, as a JIT that maps its code twice
  // writes its code: Wine answers MemoryWineSharedWrite for a view. Such a write takes no fault on the view FEX compiled
  // from, so these pages are never trapped, and every block compiled from them checks its instructions before it runs
  // them (ValidateCode), as on ValidatedIntervals, until the process's writer flushes, see WriterFlushes.
  // SharedWriteCheckedIntervals holds the pages whose answer is known: a compile asks before it decodes a page outside of
  // them. Both are about the memory, not its protection, so only a free or unmap takes pages out. Protected by
  // IntervalsLock.
  FEXCore::IntervalList<uint64_t> SharedWriteIntervals;
  FEXCore::IntervalList<uint64_t> SharedWriteCheckedIntervals;
  // Set once this process flushed the instruction cache on a view of SharedWriteIntervals' kind, see HandleWriterFlush:
  // its writers flush, so no view of the process is checked from then on. SharedWriteIntervals is emptied and no page
  // enters it again. A JIT keeps all its executable memory, stubs that it never flushes included, in views of one
  // section, which a per-view mark would leave checked. A writer in the same process that never flushes runs the old
  // code, as before views were checked. Written with IntervalsLock held exclusively, read without it in the fast path
  // of HandleWriterFlush.
  std::atomic<bool> WriterFlushes {false};
  // Set when Wine doesn't know MemoryWineSharedWrite, which it then isn't asked again. Protected by IntervalsLock.
  bool SharedWriteUnsupported {};

  bool MonoBackpatcherDetectionPending {false};
  uint64_t MonoBase {0};
  uint64_t MonoEnd {0};
};
} // namespace FEX::Windows
