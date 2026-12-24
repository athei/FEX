// SPDX-License-Identifier: MIT

#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/MathUtils.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Config/Config.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include "InvalidationTracker.h"
#include <algorithm>
#include <ntstatus.h>
#include <windef.h>
#include <winternl.h>

namespace FEX::Windows {
InvalidationTracker::InvalidationTracker(FEXCore::Context::Context& CTX, const std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*>& Threads,
                                         bool GuestQueriesFixed)
  : CTX {CTX}
  , Threads {Threads}
  , GuestQueriesFixed {GuestQueriesFixed} {
  FEX_CONFIG_OPT(SMCChecks, SMCCHECKS);
  SMCDetectionDisabled = (SMCChecks == FEXCore::Config::CONFIG_SMC_NONE);

  MEMORY_BASIC_INFORMATION Info;
  uint64_t Address = 0;

  while (VirtualQuery(reinterpret_cast<LPCVOID>(Address), &Info, sizeof(Info))) {
    uint64_t BaseAddress = reinterpret_cast<uint64_t>(Info.BaseAddress);
    if (Info.State == MEM_COMMIT) {
      HandleMemoryProtectionNotification(BaseAddress, Info.RegionSize, Info.Protect);
    }

    Address = BaseAddress + Info.RegionSize;
  }
}

static bool ProtHasExec(ULONG Prot) {
  return (Prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

static bool ProtIsReadable(ULONG Prot) {
  return (Prot & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                  PAGE_EXECUTE_WRITECOPY)) != 0;
}

static bool ProtIsWritable(ULONG Prot) {
  return (Prot & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

bool InvalidationTracker::ProtIsEffectivelyExecutable(ULONG Prot) const {
  // A read of a guard page uses up the guard and raises its exception in the reader, so the decoder must never get there:
  // Wine would dispatch the exception from inside the compile. Code on a guard page compiles to a block that raises the
  // fault, which HandleFetchFault makes the guard's own exception.
  return !(Prot & PAGE_GUARD) && (ProtHasExec(Prot) || (DEPDisabled && ProtIsReadable(Prot)));
}

void InvalidationTracker::AddExecutableInterval(FEXCore::IntervalList<uint64_t>::Interval ProtInterval, ULONG Prot) {
  XIntervals.Insert(ProtInterval);
  // Prot may be the protection of a trap, so a read-only one takes nothing out of RWXIntervals here, see
  // HandleMemoryProtectionNotification
  if (ProtIsWritable(Prot)) {
    LogMan::Msg::DFmt("Add SMC interval: {:X} - {:X}", ProtInterval.Offset, ProtInterval.End);
    RWXIntervals.Insert(ProtInterval);
  }
  if (DEPDisabled) {
    if (ProtHasExec(Prot)) {
      DEPPromotedIntervals.Remove(ProtInterval);
    } else {
      DEPPromotedIntervals.Insert(ProtInterval);
    }
  }
}

void InvalidationTracker::HandleMemoryProtectionNotification(uint64_t Address, uint64_t Size, ULONG Prot, bool CodeLockHeld) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedSize = (Address - AlignedBase + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;

  const bool NeedsInvalidate = [&]() {
    std::unique_lock Lock(IntervalsLock);

    FEXCore::IntervalList<uint64_t>::Interval ProtInterval {AlignedBase, AlignedBase + AlignedSize};

    if (ProtIsEffectivelyExecutable(Prot)) {
      AddExecutableInterval(ProtInterval, Prot);
      // Only a protect or commit of this process passes CodeLockHeld here. It holds ThreadCreationMutex from before its
      // syscall, so no write fault made the range writable again since. A queued one of another process can come after
      // such a fault, so it leaves the range in RWXIntervals, apart from what HandleCrossProcessProtectNotification took
      // out before.
      if (!ProtIsWritable(Prot) && CodeLockHeld && GuestQueriesFixed) {
        // FixMemoryInfo gives this process's queries the guest's protection, so this is the guest's own RX
        RWXIntervals.Remove(ProtInterval);
        ForgetValidatedPages(ProtInterval);
        TrappedIntervals.Remove(ProtInterval);
        OtherProtectedIntervals.Remove(ProtInterval);
      } else if (!ProtIsWritable(Prot) && CodeLockHeld) {
        // Without FixMemoryInfo, VirtualQuery reports PAGE_EXECUTE_READ for a page FEX trapped, so the guest may be
        // restoring a protection it got there, which on Windows leaves the page writable. Only a page FEX never trapped
        // is made read-only for it.
        for (auto Begin = ProtInterval.Offset; Begin < ProtInterval.End;) {
          const auto Query = TrappedIntervals.Query(Begin);
          const auto End = Query.Size ? std::min<uint64_t>(ProtInterval.End, Begin + Query.Size) : ProtInterval.End;
          if (!Query.Enclosed) {
            RWXIntervals.Remove({Begin, End});
            ForgetValidatedPages({Begin, End});
          }
          Begin = End;
        }
      }
      return true;
    } else if (XIntervals.Intersect(ProtInterval)) {
      XIntervals.Remove(ProtInterval);
      RWXIntervals.Remove(ProtInterval);
      ForgetValidatedPages(ProtInterval);
      TrappedIntervals.Remove(ProtInterval);
      OtherProtectedIntervals.Remove(ProtInterval);
      if (DEPDisabled) {
        DEPPromotedIntervals.Remove(ProtInterval);
      }
      return true;
    }

    return false;
  }();

  if (NeedsInvalidate) {
    // IntervalsLock cannot be held during invalidation
    InvalidateIntervalInternal(AlignedBase, AlignedSize, CodeLockHeld);
  }
}

void InvalidationTracker::HandleCrossProcessProtectNotification(uint64_t Address, uint64_t Size, ULONG Prot) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
  const FEXCore::IntervalList<uint64_t>::Interval ProtInterval {AlignedBase, AlignedEnd};

  // Another process sees the trap's protection on a page FEX trapped, as its queries and the old protection of its
  // protects don't come through FixMemoryInfo. So a protect of it to read-only can give back the protection it saw after
  // it changed the page, as kernelbase's WriteProcessMemory does after making the page writable for its write, where on
  // Windows the page stays writable. Each other protect of it records the trapped pages it covers, and the protect to
  // read-only gives a recorded page back to RWXIntervals. Any other protect to read-only is the guest's read-only, as on
  // Windows, and takes the page out. A page that is writable by now keeps what it had, its record included: a write
  // fault may have untrapped it after the protect, before this runs, or a later protect of the other process made it
  // writable again, and then the page stays writable for this process, as without this. Left open: another process that
  // changes a page FEX trapped and later makes it read-only on purpose leaves it writable for this one, and so does an
  // own protect to RWX between that protect and a compile that traps the page again before the queued one runs, as the
  // order of the two is not defined. A write of this process to a recorded page that another process has given back
  // read-only, before this runs, is an access violation, where on Windows the page is writable.
  const bool ReadOnly = ProtIsEffectivelyExecutable(Prot) && !ProtIsWritable(Prot);
  fextl::vector<FEXCore::IntervalList<uint64_t>::Interval> Trapped;
  if (AlignedEnd > AlignedBase) {
    std::unique_lock Lock(IntervalsLock);

    if (!ReadOnly) {
      // The pages already recorded too: the notification takes them out of OtherProtectedIntervals for a protect that
      // isn't executable
      for (const auto* List : {&TrappedIntervals, &OtherProtectedIntervals}) {
        for (auto Begin = AlignedBase; Begin < AlignedEnd;) {
          const auto Query = List->Query(Begin);
          const auto End = Query.Size ? std::min<uint64_t>(AlignedEnd, Begin + Query.Size) : AlignedEnd;
          if (Query.Enclosed) {
            Trapped.push_back({Begin, End});
          }
          Begin = End;
        }
      }
    } else if (RWXIntervals.Intersect(ProtInterval) || OtherProtectedIntervals.Intersect(ProtInterval)) {
      // In the cross-process work, queries go to the syscall without FixMemoryInfo, see ProcessCrossProcessWork
      for (auto Begin = AlignedBase; Begin < AlignedEnd;) {
        MEMORY_BASIC_INFORMATION Info;
        if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Begin), MemoryBasicInformation, &Info, sizeof(Info), nullptr)) {
          break;
        }
        const auto RegionEnd = std::min<uint64_t>(AlignedEnd, reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize);
        if (!ProtIsWritable(Info.Protect)) {
          for (auto Page = Begin; Page < RegionEnd;) {
            const auto Query = OtherProtectedIntervals.Query(Page);
            const auto End = Query.Size ? std::min<uint64_t>(RegionEnd, Page + Query.Size) : RegionEnd;
            if (Query.Enclosed) {
              // Trapped again, with the trap's protection the protect gave back
              XIntervals.Insert({Page, End});
              RWXIntervals.Insert({Page, End});
              TrappedIntervals.Insert({Page, End});
              OtherProtectedIntervals.Remove({Page, End});
            } else {
              RWXIntervals.Remove({Page, End});
              ForgetValidatedPages({Page, End});
              TrappedIntervals.Remove({Page, End});
            }
            Page = End;
          }
        }
        Begin = RegionEnd;
      }
    }
  }

  HandleMemoryProtectionNotification(Address, Size, Prot);

  // After the notification, which takes a protect that isn't executable out of every list
  if (!Trapped.empty()) {
    std::unique_lock Lock(IntervalsLock);
    for (const auto& Interval : Trapped) {
      OtherProtectedIntervals.Insert(Interval);
    }
  }
}

void InvalidationTracker::HandleCrossProcessWorkLost() {
  // Any protect of the lost work may have been the change that a protect to read-only queued later gives back
  std::unique_lock Lock(IntervalsLock);
  OtherProtectedIntervals.Insert(TrappedIntervals);
}

bool InvalidationTracker::ProtectTakesCodeAway(uint64_t Address, uint64_t Size, ULONG Prot) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
  if (AlignedEnd <= AlignedBase) {
    return false;
  }

  std::shared_lock Lock(IntervalsLock);
  // Trapped pages are made writable again before the syscall, see UntrapForProtect
  if (RWXIntervals.Intersect({AlignedBase, AlignedEnd})) {
    return true;
  }
  if (ProtIsEffectivelyExecutable(Prot)) {
    return false;
  }
  if (XIntervals.Intersect({AlignedBase, AlignedEnd})) {
    return true;
  }

  // A page that isn't in the intervals can be there any moment: TrackExecutableMapping adds it in a compile, without
  // ThreadCreationMutex. So this asks for what such a compile would see, or would see once any access, of another thread
  // too, used up the guard of the page, which takes no notification.
  uint64_t Base = AlignedBase;
  while (Base < AlignedEnd) {
    MEMORY_BASIC_INFORMATION Info;
    if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Base), MemoryBasicInformation, &Info, sizeof(Info), nullptr)) {
      break;
    }
    if (Info.State == MEM_COMMIT && ProtIsEffectivelyExecutable(Info.Protect & ~PAGE_GUARD)) {
      return true;
    }
    Base = reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize;
  }
  return false;
}

void InvalidationTracker::UntrapForProtect(uint64_t Address, uint64_t Size) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
  if (AlignedEnd > AlignedBase) {
    ProtectRWXIntervalsInternal(AlignedBase, AlignedEnd - AlignedBase, true);
  }
}

bool InvalidationTracker::AllocTakesCodeAway(uint64_t Address, uint64_t Size, ULONG Type, ULONG Prot) {
  // A reservation can only succeed on free memory, and MEM_RESET(_UNDO) leaves the protection alone.
  return Address && (Type & MEM_COMMIT) && !(Type & (MEM_RESERVE | MEM_RESET | MEM_RESET_UNDO)) && ProtectTakesCodeAway(Address, Size, Prot);
}

bool InvalidationTracker::FreeTakesCodeAway(uint64_t Address, uint64_t Size) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
  if (!AlignedBase || (Size && AlignedEnd <= AlignedBase)) {
    return true;
  }

  if (Size && OverlapsExecutableInterval(AlignedBase, AlignedEnd - AlignedBase)) {
    return true;
  }

  // Without a size, a release or decommit covers the whole allocation from its base, which ends where the regions of
  // another allocation or free memory start. As for a protect, a page that is executable, or will be once its guard is
  // used up, can enter the intervals in a compile any moment, see ProtectTakesCodeAway. IntervalsLock isn't held across
  // the walk, so a compile that misses the intervals doesn't wait for it in QueryExecutableRange. A page that compile
  // adds is one the walk counts as executable. Apart from a guard being used up, only a protect, commit or DEP change
  // makes a page of an allocation executable, as no view can be mapped into one, and those of this process wait for
  // ThreadCreationMutex, which the caller holds. That also keeps DEPDisabled as it is.
  uint64_t Base = AlignedBase;
  void* AllocationBase {};
  while (!Size || Base < AlignedEnd) {
    MEMORY_BASIC_INFORMATION Info;
    if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Base), MemoryBasicInformation, &Info, sizeof(Info), nullptr)) {
      break;
    }
    if (!Size) {
      if (Base == AlignedBase) {
        AllocationBase = Info.AllocationBase;
      }
      if (Info.State == MEM_FREE || Info.AllocationBase != AllocationBase) {
        break;
      }
    }
    if (Info.State == MEM_COMMIT && ProtIsEffectivelyExecutable(Info.Protect & ~PAGE_GUARD)) {
      return true;
    }
    Base = reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize;
  }

  return !Size && Base > AlignedBase && OverlapsExecutableInterval(AlignedBase, Base - AlignedBase);
}

void InvalidationTracker::HandleProcessExecuteFlagsChange(ULONG Flags) {
  const bool DisableDEP = (Flags & MEM_EXECUTE_OPTION_ENABLE) != 0;

  std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
  std::unique_lock Lock(IntervalsLock);

  if (DisableDEP == DEPDisabled) {
    return;
  }

  DEPDisabled = DisableDEP;

  if (DisableDEP) {
    DEPPromotedIntervals.Clear();

    MEMORY_BASIC_INFORMATION Info;
    uint64_t Address = 0;

    while (VirtualQuery(reinterpret_cast<LPCVOID>(Address), &Info, sizeof(Info))) {
      uint64_t BaseAddress = reinterpret_cast<uint64_t>(Info.BaseAddress);
      if (Info.State == MEM_COMMIT && ProtIsEffectivelyExecutable(Info.Protect) && !ProtHasExec(Info.Protect)) {
        const auto AlignedBase = BaseAddress & FEXCore::Utils::FEX_PAGE_MASK;
        const auto AlignedSize = (BaseAddress - AlignedBase + Info.RegionSize + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
        FEXCore::IntervalList<uint64_t>::Interval ProtInterval {AlignedBase, AlignedBase + AlignedSize};

        XIntervals.Insert(ProtInterval);
        if (ProtIsWritable(Info.Protect)) {
          RWXIntervals.Insert(ProtInterval);
        }
        DEPPromotedIntervals.Insert(ProtInterval);
      }

      Address = BaseAddress + Info.RegionSize;
    }
  } else {
    for (const auto& Interval : DEPPromotedIntervals) {
      XIntervals.Remove(Interval);
      RWXIntervals.Remove(Interval);
      ForgetValidatedPages(Interval);
      TrappedIntervals.Remove(Interval);
      OtherProtectedIntervals.Remove(Interval);
    }
    DEPPromotedIntervals.Clear();
  }

  // Invalidate all cached code: previously-compiled blocks may contain NoExec stubs for addresses
  // that are now executable (or reference regions whose executability just changed).
  InvalidateIntervalInternalLocked(0, std::numeric_limits<uint64_t>::max());
}

void InvalidationTracker::HandleImageMap(std::string_view Name, uint64_t Address) {
  auto* Nt = RtlImageNtHeader(reinterpret_cast<HMODULE>(Address));
  auto* SectionsBegin = IMAGE_FIRST_SECTION(Nt);
  auto* SectionsEnd = SectionsBegin + Nt->FileHeader.NumberOfSections;
  uint64_t LastExecutableSectionEnd = 0;
  // For an image with at least page-sized section alignment, Wine protects each section up to its size rounded
  // to the section alignment, so code past VirtualSize in that last part runs too. SectionAlignment is at the
  // same offset for PE32 and PE32+.
  const uint64_t SectionAlignment = std::max<uint64_t>(Nt->OptionalHeader.SectionAlignment, FEXCore::Utils::FEX_PAGE_SIZE);

  for (auto* Section = SectionsBegin; Section != SectionsEnd; Section++) {
    if (Section->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
      std::unique_lock Lock(IntervalsLock);

      const uint64_t SectionSize = Section->Misc.VirtualSize ? Section->Misc.VirtualSize : Section->SizeOfRawData;
      uint64_t SectionBase = Address + Section->VirtualAddress;
      uint64_t SectionEnd = Address + FEXCore::AlignUp(Section->VirtualAddress + SectionSize, SectionAlignment);
      XIntervals.Insert({SectionBase, SectionEnd});
      LastExecutableSectionEnd = std::max(LastExecutableSectionEnd, SectionEnd);
      if (Section->Characteristics & IMAGE_SCN_MEM_WRITE) {
        LogMan::Msg::DFmt("Add image SMC interval: {:X} - {:X}", SectionBase, SectionEnd);
        RWXIntervals.Insert({SectionBase, SectionEnd});
      }
    }
  }

  FEX_CONFIG_OPT(MonoHacks, MONOHACKS);
  if (MonoHacks && (Name == "mono-2.0-bdwgc.dll" || Name == "mono.dll")) {
    FEX_CONFIG_OPT(MaxInst, MAXINST);
    FEX_CONFIG_OPT(Multiblock, MULTIBLOCK);
    if (Multiblock && MaxInst() >= 500) {
      // Require these settings to ensure we can safely hook all SMC sites in a single block
      CTX.MarkMonoDetected();
      MonoBackpatcherDetectionPending = true;
      MonoBase = Address;
      MonoEnd = LastExecutableSectionEnd;
    } else {
      LogMan::Msg::IFmt("Not applying mono hacks, Multiblock with MaxInst >= 500 required");
    }
  }
}

InvalidationTracker::InvalidateContainingSectionResult InvalidationTracker::InvalidateContainingSection(uint64_t Address, bool Free) {
  MEMORY_BASIC_INFORMATION Info;
  if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Address), MemoryBasicInformation, &Info, sizeof(Info), nullptr)) {
    return {Address, 0};
  }

  // Only a view of a section can be unmapped. For free memory (type 0) or a private allocation the unmap fails, and
  // the allocation, which may hold live code, must stay tracked.
  if (Info.Type != MEM_IMAGE && Info.Type != MEM_MAPPED) {
    return {Address, 0};
  }

  const auto SectionBase = reinterpret_cast<uint64_t>(Info.AllocationBase);
  auto SectionSize = reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize - SectionBase;

  while (!NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(SectionBase + SectionSize), MemoryBasicInformation, &Info,
                               sizeof(Info), nullptr) &&
         reinterpret_cast<uint64_t>(Info.AllocationBase) == SectionBase) {
    SectionSize += Info.RegionSize;
  }

  // Removed before invalidating, so no code compiled from the range outlives it
  if (Free) {
    std::unique_lock Lock(IntervalsLock);
    XIntervals.Remove({SectionBase, SectionBase + SectionSize});
    RWXIntervals.Remove({SectionBase, SectionBase + SectionSize});
    ForgetValidatedPages({SectionBase, SectionBase + SectionSize});
    TrappedIntervals.Remove({SectionBase, SectionBase + SectionSize});
    OtherProtectedIntervals.Remove({SectionBase, SectionBase + SectionSize});
    ForgetFetchFaultPages(SectionBase, SectionBase + SectionSize);
    ForgetSharedWritePages({SectionBase, SectionBase + SectionSize});
    UnmappingSection = {SectionBase, SectionBase + SectionSize};
  }

  InvalidateIntervalInternal(SectionBase, SectionSize);

  return {SectionBase, SectionSize};
}

void InvalidationTracker::FinishSectionUnmap() {
  const auto [Section, Missed] = [&] {
    std::unique_lock Lock(IntervalsLock);
    return std::pair {std::exchange(UnmappingSection, {}), std::exchange(UnmappingSectionMissed, false)};
  }();

  // What a compile made of the section while it was going away, see TrackExecutableMapping
  if (Missed) {
    InvalidateIntervalInternal(Section.first, Section.second - Section.first);
  }
}

void InvalidationTracker::InvalidateAlignedInterval(uint64_t Address, uint64_t Size, bool Free, bool CodeLockHeld) {
  if (!Address) {
    // Match the Windows behaviour when passed a NULL base address.
    Size = std::numeric_limits<uint64_t>::max();
  }

  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedSize = std::max(Size, (Address - AlignedBase + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK);

  // Removed before invalidating, so no code compiled from the range outlives it
  if (Free) {
    std::unique_lock Lock(IntervalsLock);
    // Code is only compiled from the intervals and is invalidated when it leaves them. A block that stopped at a page
    // outside of them raises a fetch fault, and TrackExecutableMapping put that page in FetchFaultPages, or the block goes
    // in FinishSectionUnmap. So a free outside of both has no block to invalidate.
    if (!XIntervals.Intersect({AlignedBase, AlignedBase + AlignedSize}) &&
        FetchFaultPages.lower_bound(AlignedBase) == FetchFaultPages.lower_bound(AlignedBase + AlignedSize)) {
      // A page another process took out of the intervals stays recorded, see HandleCrossProcessProtectNotification, and
      // a page a protect took out keeps its answer, see SharedWriteIntervals
      OtherProtectedIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
      ForgetSharedWritePages({AlignedBase, AlignedBase + AlignedSize});
      return;
    }
    XIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
    RWXIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
    ForgetValidatedPages({AlignedBase, AlignedBase + AlignedSize});
    TrappedIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
    OtherProtectedIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
    ForgetFetchFaultPages(AlignedBase, AlignedBase + AlignedSize);
    ForgetSharedWritePages({AlignedBase, AlignedBase + AlignedSize});
  }

  InvalidateIntervalInternal(AlignedBase, AlignedSize, CodeLockHeld);
}

void InvalidationTracker::HandleMemoryFreeNotification(uint64_t Address, uint64_t Size, bool CodeLockHeld) {
  // A release reports what it freed, but Wine reports no size for a decommit without one, which decommits the whole
  // allocation from its base. The allocation is still reserved, so its regions are walked to its end.
  if (Address && !Size) {
    MEMORY_BASIC_INFORMATION Info;
    uint64_t End = Address;
    while (!NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(End), MemoryBasicInformation, &Info, sizeof(Info), nullptr) &&
           Info.State != MEM_FREE && reinterpret_cast<uint64_t>(Info.AllocationBase) == Address) {
      End = reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize;
    }
    Size = End - Address;
  }

  InvalidateAlignedInterval(Address, Size, true, CodeLockHeld);
}

bool InvalidationTracker::OverlapsExecutableInterval(uint64_t Address, uint64_t Size) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;

  std::shared_lock Lock(IntervalsLock);
  return XIntervals.Intersect({AlignedBase, AlignedEnd});
}

void InvalidationTracker::ReprotectRWXIntervals(uint64_t Address, uint64_t Size) {
  ProtectRWXIntervalsInternal(Address, Size, false);
}

bool InvalidationTracker::HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPc, uint64_t FaultAddress,
                                                   FaultRetry* LastRetry) {
  const auto [NeedsInvalidate, UntrapProt, Generation] = [&](uint64_t Address) -> std::tuple<bool, ULONG, uint64_t> {
    std::shared_lock Lock(IntervalsLock);
    if (!RWXIntervals.Query(Address).Enclosed) {
      return {false, 0, RWXRemovalGeneration};
    }
    return {true, GetUntrapProt(Address), 0};
  }(FaultAddress);

  if (NeedsInvalidate) {
    // A page that can't be read isn't one FEX trapped, whatever the intervals say. The faulting thread may be a compile
    // holding the code invalidation mutex shared, so it must not go on to wait for it exclusively. A writable page is
    // fine: another thread racing on the same page may have untrapped it already.
    MEMORY_BASIC_INFORMATION Info;
    if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(FaultAddress), MemoryBasicInformation, &Info, sizeof(Info), nullptr) ||
        Info.State != MEM_COMMIT || !ProtIsReadable(Info.Protect) || (Info.Protect & PAGE_GUARD)) {
      return false;
    }

    // IntervalsLock cannot be held during invalidation
    {
      std::scoped_lock Lock(CTX.GetCodeInvalidationMutex());

      const auto Page = FaultAddress & FEXCore::Utils::FEX_PAGE_MASK;
      InvalidateIntervalInternalLocked(Page, FEXCore::Utils::FEX_PAGE_SIZE);

      // Invalidate, then unprotect the faulting page with the compilation lock held to ensure that any racing invalidations are not dropped.
      const auto Untrap = [FaultAddress](ULONG Prot) {
        ULONG TmpProt;
        void* TmpAddress = reinterpret_cast<void*>(FaultAddress);
        SIZE_T TmpSize = 1;
        return NT_SUCCESS(NtProtectVirtualMemory(NtCurrentProcess(), &TmpAddress, &TmpSize, Prot, &TmpProt));
      };
      // Wine refuses the writable protections on a copy-on-write view of a section. A write that can't go through
      // either way is the guest's access violation, not one to retry.
      if (!Untrap(UntrapProt) && !Untrap(UntrapProt == PAGE_READWRITE ? PAGE_WRITECOPY : PAGE_EXECUTE_WRITECOPY)) {
        return false;
      }

      // The page has no code now, and no compile runs until the mutex is released, see ValidatedIntervals
      std::unique_lock IntervalsGuard(IntervalsLock);
      if (RWXIntervals.Query(FaultAddress).Enclosed && CountWriteFault(FaultAddress)) {
        LogMan::Msg::DFmt("Checking code instead of trapping writes: {:X} - {:X}", Page, Page + FEXCore::Utils::FEX_PAGE_SIZE);
        ValidatedIntervals.Insert({Page, Page + FEXCore::Utils::FEX_PAGE_SIZE});
        WriteFaults.erase(Page);
      }
    }
    DetectMonoBackpatcherBlock(Thread, HostPc);
    return true;
  }

  // The store may have hit the trap of a page that another thread has since given a protection without execute, which
  // took the page out of the intervals. If the page is writable now, the store runs again. It does so once per page and
  // generation: a page is only trapped again in the intervals, so if no range left them since, the trap wasn't the cause.
  if (!Generation || !LastRetry) {
    return false;
  }
  const FaultRetry Retry {FaultAddress & FEXCore::Utils::FEX_PAGE_MASK, Generation};
  if (*LastRetry == Retry) {
    return false;
  }
  MEMORY_BASIC_INFORMATION Info;
  if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(FaultAddress), MemoryBasicInformation, &Info, sizeof(Info), nullptr) ||
      Info.State != MEM_COMMIT || !ProtIsWritable(Info.Protect) || (Info.Protect & PAGE_GUARD)) {
    return false;
  }
  *LastRetry = Retry;
  return true;
}

bool InvalidationTracker::BeginUntrackedWrite(uint64_t Address, uint64_t Size) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;

  // Held exclusively, so no code is compiled from the range, which would protect it again, before it is registered
  std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
  if (!ProtectRWXIntervalsInternal(AlignedBase, AlignedEnd - AlignedBase, true)) {
    return false;
  }

  std::unique_lock Lock(IntervalsLock);
  UntrackedWrites.emplace_back(AlignedBase, AlignedEnd);
  return true;
}

void InvalidationTracker::EndUntrackedWrite(uint64_t Address, uint64_t Size) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;

  std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
  {
    std::unique_lock Lock(IntervalsLock);
    const auto It = std::ranges::find(UntrackedWrites, std::pair {AlignedBase, AlignedEnd});
    if (It != UntrackedWrites.end()) {
      UntrackedWrites.erase(It);
    }
  }
  // Compiling it again protects the pages
  InvalidateIntervalInternalLocked(AlignedBase, AlignedEnd - AlignedBase);
}

bool InvalidationTracker::TrackExecutableMapping(uint64_t Address) {
  // The section is still mapped, up to its unmap syscall, but whatever is added for it now would outlive it
  if (Address >= UnmappingSection.first && Address < UnmappingSection.second) {
    UnmappingSectionMissed = true;
    return false;
  }

  MEMORY_BASIC_INFORMATION Info;
  if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Address), MemoryBasicInformation, &Info, sizeof(Info), nullptr)) {
    return false;
  }

  // The compile stops before the page, and a block that starts there raises a fetch fault. A new generation tells it
  // from the blocks of earlier compiles in HandleFetchFault, and keeps a free of the page from skipping the
  // invalidation, see InvalidateAlignedInterval.
  if (Info.State != MEM_COMMIT || !ProtIsEffectivelyExecutable(Info.Protect)) {
    FetchFaultPages[Address & FEXCore::Utils::FEX_PAGE_MASK] = ++FetchFaultGeneration;
    return false;
  }

  const auto Base = reinterpret_cast<uint64_t>(Info.BaseAddress);
  AddExecutableInterval({Base, Base + Info.RegionSize}, Info.Protect);
  // Before the trap below, which leaves out a view another mapping can write
  CheckSharedWrite(Address, Info);
  // A block on the page before a page of the range counts that page among its code pages, as the decoder adds the page of
  // the longest instruction it could find, and outside the intervals that trapped nothing. The lookup cache only traps a
  // page when it first holds code, so the range is trapped now.
  if (ProtIsWritable(Info.Protect)) {
    ProtectRWXIntervalsLocked(Base, Info.RegionSize, false);
  }
  return true;
}

void InvalidationTracker::CheckSharedWrite(uint64_t Address, const MEMORY_BASIC_INFORMATION& Info) {
  if (SharedWriteUnsupported || SharedWriteCheckedIntervals.Query(Address).Enclosed) {
    return;
  }

  const auto Base = reinterpret_cast<uint64_t>(Info.BaseAddress);
  const FEXCore::IntervalList<uint64_t>::Interval Region {Base, Base + Info.RegionSize};
  // Only a view of a section that isn't an image can be mapped twice. Without SMC detection nothing checks the code. Once
  // the process's writers flush, nothing is checked either, see WriterFlushes.
  if (Info.Type == MEM_MAPPED && !SMCDetectionDisabled && !WriterFlushes.load(std::memory_order_relaxed)) {
    ULONG Shared {};
    const auto Status =
      NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Address), MemoryWineSharedWrite, &Shared, sizeof(Shared), nullptr);
    if (Status == STATUS_INVALID_INFO_CLASS) {
      LogMan::Msg::IFmt("Wine can't tell views that another mapping can write, their code runs unchecked");
      SharedWriteUnsupported = true;
      return;
    }
    if (NT_SUCCESS(Status) && Shared) {
      LogMan::Msg::DFmt("Checking code of a view another mapping can write: {:X} - {:X}", Region.Offset, Region.End);
      SharedWriteIntervals.Insert(Region);
    }
  }
  SharedWriteCheckedIntervals.Insert(Region);
}

void InvalidationTracker::CheckSharedWrite(uint64_t Address) {
  if (SharedWriteUnsupported || SharedWriteCheckedIntervals.Query(Address).Enclosed) {
    return;
  }

  MEMORY_BASIC_INFORMATION Info;
  if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Address), MemoryBasicInformation, &Info, sizeof(Info), nullptr)) {
    // Not asked again for the page until it is freed
    const auto Page = Address & FEXCore::Utils::FEX_PAGE_MASK;
    SharedWriteCheckedIntervals.Insert({Page, Page + FEXCore::Utils::FEX_PAGE_SIZE});
    return;
  }
  CheckSharedWrite(Address, Info);
}

void InvalidationTracker::ForgetSharedWritePages(FEXCore::IntervalList<uint64_t>::Interval Range) {
  SharedWriteIntervals.Remove(Range);
  SharedWriteCheckedIntervals.Remove(Range);
}

void InvalidationTracker::HandleWriterFlush(uint64_t Address, uint64_t Size) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
  if (AlignedEnd <= AlignedBase || WriterFlushes.load(std::memory_order_relaxed)) {
    return;
  }

  // Whether the range touches a view another mapping can write. A flush of private memory or of an image tells nothing.
  // Pages a compile asked about are looked up; Wine is asked about the others, as a writer can flush before its code
  // first runs. The answer isn't recorded, and the flag is set below with the lock held exclusively, so the queries run
  // without the lock.
  const bool TouchesSharedWrite = [&] {
    {
      std::shared_lock Lock(IntervalsLock);
      if (SharedWriteUnsupported) {
        return false;
      }
      if (SharedWriteIntervals.Intersect({AlignedBase, AlignedEnd})) {
        return true;
      }
    }
    for (auto Begin = AlignedBase; Begin < AlignedEnd;) {
      {
        std::shared_lock Lock(IntervalsLock);
        if (const auto Known = SharedWriteCheckedIntervals.Query(Begin); Known.Enclosed) {
          Begin += Known.Size;
          continue;
        }
      }
      MEMORY_BASIC_INFORMATION Info;
      if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Begin), MemoryBasicInformation, &Info, sizeof(Info), nullptr)) {
        return false;
      }
      if (Info.Type == MEM_MAPPED) {
        ULONG Shared {};
        if (NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Begin), MemoryWineSharedWrite, &Shared,
                                            sizeof(Shared), nullptr)) &&
            Shared) {
          return true;
        }
      }
      Begin = reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize;
    }
    return false;
  }();
  if (!TouchesSharedWrite) {
    return;
  }

  // Once per process. Held exclusively, so no compile is making checked code meanwhile, and the checked code goes below.
  std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
  fextl::vector<FEXCore::IntervalList<uint64_t>::Interval> Checked;
  {
    std::unique_lock Lock(IntervalsLock);
    if (WriterFlushes.load(std::memory_order_relaxed)) {
      return;
    }
    // Once per process, and the only trace of the switch, so it is logged at info level
    LogMan::Msg::IFmt("A writer of a view another mapping can write flushes, no view is checked from now on");
    WriterFlushes.store(true, std::memory_order_relaxed);
    Checked.assign(SharedWriteIntervals.begin(), SharedWriteIntervals.end());
    SharedWriteIntervals.Clear();
  }

  // So the code compiles again without the checks
  for (const auto& Interval : Checked) {
    InvalidateIntervalInternalLocked(Interval.Offset, Interval.End - Interval.Offset);
  }
}

void InvalidationTracker::ForgetFetchFaultPages(uint64_t Begin, uint64_t End) {
  FetchFaultPages.erase(FetchFaultPages.lower_bound(Begin), FetchFaultPages.lower_bound(End));
}

void InvalidationTracker::ForgetValidatedPages(FEXCore::IntervalList<uint64_t>::Interval Range) {
  ++RWXRemovalGeneration;
  ValidatedIntervals.Remove(Range);
  WriteFaults.erase(WriteFaults.lower_bound(Range.Offset & FEXCore::Utils::FEX_PAGE_MASK), WriteFaults.lower_bound(Range.End));
}

// A page stops being trapped once writes to addresses of it that faulted before fault ValidateRepeats times within
// ValidateWindowMs, as data that shares its page with code does. Each fault costs about 30 us on an M5 Max: the
// exception, the untrap, the invalidation and the compile that traps the page again. So the page is left writable once
// its faults cost about 4 ms in a second. The checks of its code then cost little: a loop of 4000 instructions took
// 0.69 us on such a page and 0.67 us in a page that is never written. Faults at addresses that didn't fault before
// don't count: a guest JIT that appends code to a page that already runs code keeps it trapped, and that code
// unchecked.
static constexpr uint32_t ValidateRepeats = 128;
static constexpr uint64_t ValidateWindowMs = 1000;

bool InvalidationTracker::CountWriteFault(uint64_t Address) {
  auto& History = WriteFaults[Address & FEXCore::Utils::FEX_PAGE_MASK];
  const auto Slot = (Address & ~FEXCore::Utils::FEX_PAGE_MASK) / 8;
  if (!History.Slots.test(Slot)) {
    History.Slots.set(Slot);
    return false;
  }
  // Read with IntervalsLock held, so the counts of a page see the time go forward
  LARGE_INTEGER Now, Frequency;
  NtQueryPerformanceCounter(&Now, &Frequency);
  const uint64_t Ticks = Now.QuadPart;
  if (!History.Repeats || Ticks - History.WindowStart > ValidateWindowMs * Frequency.QuadPart / 1000) {
    History.WindowStart = Ticks;
    History.Repeats = 0;
  }
  return ++History.Repeats >= ValidateRepeats;
}

InvalidationTracker::FetchFault InvalidationTracker::HandleFetchFault(uint64_t Address, FaultRetry& LastRetry) {
  const auto Page = Address & FEXCore::Utils::FEX_PAGE_MASK;

  MEMORY_BASIC_INFORMATION Info;
  if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Page), MemoryBasicInformation, &Info, sizeof(Info), nullptr) ||
      Info.State != MEM_COMMIT) {
    LastRetry = {};
    return FetchFault::Raise;
  }

  // The block that raised the fault goes in the notifications below. It has this page among its code pages even when it
  // starts on the page before, as the decoder adds the page of the longest instruction it could find there.
  if (Info.Protect & PAGE_GUARD) {
    const ULONG Prot = Info.Protect & ~PAGE_GUARD;
    void* TmpAddress = reinterpret_cast<void*>(Page);
    SIZE_T TmpSize = FEXCore::Utils::FEX_PAGE_SIZE;
    ULONG TmpProt;
    if (!NT_SUCCESS(NtProtectVirtualMemory(NtCurrentProcess(), &TmpAddress, &TmpSize, Prot, &TmpProt))) {
      return FetchFault::Raise;
    }

    HandleMemoryProtectionNotification(Page, FEXCore::Utils::FEX_PAGE_SIZE, Prot);
    return FetchFault::GuardPage;
  }

  // A block compiled while its page wasn't executable raises the fault until something drops it, and a page can become
  // executable without a notification: nothing notifies when a guard goes to a data read or to another thread's fetch,
  // a view of a section that isn't an image is executable from its map syscall on, and an image mapped outside of the
  // loader isn't announced. So a fault on a page that is executable now runs the instruction again, after the
  // notification below has dropped the blocks of the page. The generation says which compile last stopped at the page,
  // see TrackExecutableMapping. The instruction runs again unless this is the fault the thread last ran again, at the
  // same generation. Then no compile stopped at the page since, so the fault is real, as with an instruction over the
  // length limit, and is raised. Only the last fault is kept, so faults that take turns in a thread each run again
  // before their raise. A raise for a page that isn't committed or executable forgets it, so the next fault that finds
  // its page executable runs again.
  const auto [Executable, Generation] = [&]() -> std::pair<bool, uint64_t> {
    std::shared_lock Lock(IntervalsLock);
    const auto It = FetchFaultPages.find(Page);
    return {ProtIsEffectivelyExecutable(Info.Protect), It != FetchFaultPages.end() ? It->second : 0};
  }();

  if (!Executable) {
    LastRetry = {};
    return FetchFault::Raise;
  }

  const FaultRetry Retry {Address, Generation};
  if (LastRetry == Retry) {
    return FetchFault::Raise;
  }

  LastRetry = Retry;
  HandleMemoryProtectionNotification(Page, FEXCore::Utils::FEX_PAGE_SIZE, Info.Protect);
  return FetchFault::Retry;
}

void InvalidationTracker::HandleCompileReadFault(uint64_t Address) {
  std::unique_lock Lock(IntervalsLock);
  FetchFaultPages[Address & FEXCore::Utils::FEX_PAGE_MASK] = ++FetchFaultGeneration;
}

FEXCore::HLE::ExecutableRangeInfo InvalidationTracker::QueryExecutableRange(uint64_t Address) {
  {
    std::shared_lock Lock(IntervalsLock);
    if (XIntervals.Query(Address).Enclosed && (SharedWriteUnsupported || SharedWriteCheckedIntervals.Query(Address).Enclosed)) {
      return QueryExecutableRangeLocked(Address);
    }
  }

  // Only memory whose protection a syscall set is known here: a view of a section that isn't an image, such as the code
  // of an assembly in a .NET single-file bundle, is executable from its map syscall on, without any notification. This
  // only runs in a compile, when the decoder gets to memory outside the intervals. An entry point that isn't executable
  // compiles to a block that raises the fault, which stays cached, while a branch target there is asked about again by
  // each compile that reaches it. The lock is held across the query, so a change of protection or a release that
  // notifies after its syscall can't be overwritten by what the query saw before it. ThreadCreationMutex can't be taken
  // for that. The locks go in the order ThreadCreationMutex, code invalidation mutex, IntervalsLock, and a compile holds
  // the code invalidation mutex here. OtherProtectedIntervals takes no lock of its own: it is used with IntervalsLock held
  // exclusively. A free, protect or commit that takes code away holds that mutex from before its
  // syscall on, see ProtectTakesCodeAway, so no compile gets here during one. An unmap doesn't, as UnmappingSection
  // already keeps what a compile finds here out of the intervals, see TrackExecutableMapping.
  // A view another mapping can write is asked about here too, see SharedWriteIntervals.
  std::unique_lock Lock(IntervalsLock);
  if (XIntervals.Query(Address).Enclosed) {
    CheckSharedWrite(Address);
  } else if (!TrackExecutableMapping(Address)) {
    return {};
  }
  return QueryExecutableRangeLocked(Address);
}

FEXCore::HLE::ExecutableRangeInfo InvalidationTracker::QueryExecutableRangeLocked(uint64_t Address) {
  const auto Range = QueryWriteTrackedRangeLocked(Address);
  auto Begin = Range.Base;
  auto End = Range.Base + Range.Size;
  const auto Clip = [&](const FEXCore::IntervalList<uint64_t>::Interval& Interval) {
    Begin = std::max(Begin, Interval.Offset);
    End = std::min(End, Interval.End);
  };

  // A compile asks about each page it decodes that isn't known yet, so the range ends where the known pages do
  const auto Checked = SharedWriteCheckedIntervals.Query(Address);
  if (Checked.Enclosed) {
    Clip(Checked.Interval);
  }

  const auto Shared = SharedWriteIntervals.Query(Address);
  if (Shared.Enclosed) {
    Clip(Shared.Interval);
    return {Begin, End - Begin, true, true};
  }
  // As for RWXIntervals, the range stops at the shared pages on both sides
  const auto Next = std::ranges::upper_bound(SharedWriteIntervals, Address, {}, &FEXCore::IntervalList<uint64_t>::Interval::End);
  if (Next != SharedWriteIntervals.begin()) {
    Begin = std::max(Begin, std::prev(Next)->End);
  }
  if (Shared.Size) {
    End = std::min(End, Address + Shared.Size);
  }
  return {Begin, End - Begin, Range.Writable, Range.ValidateCode};
}

FEXCore::HLE::ExecutableRangeInfo InvalidationTracker::QueryWriteTrackedRangeLocked(uint64_t Address) {
  const auto XResult = XIntervals.Query(Address);
  const auto RWXResult = RWXIntervals.Query(Address);
  if (RWXResult.Enclosed) {
    auto Begin = RWXResult.Interval.Offset;
    auto End = RWXResult.Interval.End;
    // A range is either validated or not throughout, so the validated pages cut the interval
    if (ValidatedIntervals.Intersect(RWXResult.Interval)) {
      const auto Validated = ValidatedIntervals.Query(Address);
      if (Validated.Enclosed) {
        Begin = std::max(Begin, Validated.Interval.Offset);
        End = std::min(End, Validated.Interval.End);
        return {Begin, End - Begin, true, true};
      }
      // Validated pages can come before Address too, so the range starts at its page
      Begin = std::max(Begin, Address & FEXCore::Utils::FEX_PAGE_MASK);
      if (Validated.Size) {
        End = std::min(End, Validated.Interval.Offset);
      }
    }
    return {Begin, End - Begin, true};
  }
  // The decoder takes the range's flags for each address in it that it decodes later, so the range stops at the RWX
  // intervals on both sides. Code on such a page would otherwise be compiled as not writable, and on a validated page
  // without its checks.
  auto Begin = XResult.Interval.Offset;
  const auto Next = std::ranges::upper_bound(RWXIntervals, Address, {}, &FEXCore::IntervalList<uint64_t>::Interval::End);
  if (Next != RWXIntervals.begin()) {
    Begin = std::max(Begin, std::prev(Next)->End);
  }
  if (RWXResult.Size && RWXResult.Size < XResult.Size) {
    return {Begin, RWXResult.Interval.Offset - Begin, false};
  }
  return {Begin, XResult.Interval.End - Begin, false};
}

void InvalidationTracker::DetectMonoBackpatcherBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPc) {
  if (!MonoBackpatcherDetectionPending) {
    return;
  }

  if (!CTX.IsAddressInCodeBuffer(Thread, HostPc)) {
    return;
  }

  uint64_t RIP = CTX.RestoreRIPFromHostPC(Thread, HostPc);
  if (!RIP || RIP < MonoBase || RIP >= MonoEnd) {
    return;
  }

  static constexpr uint8_t XChgOp = 0x87;
  if (*reinterpret_cast<uint8_t*>(RIP) != XChgOp && *reinterpret_cast<uint8_t*>(RIP + 1) != XChgOp) {
    return;
  }

  uint64_t BlockEntry = CTX.GetGuestBlockEntry(Thread);
  LogMan::Msg::DFmt("Detected mono backpatcher at: {:X}", BlockEntry);
  DisableSMCDetection();
  {
    std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
    CTX.MarkMonoBackpatcherBlock(BlockEntry);
  }
  InvalidateAlignedInterval(BlockEntry, FEXCore::Utils::FEX_PAGE_SIZE, false);
}

void InvalidationTracker::DisableSMCDetection() {
  std::unique_lock Lock(IntervalsLock);
  SMCDetectionDisabled = true;
  uint64_t Address = 0;

  // Reprotect all RWX intervals as writable
  FEXCore::IntervalList<uint64_t>::QueryResult Query;
  do {
    Query = RWXIntervals.Query(Address);
    if (Query.Enclosed) {
      void* TmpAddress = reinterpret_cast<void*>(Address);
      SIZE_T TmpSize = static_cast<SIZE_T>(Query.Size);
      ULONG TmpProt;
      NtProtectVirtualMemory(NtCurrentProcess(), &TmpAddress, &TmpSize, GetUntrapProt(Address), &TmpProt);
    }
    Address += Query.Size;
  } while (Query.Size);
}

bool InvalidationTracker::MayBeTrapped(uint64_t Address, uint64_t Size) {
  if (!AnyTrapped.load(std::memory_order_relaxed)) {
    return false;
  }
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
  std::shared_lock Lock(IntervalsLock);
  return RWXIntervals.Intersect({AlignedBase, AlignedEnd});
}

void InvalidationTracker::FixMemoryInfo(MEMORY_BASIC_INFORMATION& Info) {
  // Only these protections can be a trap, or that of a region a trapped page continues
  if (!AnyTrapped.load(std::memory_order_relaxed) || Info.State != MEM_COMMIT ||
      (Info.Protect != PAGE_EXECUTE_READ && Info.Protect != PAGE_EXECUTE_READWRITE && Info.Protect != PAGE_READONLY &&
       Info.Protect != PAGE_READWRITE)) {
    return;
  }

  std::shared_lock Lock(IntervalsLock);
  // The protection the guest gave a region Wine reported with Prot, and where the guest's region ends. A page in
  // RWXIntervals with the trap's protection is one FEX trapped, and pages the guest made read-only end at the next
  // page that may be one.
  const auto Visible = [this](uint64_t Base, uint64_t End, ULONG Prot) -> std::pair<ULONG, uint64_t> {
    if (Prot != GetTrapProt(Base)) {
      return {Prot, End};
    }
    const auto Query = RWXIntervals.Query(Base);
    if (Query.Enclosed) {
      return {GetUntrapProt(Base), std::min(End, Query.Interval.End)};
    }
    return {Prot, Query.Size ? std::min(End, Base + Query.Size) : End};
  };

  const auto Base = reinterpret_cast<uint64_t>(Info.BaseAddress);
  auto [Prot, End] = Visible(Base, Base + Info.RegionSize, Info.Protect);

  // Wine ends a region where a trap starts or ends, Windows where the protection changes, so a writable region is joined
  // with the next one of the same attributes. Wine merges pages with the same protection, so the next region is only
  // queried when it can continue this one: after a trapped region, where it is in RWXIntervals, and after another one,
  // where it is a page FEX trapped since it entered them. The query goes to the syscall: the ARM64EC wrapper enters the
  // syscall callback state before it calls this hook, also for a query FEX made outside of that state, and WOW64 calls the
  // native ntdll. FEX's own queries also come here on ARM64EC, see IntervalsLock.
  const auto MayContinue = [this](uint64_t Address, bool Trapped) {
    if (Trapped) {
      return RWXIntervals.Query(Address).Enclosed;
    }
    std::scoped_lock TrappedLock(TrappedIntervalsLock);
    return TrappedIntervals.Query(Address).Enclosed;
  };
  if (ProtIsWritable(Prot)) {
    bool Trapped = Prot != Info.Protect;
    MEMORY_BASIC_INFORMATION Next;
    while (MayContinue(End, Trapped) &&
           !NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(End), MemoryBasicInformation, &Next, sizeof(Next), nullptr) &&
           Next.State == MEM_COMMIT && Next.AllocationBase == Info.AllocationBase &&
           Next.AllocationProtect == Info.AllocationProtect && Next.Type == Info.Type) {
      const auto NextBase = reinterpret_cast<uint64_t>(Next.BaseAddress);
      const auto [NextProt, NextEnd] = Visible(NextBase, NextBase + Next.RegionSize, Next.Protect);
      if (NextProt != Prot) {
        break;
      }
      End = NextEnd;
      Trapped = NextProt != Next.Protect;
    }
  }

  Info.Protect = Prot;
  Info.RegionSize = End - Base;
}

ULONG InvalidationTracker::GetTrapProt(uint64_t Address) const {
  if (DEPDisabled && DEPPromotedIntervals.Query(Address).Enclosed) {
    return PAGE_READONLY;
  }
  return PAGE_EXECUTE_READ;
}

ULONG InvalidationTracker::GetUntrapProt(uint64_t Address) const {
  if (DEPDisabled && DEPPromotedIntervals.Query(Address).Enclosed) {
    return PAGE_READWRITE;
  }
  return PAGE_EXECUTE_READWRITE;
}

void InvalidationTracker::InvalidateIntervalInternal(uint64_t Address, uint64_t Size, bool CodeLockHeld) {
  if (CodeLockHeld) {
    InvalidateIntervalInternalLocked(Address, Size);
    return;
  }

  std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
  InvalidateIntervalInternalLocked(Address, Size);
}

void InvalidationTracker::InvalidateIntervalInternalLocked(uint64_t Address, uint64_t Size) {
  // NOTE: This assumes CodeInvalidationMutex is locked by the caller
  CTX.InvalidateCodeBuffersCodeRange(Address, Size);
  for (auto Thread : Threads) {
    CTX.InvalidateThreadCachedCodeRange(Thread.second, Address, Size);
  }
}

bool InvalidationTracker::ProtectRWXIntervalsInternal(uint64_t Address, uint64_t Size, bool ForWriteLocked) {
  std::shared_lock Lock(IntervalsLock);
  return ProtectRWXIntervalsLocked(Address, Size, ForWriteLocked);
}

bool InvalidationTracker::ProtectRWXIntervalsLocked(uint64_t Address, uint64_t Size, bool ForWriteLocked) {
  const auto End = Address + Size;

  if (SMCDetectionDisabled) {
    return false;
  }

  bool HitRWXInterval = false;
  do {
    const auto Query = RWXIntervals.Query(Address);
    if (Query.Enclosed) {
      if (!HitRWXInterval) {
        if (ForWriteLocked) {
          // If we are protecting as writable, then the entire range must be invalidated before any protections are
          // applied and the invalidation mutex must be locked throughout.
          // Do this lazily only when an RWX region is actually hit.
          // NOTE: This assumes CodeInvalidationMutex is locked by the caller
          InvalidateIntervalInternalLocked(Address, Size);
        }
        HitRWXInterval = true;
      }
      const auto Protect = [&](uint64_t ProtectBase, uint64_t ProtectEnd) {
        const auto ProtectWith = [&](ULONG Prot) {
          void* TmpAddress = reinterpret_cast<void*>(ProtectBase);
          SIZE_T TmpSize = static_cast<SIZE_T>(ProtectEnd - ProtectBase);
          ULONG TmpProt;
          return NT_SUCCESS(NtProtectVirtualMemory(NtCurrentProcess(), &TmpAddress, &TmpSize, Prot, &TmpProt));
        };
        if (!ForWriteLocked) {
          // A read into the page or another write of Wine's unix side takes no fault here, so Wine lets it through and
          // queues it as cross-process work. A Wine without the flag ignores it.
          ProtectWith(GetTrapProt(ProtectBase) | PAGE_WINE_TRAP_WRITES);
          return;
        }
        // Wine refuses the writable protections on a copy-on-write view of a section, see HandleRWXAccessViolation
        const auto UntrapProt = GetUntrapProt(ProtectBase);
        if (!ProtectWith(UntrapProt)) {
          ProtectWith(UntrapProt == PAGE_READWRITE ? PAGE_WRITECOPY : PAGE_EXECUTE_WRITECOPY);
        }
      };
      const auto ProtectPart = [&](uint64_t PartBase, uint64_t PartEnd) {
        if (!ForWriteLocked) {
          std::scoped_lock TrappedLock(TrappedIntervalsLock);
          TrappedIntervals.Insert({PartBase & FEXCore::Utils::FEX_PAGE_MASK, PartEnd});
          // Before the protect, whose syscall orders it before any query that sees the trap
          AnyTrapped.store(true, std::memory_order_relaxed);
        }
        if (ForWriteLocked || UntrackedWrites.empty()) {
          Protect(PartBase, PartEnd);
        } else {
          // Pages an untracked write is filling stay writable until it ends, see BeginUntrackedWrite
          for (auto Page = PartBase & FEXCore::Utils::FEX_PAGE_MASK; Page < PartEnd; Page += FEXCore::Utils::FEX_PAGE_SIZE) {
            if (std::ranges::none_of(UntrackedWrites, [Page](const auto& Write) { return Page >= Write.first && Page < Write.second; })) {
              Protect(std::max(Page, PartBase), std::min(Page + FEXCore::Utils::FEX_PAGE_SIZE, PartEnd));
            }
          }
        }
      };
      const auto ChunkEnd = std::min(End, Address + Query.Size);
      if (ForWriteLocked) {
        ProtectPart(Address, ChunkEnd);
      } else {
        // Validated pages stay writable, see ValidatedIntervals, and so do the pages of a view another mapping can write,
        // see SharedWriteIntervals
        for (auto PartBase = Address; PartBase < ChunkEnd;) {
          const auto Validated = ValidatedIntervals.Query(PartBase);
          const auto Shared = SharedWriteIntervals.Query(PartBase);
          auto PartEnd = Validated.Size ? std::min<uint64_t>(ChunkEnd, PartBase + Validated.Size) : ChunkEnd;
          PartEnd = Shared.Size ? std::min<uint64_t>(PartEnd, PartBase + Shared.Size) : PartEnd;
          if (!Validated.Enclosed && !Shared.Enclosed) {
            ProtectPart(PartBase, PartEnd);
          }
          PartBase = PartEnd;
        }
      }
    } else if (!Query.Size) {
      // No more regions past `Address` in the interval list
      break;
    }

    Address += Query.Size;
  } while (Address < End);

  return HitRWXInterval;
}

} // namespace FEX::Windows
