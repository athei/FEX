// SPDX-License-Identifier: MIT
#include <algorithm>
#include <array>
#include <atomic>
#include <windef.h>
#include <winternl.h>
#include <winnt.h>
#include "../Reservations.h"

#ifdef _M_ARM64EC
extern "C" NTSTATUS NtQueryVirtualMemoryNative(HANDLE, LPCVOID, MEMORY_INFORMATION_CLASS, PVOID, SIZE_T, SIZE_T*);

namespace FEX::Windows::Reservations {
namespace {
  using Entry = uint64_t;

  // A hash table without locks, as programs query memory often and the allocator adds entries under its own locks. An
  // entry is in one of the MaxProbe slots from its hash on, so a lookup reads three cache lines at most. A
  // reservation that finds no free slot there stays visible to the program.
  // An entry is one word: the base in units of 64KB, the Released flag and the size in pages. The entry of a released
  // reservation keeps its slot until another one needs it, see Hide.
  constexpr size_t SlotBits = 14;
  constexpr size_t MaxProbe = 16;
  constexpr unsigned GranularityShift = 16;
  constexpr unsigned PageShift = 12;
  constexpr unsigned BaseShift = 33;
  constexpr Entry Released = 1ULL << 32;
  constinit std::array<std::atomic<Entry>, (1U << SlotBits) + MaxProbe> Slots {};

  // The sizes of the allocations being announced. Threads that announce at once each take a free slot, so none clears or
  // replaces the size of another one. With all slots taken the next allocation goes unannounced, and a query can see it
  // before its entry is there.
  constinit std::array<std::atomic<uint64_t>, 8> Announced {};

  uint64_t BaseOf(Entry Entry) {
    return (Entry >> BaseShift) << GranularityShift;
  }

  uint64_t SizeOf(Entry Entry) {
    return (Entry & (Released - 1)) << PageShift;
  }

  std::atomic<Entry>* FirstSlot(uint64_t Base) {
    return &Slots[((Base >> GranularityShift) * 0x9E37'79B9'7F4A'7C15ULL) >> (64 - SlotBits)];
  }

  // The entry at Base, a released one only if there is no other, zero if there is none. One pass for both, as an entry can
  // change between two passes
  Entry Find(const void* Base) {
    const auto Address = reinterpret_cast<uint64_t>(Base);
    if (!Address) {
      return 0;
    }
    Entry Found = 0;
    const auto* First = FirstSlot(Address);
    for (const auto* Slot = First; Slot != First + MaxProbe; Slot++) {
      const Entry Current = Slot->load(std::memory_order_relaxed);
      if (!Current) {
        // A used slot never becomes empty again and Add takes the first it can, so the entry is not behind this one
        break;
      }
      if (BaseOf(Current) == Address) {
        Found = Current;
        if (!(Found & Released)) {
          break;
        }
      }
    }
    return Found;
  }

  // Whether Entry is a live reservation the queried address is in
  bool Covers(Entry Entry, const MEMORY_BASIC_INFORMATION& Info) {
    return Entry && !(Entry & Released) && reinterpret_cast<uint64_t>(Info.BaseAddress) < BaseOf(Entry) + SizeOf(Entry);
  }

  // Whether the region is the end of an allocation of an announced size, from any address in it.
  // Call this after the query and before Find: once a slot is free again, the entry is there
  bool IsAnnounced(const MEMORY_BASIC_INFORMATION& Info) {
    if (Info.State != MEM_COMMIT || Info.Protect != PAGE_EXECUTE_READWRITE) {
      return false;
    }
    const uint64_t Size = reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize - reinterpret_cast<uint64_t>(Info.AllocationBase);
    return std::ranges::any_of(Announced, [&](const auto& Slot) { return Slot.load(std::memory_order_acquire) == Size; });
  }
} // namespace

void Add(const void* Base, size_t Size) {
  const auto Address = reinterpret_cast<uint64_t>(Base);
  const Entry New = ((Address >> GranularityShift) << BaseShift) | (Size >> PageShift);
  auto* First = FirstSlot(Address);
  for (auto* Slot = First; Slot != First + MaxProbe; Slot++) {
    Entry Old = Slot->load(std::memory_order_relaxed);
    if ((!Old || (Old & Released)) && Slot->compare_exchange_strong(Old, New, std::memory_order_relaxed)) {
      return;
    }
  }
}

ScopedAnnouncement::ScopedAnnouncement(size_t Size) {
  const uint64_t RegionSize = (Size + (1U << PageShift) - 1) >> PageShift << PageShift;
  for (auto& Candidate : Announced) {
    uint64_t Free = 0;
    if (Candidate.compare_exchange_strong(Free, RegionSize, std::memory_order_acq_rel)) {
      Slot = &Candidate;
      return;
    }
  }
}

ScopedAnnouncement::~ScopedAnnouncement() {
  if (Slot) {
    Slot->store(0, std::memory_order_release);
  }
}

void Remove(const void* Base) {
  const Entry Own = Find(Base);
  if (!Own || (Own & Released)) {
    return;
  }
  auto* First = FirstSlot(BaseOf(Own));
  for (auto* Slot = First; Slot != First + MaxProbe; Slot++) {
    Entry Current = Own;
    if (Slot->compare_exchange_strong(Current, Own | Released, std::memory_order_relaxed)) {
      return;
    }
  }
}

void Hide(MEMORY_BASIC_INFORMATION& Info) {
  if (Info.Type != MEM_PRIVATE) {
    return;
  }
  bool Pending = IsAnnounced(Info);
  Entry Own = Find(Info.AllocationBase);
  if (Own && !Covers(Own, Info)) {
    // Either the program has memory there now, or FEX released its own after the query, maybe for a smaller reservation at
    // the same base: a new query tells. Two cases are left where the program sees the old memory as committed: another
    // reservation took the released slot before Find, or FEX released this base once more after the new query.
    MEMORY_BASIC_INFORMATION Now;
    if (NtQueryVirtualMemoryNative(NtCurrentProcess(), Info.BaseAddress, MemoryBasicInformation, &Now, sizeof(Now), nullptr)) {
      return;
    }
    Info = Now;
    Pending = IsAnnounced(Info);
    Own = Info.Type == MEM_PRIVATE ? Find(Info.AllocationBase) : 0;
  }
  if (Covers(Own, Info)) {
    Info.RegionSize = BaseOf(Own) + SizeOf(Own) - reinterpret_cast<uint64_t>(Info.BaseAddress);
  } else if (!Pending) {
    return;
  }
  Info.State = MEM_RESERVE;
  Info.Protect = 0;
}
} // namespace FEX::Windows::Reservations
#endif
