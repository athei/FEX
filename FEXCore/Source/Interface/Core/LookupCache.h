// SPDX-License-Identifier: MIT
#pragma once
#include "Interface/Context/Context.h"
#include <FEXCore/Utils/AllocatorHooks.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/Utils/WritePriorityMutex.h>

#include <FEXCore/fextl/map.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/memory_resource.h>
#include <FEXCore/fextl/robin_map.h>
#include <FEXCore/fextl/robin_set.h>
#include <FEXCore/fextl/vector.h>
#include <FEXCore/fextl/memory_resource.h>

#include <cstdint>
#include <span>
#include <stddef.h>
#include <utility>
#include <mutex>
#include <xxhash.h>

namespace FEXCore {
/**
 * A block that is mapped again after a write or a protect dropped it, if all it was compiled from is as it was.
 *
 * Mods write bytes into the same code every frame that are there already, or only change its protection. The code buffer
 * never reuses the space of a dropped block, so compiling the blocks of the page again each time fills it, and a full
 * buffer drops all code at once. A block is kept when it is compiled after a drop, so code that is never dropped costs
 * nothing. Its host code stays where it is until the code buffer goes, and the block goes with that.
 *
 * Mapping it takes the steps of a compile, with the code invalidation mutex held shared from before the first of them:
 * ask whether the pages are executable, which has to come before any read, trap the writes to them, compare the guest's
 * code, map it. A write before the trap is seen by the comparison. One after it faults and drops the block once the
 * mutex is free. A protect, free or unmap by this process holds the mutex exclusively from before its syscall until it
 * has dropped the blocks, or keeps the section out of the executable ranges meanwhile. So mapping is over before it, and
 * the block is dropped, or starts after it, and finds the pages as they are then. A change by another process waits for
 * nothing and is seen as late as by a compile.
 *
 * A drop severs the links to the block and takes it out of the map and the L1 and L2 caches of every thread, and
 * ExitFunctionLink only links to a block that is mapped. A call-return stack can still lead to it: one is only cleared if
 * its thread has a block of the page in its own caches, which one that got there by a link of another thread doesn't, and
 * a thread that is in the block meanwhile goes on there and pushes its return addresses. So a drop also makes returns to
 * the block lead to the dispatcher, and mapping the block again undoes that, see SetReturnTargetDropped. The links from
 * the block stay in BlockLinks while it is dropped, so they are severed with their targets.
 */
struct KeptBlock {
  // Guest and host addresses
  fextl::vector<std::pair<uint64_t, void*>> EntryPoints;
  fextl::vector<uint64_t> CodePages;
  // Address and size of the instructions the decoder decoded, see Decoder::DecodedCode, and the hash of their bytes
  fextl::vector<std::pair<uint64_t, uint64_t>> Code;
  XXH128_hash_t CodeHash;
  // Some of Code was writable, which changes the host code
  bool InWritableRange;
};

struct LookupCacheBaseLockToken {
protected:
  // Protected constructor - only derived classes can construct
  LookupCacheBaseLockToken() = default;
};

struct LookupCacheWriteLockToken : public LookupCacheBaseLockToken {
private:
  // Only constructible by GuestToHostMap
  friend struct GuestToHostMap;
  LookupCacheWriteLockToken(FEXCore::Utils::WritePriorityMutex::Mutex& Mutex)
    : Lock {Mutex} {}
  std::lock_guard<FEXCore::Utils::WritePriorityMutex::Mutex> Lock;
};

struct LookupCacheReadLockToken : public LookupCacheBaseLockToken {
private:
  // Only constructible by GuestToHostMap
  friend struct GuestToHostMap;
  LookupCacheReadLockToken(FEXCore::Utils::WritePriorityMutex::Mutex& Mutex)
    : Lock {Mutex} {}
  std::shared_lock<FEXCore::Utils::WritePriorityMutex::Mutex> Lock;
};

struct GuestToHostMap {
  FEXCore::Utils::WritePriorityMutex::Mutex Lock {};

  [[nodiscard]]
  LookupCacheWriteLockToken AcquireWriteLock() {
    return LookupCacheWriteLockToken {Lock};
  }

  [[nodiscard]]
  LookupCacheReadLockToken AcquireReadLock() {
    return LookupCacheReadLockToken {Lock};
  }

  struct BlockLinkTag {
    uint64_t GuestDestination;
    FEXCore::Context::ExitFunctionLinkData* HostLink;

    bool operator<(const BlockLinkTag& other) const {
      if (GuestDestination < other.GuestDestination) {
        return true;
      } else if (GuestDestination == other.GuestDestination) {
        return HostLink < other.HostLink;
      } else {
        return false;
      }
    }
  };

  // Use a monotonic buffer resource to allocate both the std::pmr::map and its members.
  // This allows us to quickly clear the block link map by clearing the monotonic allocator.
  // If we had allocated the block link map without the MBR, then clearing the map would require slowly
  // walking each block member and destructing objects.
  //
  // This makes `BlockLinks` look like a raw pointer that could memory leak, but since it is backed by the MBR, it won't.
  //
  // The pool reuses the memory of severed links, as kept blocks are linked again after each drop.
  fextl::pmr::named_monotonic_page_buffer_resource BlockLinks_mbr;
  std::pmr::unsynchronized_pool_resource BlockLinks_pool {&BlockLinks_mbr};
  using BlockLinksMapType = std::pmr::map<BlockLinkTag, FEXCore::Context::BlockDelinkerFunc>;
  fextl::unique_ptr<std::pmr::polymorphic_allocator<std::byte>> BlockLinks_pma;
  BlockLinksMapType* BlockLinks;

  struct BlockEntry {
    uint64_t HostCode;
    fextl::vector<uint64_t> CodePages;
  };

  fextl::robin_map<uint64_t, BlockEntry> BlockList;

  // The blocks that an address in BlockList had before and that weren't dropped, as two blocks can have an entry point in
  // common. Links and call-return stacks still lead there. They can have other pages than the one in BlockList.
  fextl::robin_map<uint64_t, fextl::vector<BlockEntry>> ReplacedBlocks;

  fextl::map<uint64_t, fextl::vector<uint64_t>> CodePages;

  // The variants of the code at an address, the last used one first, so code that takes turns is found too
  struct KeptVariants {
    fextl::vector<fextl::shared_ptr<const KeptBlock>> Blocks;
    // How often the address was compiled since one of them was mapped again
    uint32_t Misses {};
  };
  static constexpr size_t MAX_KEPT_VARIANTS = 4;
  static constexpr size_t MAX_KEPT_ADDRESSES = 16384;
  static constexpr size_t MAX_DROPPED_BLOCKS = 65536;
  fextl::robin_map<uint64_t, KeptVariants> KeptBlocks;
  // The blocks that were dropped, which are kept once they are compiled again. The code invalidation mutex protects it and
  // not Lock, as every compile looks here: only InvalidateRange changes it, with that mutex held exclusively, and a compile
  // holds it shared.
  fextl::robin_set<uint64_t> DroppedBlocks;

  // Whether to look for a kept block when the address is compiled, and to keep the block if there is none. Code that gets
  // new bytes each time, as from a JIT, would pay for that in vain, so after a few misses only every power of two of
  // them does it, and the one after that, which can find what was kept.
  // Called with the code invalidation mutex held shared, see DroppedBlocks.
  bool WantsKeptBlock(uint64_t Address);
  // Adds the block, or marks it as the last used one if it was mapped again
  void KeepBlock(uint64_t Address, fextl::shared_ptr<const KeptBlock> Block, bool MappedAgain, const LookupCacheWriteLockToken&);
  void ClearKeptBlocks(const LookupCacheWriteLockToken&);

  GuestToHostMap();

  // Adds to Guest -> Host code mapping
  const BlockEntry& AddBlockMapping(uint64_t Address, std::span<const uint64_t> CodePages, void* HostCode, const LookupCacheWriteLockToken& lk) {
    // This may replace an existing mapping: of an entry point that another block has too, or if the backend updated the
    // active thread's CodeBuffer and the new associated LookupCache already contained the block address.
    if (const auto* Previous = FindBlock(Address, lk); Previous && Previous->HostCode != (uintptr_t)HostCode) {
      ReplacedBlocks[Address].push_back(*Previous);
    }
    return BlockList
      .insert_or_assign(Address, BlockEntry {(uintptr_t)HostCode, fextl::vector<uint64_t>(CodePages.begin(), CodePages.end())})
      .first->second;
  }

  const BlockEntry* FindBlock(uint64_t Address, const LookupCacheBaseLockToken&) {
    auto HostCode = BlockList.find(Address);
    if (HostCode == BlockList.end()) {
      return nullptr;
    }
    return &HostCode->second;
  }

  // Drops the blocks of the address that touch the pages. If that is the one in BlockList, one that is left takes its
  // place, so that a drop of its own pages finds it. Adds the host code of the dropped ones to ReturnTargets, for
  // FlushReturnTargets.
  bool Erase(uint64_t Address, uint64_t FirstPage, uint64_t LastPage, fextl::vector<uint64_t>& ReturnTargets, const LookupCacheWriteLockToken&) {
    const auto Block = BlockList.find(Address);
    if (Block == BlockList.end()) {
      return false;
    }

    const auto DropIfTouched = [&](const BlockEntry& Entry) {
      // Custom IR has no pages
      const bool Touched = Entry.CodePages.empty() || std::ranges::any_of(Entry.CodePages, [&](uint64_t CodePage) {
                             return CodePage >> 12 >= FirstPage && CodePage >> 12 <= LastPage;
                           });
      if (Touched) {
        CPU::SetReturnTargetDropped(Entry.HostCode, true);
        ReturnTargets.push_back(Entry.HostCode);
      }
      return Touched;
    };

    const auto Replaced = ReplacedBlocks.find(Address);
    const bool HasReplaced = Replaced != ReplacedBlocks.end();
    bool Dropped = HasReplaced && std::erase_if(Replaced->second, DropIfTouched) != 0;
    if (DropIfTouched(Block->second)) {
      Dropped = true;
      if (HasReplaced && !Replaced->second.empty()) {
        Block->second = std::move(Replaced->second.back());
        Replaced->second.pop_back();
      } else {
        BlockList.erase(Block);
      }
    }
    if (HasReplaced && Replaced->second.empty()) {
      ReplacedBlocks.erase(Replaced);
    }
    if (!Dropped) {
      return false;
    }

    // Sever any links to the address, which don't tell the block they lead to
    auto lower = BlockLinks->lower_bound({Address, nullptr});
    auto upper = BlockLinks->upper_bound({Address, reinterpret_cast<FEXCore::Context::ExitFunctionLinkData*>(UINTPTR_MAX)});
    for (auto it = lower; it != upper; it = BlockLinks->erase(it)) {
      it->second(it->first.HostLink);
    }
    return true;
  }

  void InvalidateRange(uint64_t Start, uint64_t Length) {
    auto lk = AcquireWriteLock();
    // Erase patches code. The block delinkers and SetReturnTargetDropped rely on this write window.
    FEXCore::Allocator::ScopedJITWrite JITWrite;

    const uint64_t FirstPage = Start >> 12;
    const uint64_t LastPage = (Start + Length - 1) >> 12;
    auto lower = CodePages.lower_bound(FirstPage);
    auto upper = CodePages.upper_bound(LastPage);
    fextl::vector<uint64_t> ReturnTargets;

    for (auto it = lower; it != upper; it++) {
      for (const auto& Entry : it->second) {
        if (Erase(Entry, FirstPage, LastPage, ReturnTargets, lk)) {
          if (DroppedBlocks.size() >= MAX_DROPPED_BLOCKS) {
            DroppedBlocks.clear();
          }
          DroppedBlocks.insert(Entry);
        }
      }
    }
    CodePages.erase(lower, upper);
    CPU::FlushReturnTargets(ReturnTargets);
  }

  void AddBlockLink(uint64_t GuestDestination, FEXCore::Context::ExitFunctionLinkData* HostLink,
                    const FEXCore::Context::BlockDelinkerFunc& delinker, const LookupCacheWriteLockToken&) {
    BlockLinks->insert({{GuestDestination, HostLink}, delinker});
  }

  // With Again, the addresses may be in the lists already: a drop only clears those of its own pages
  bool AddBlockExecutableRange(const std::ranges::input_range auto& Addresses, uint64_t Start, uint64_t Length,
                               const LookupCacheWriteLockToken&, bool Again = false) {
    bool rv = false;

    for (auto CurrentPage = Start >> 12, EndPage = (Start + Length - 1) >> 12; CurrentPage <= EndPage; CurrentPage++) {
      auto& CodePage = CodePages[CurrentPage];
      rv |= CodePage.empty();
      if (Again) {
        std::erase_if(CodePage, [&](uint64_t Address) { return std::ranges::find(Addresses, Address) != std::ranges::end(Addresses); });
      }
      CodePage.insert(CodePage.end(), Addresses.begin(), Addresses.end());
    }

    return rv;
  }

  void ClearCache(const LookupCacheWriteLockToken&);
};

class LookupCache {
public:
  struct LookupCacheEntry {
    uintptr_t HostCode;
    uintptr_t GuestCode;
  };

  // The L1 cache is an array of sets of two entries. L1Set and Arm64Emitter::LoadL1SetAddress pick the set of an address, and
  // nothing else may.
  //
  // The set comes from bit 1 of the address on, and each doubling of the cache takes in another bit. A set has 32 bytes, so its
  // offset is the address shifted by 4 and masked, as for single entries of 16 bytes that come from bit 0 on: the emitted code of
  // a branch is the same as for those. Two targets one byte apart share a set and have an entry each. Folding in more bits of the
  // address spreads the targets better, but its one instruction made x86-64 calls that go round 64 targets 8 % slower.
  //
  // Two hot functions that share a set have an entry each. The JIT only looks at the first one, and the dispatcher at both before
  // it calls CompileBlock, which takes several times as long.
  //
  // Both read without a lock:
  // - Only the thread that owns the cache fills entries, moves them (AddL1Entry) and resizes the cache, in C++ and with the code
  //   invalidation mutex held shared. So a read never sees half of that. The dispatcher must not move entries, as it doesn't hold
  //   the mutex: it could bring back one that another thread is invalidating. Its L2 path, which is off by default, does store
  //   the entry it found, and has that race.
  // - Another thread only invalidates, with that mutex held exclusively, and all it stores is a GuestCode that never matches. So
  //   a read gets the entry as it was, also if its two halves were loaded at different times, or no match. With the old entry the
  //   thread enters the block as if it had got there before the write. The host code stays in place, see KeptBlock.
  struct LookupCacheSet {
    LookupCacheEntry Entries[2];
  };
  constexpr static uint32_t L1_INDEX_SHIFT = 1;

  LookupCache(FEXCore::Context::ContextImpl* CTX);
  ~LookupCache();

  // Swaps out the underlying GuestToHostMap and clears all associated caches.
  // This interface requires the previous CodeBuffer to be provided despite not using it. This ensures the shared write lock is still valid.
  void ChangeGuestToHostMapping([[maybe_unused]] CPU::CodeBuffer& Prev, GuestToHostMap& NewMap, const LookupCacheWriteLockToken& lk) {
    ClearThreadLocalCaches(lk);
    Shared = &NewMap;
  }

  uintptr_t FindBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) {
    // Try L1, no lock needed
    for (const auto& L1Entry : L1Set(Address).Entries) {
      if (L1Entry.GuestCode == Address) {
        return L1Entry.HostCode;
      }
    }

    // L2 and L3 need to be locked
    uintptr_t HostPtr {};
    {
      std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
        Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheReadLockTime : nullptr);
      auto lk = Shared->AcquireReadLock();
      LockTime.reset();

      if (!DisableL2Cache()) {
        // Try L2
        const auto PageIndex = (Address & (VirtualMemSize - 1)) >> 12;
        const auto PageOffset = Address & (0x0FFF);

        const auto Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
        auto LocalPagePointer = Pointers[PageIndex];

        // Do we a page pointer for this address?
        if (LocalPagePointer) {
          // Find there pointer for the address in the blocks
          auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);

          if (BlockPointers[PageOffset].GuestCode == Address) {
            HostPtr = BlockPointers[PageOffset].HostCode;
            AddL1Entry(Address, HostPtr);
          }
        }
      }

      if (!HostPtr) {
        // Try L3
        auto Entry = Shared->FindBlock(Address, lk);
        if (Entry) {
          CacheBlockMapping(Address, *Entry, false, lk);
          HostPtr = Entry->HostCode;
        }
      }
    }

    if (HostPtr && DynamicL1Cache()) {
      UpdateDynamicL1Stats(Thread, Address, HostPtr);
    }

    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedCacheMissCount, 1);

    return HostPtr;
  }

  void UpdateDynamicL1Stats(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestAddress, uint64_t HostCode) {
    // If host pointer was found in L2 or L3, then add it to the counter.
    // Keeping track not L1 misses, but specifically L2/L3 hits.
    ++L2L3CacheHits;

    const auto CurrentTime = std::chrono::system_clock::now();
    const auto Period = CurrentTime - LastPeriod;
    if (Period >= SamplePeriod) {
      // If larger than the sample period then check if we need to increase L1 cache size.
      const double AveragePerSecond = static_cast<double>(L2L3CacheHits) /
                                      static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(Period).count()) * 1000.0;

      if (AveragePerSecond >= DynamicL1CacheIncreaseCountHeuristic()) {
        if (CurrentL1Entries < MAX_L1_ENTRIES) {
          // Entries whose address has the new mask bit set would be unreachable by InvalidateCache
          FEXCore::Allocator::VirtualDontNeed(reinterpret_cast<void*>(L1Pointer), CurrentL1Entries * sizeof(LookupCacheEntry), false);

          CurrentL1Entries <<= 1;
          L1PointerMask = L1SetMask(CurrentL1Entries);
          InitL1();

          // Update the thread's L1 pointer mask to increase how much cache it uses.
          // Since we're in C-code, this is safe to update here.
          Thread->CurrentFrame->State.L1Mask = GetScaledL1PointerMask();

          // If L1 was just shrunk, then we just removed our cached entry. Add it back.
          AddL1Entry(GuestAddress, HostCode);
        }
      } else if (AveragePerSecond < DynamicL1CacheDecreaseCountHeuristic()) {
        if (CurrentL1Entries > MIN_L1_ENTRIES) {
          CurrentL1Entries >>= 1;
          L1PointerMask = L1SetMask(CurrentL1Entries);

          // Madvise the entries that we are dropping. Gives the memory back to the OS.
          LookupCacheEntry* FirstZeroL1Entry = &reinterpret_cast<LookupCacheEntry*>(L1Pointer)[CurrentL1Entries];
          size_t ZeroMemorySize = (MAX_L1_ENTRIES - CurrentL1Entries) * sizeof(LookupCacheEntry);
          FEXCore::Allocator::VirtualDontNeed(FirstZeroL1Entry, ZeroMemorySize, false);

          // Update the thread's L1 pointer mask to increase how much cache it uses.
          // Since we're in C-code, this is safe to update here.
          Thread->CurrentFrame->State.L1Mask = GetScaledL1PointerMask();
        }
      }

      // Update Last period to start again.
      LastPeriod = CurrentTime;
      L2L3CacheHits = 0;
    }
  }

  GuestToHostMap* Shared = nullptr;

  // Appends a list of Block {Address} to CodePages [Start, Start + Length)
  // Calls OnNewPages if new pages are marked as containing code, with the lock still held: a thread that finds a page
  // marked relies on what OnNewPages does for it, such as trapping writes to it, being done.
  void AddBlockExecutableRange(FEXCore::Core::InternalThreadState* Thread, auto& Addresses, uint64_t Start, uint64_t Length,
                               auto&& OnNewPages, bool Again = false) {
    std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
      Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheWriteLockTime : nullptr);
    auto lk = Shared->AcquireWriteLock();
    LockTime.reset();

    if (Shared->AddBlockExecutableRange(Addresses, Start, Length, lk, Again)) {
      OnNewPages();
    }
  }

  // Adds to Guest -> Host code mapping
  void AddBlockMapping(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, std::span<const uint64_t> CodePages, void* HostCode) {
    std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
      Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheWriteLockTime : nullptr);
    auto lk = Shared->AcquireWriteLock();
    LockTime.reset();

    const auto& Entry = Shared->AddBlockMapping(Address, CodePages, HostCode, lk);

    // There is no need to update L1 or L2, they will get updated on first lookup
    // However, adding to L1 here increases performance
    CacheBlockMapping(Address, Entry, true, lk);
  }

  // Invalidates L1/L2 for a given guest block
  void InvalidateCache(uint64_t Address, const LookupCacheWriteLockToken& lk) {
    // Do L1
    for (auto& L1Entry : L1Set(Address).Entries) {
      if (L1Entry.GuestCode == Address) {
        L1Entry.GuestCode = NoMatch(Address);
        // Leave L1Entry.HostCode as is, so that concurrent lookups won't read a null pointer
        // This is a soft guarantee for cross thread invalidation, as atomics are not used
        // and it hasn't been thoroughly tested
      }
    }

    if (!DisableL2Cache()) {
      // Do full map
      Address = Address & (VirtualMemSize - 1);
      uint64_t PageOffset = Address & (0x0FFF);
      Address >>= 12;

      uintptr_t* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      uint64_t LocalPagePointer = Pointers[Address];
      if (!LocalPagePointer) {
        // Page for this code didn't even exist, nothing to do
        return;
      }

      // Page exists, just set the offset to zero
      auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);
      BlockPointers[PageOffset].GuestCode = 0;
      BlockPointers[PageOffset].HostCode = 0;
    }
  }

  // Invalidates all L1/L2 entries for all guest block that intersect the given range
  bool InvalidateCacheRange(uint64_t Start, uint64_t Length) {
    auto lk = Shared->AcquireWriteLock();

    auto lower = CachedCodePages.lower_bound(Start >> 12);
    auto upper = CachedCodePages.upper_bound((Start + Length - 1) >> 12);

    for (auto it = lower; it != upper; it++) {
      for (const auto& Entry : it->second) {
        InvalidateCache(Entry, lk);
      }
    }
    bool ret = upper != lower;
    CachedCodePages.erase(lower, upper);
    return ret;
  }

  void AddBlockLink(uint64_t GuestDestination, FEXCore::Context::ExitFunctionLinkData* HostLink,
                    const FEXCore::Context::BlockDelinkerFunc& delinker, const LookupCacheWriteLockToken& lk) {
    Shared->AddBlockLink(GuestDestination, HostLink, delinker, lk);
  }

  void ClearCache(const LookupCacheWriteLockToken&);
  void ClearL2Cache(const LookupCacheBaseLockToken&);
  void ClearThreadLocalCaches(const LookupCacheWriteLockToken&);

  uintptr_t GetL1Pointer() const {
    return L1Pointer;
  }
  uintptr_t GetScaledL1PointerMask() const {
    return L1PointerMask << FEXCore::ilog2(sizeof(LookupCache::LookupCacheSet));
  }
  uintptr_t GetPagePointer() const {
    return PagePointer;
  }
  uintptr_t GetVirtualMemorySize() const {
    return VirtualMemSize;
  }

  // This needs to be taken before reads or writes to L2, L3, CodePages,
  // and before writes to L1. Concurrent access from a thread that this LookupCache doesn't belong to
  // may only happen during cross thread invalidation (::Erase).
  // All other operations must be done from the owning thread.
  // Some care is taken so that L1 lookups can be done without locks, and even tearing is unlikely to lead to a crash.
  // This approach has not been fully vetted yet.
  // Also note that L1 lookups might be inlined in the JIT Dispatcher and/or block ends.
  auto AcquireWriteLock() {
    return Shared->AcquireWriteLock();
  }

private:
  LookupCacheSet& L1Set(uint64_t Address) const {
    return reinterpret_cast<LookupCacheSet*>(L1Pointer)[(Address >> L1_INDEX_SHIFT) & L1PointerMask];
  }

  // What an entry without a block has as its GuestCode: an address that belongs to another set than Address, whatever the size of
  // the cache, so no lookup finds it. With zero, a jump to address 0 would run what the HostCode has, but it has to fault.
  constexpr static uint64_t NoMatch(uint64_t Address) {
    return Address ^ (1ULL << L1_INDEX_SHIFT);
  }

  // To call when the L1 cache was zeroed, which is right for every set but that of address 0. Commits the memory instead of
  // leaving that to a fault, so that a thread takes none while it is being created.
  void InitL1() {
    FEXCore::Allocator::VirtualCommit(reinterpret_cast<void*>(L1Pointer), FEXCore::Utils::FEX_PAGE_SIZE);
    for (auto& L1Entry : L1Set(0).Entries) {
      L1Entry.GuestCode = NoMatch(0);
    }
  }

  // The index of the last set
  constexpr static uintptr_t L1SetMask(size_t Entries) {
    return Entries / std::size(LookupCacheSet {}.Entries) - 1;
  }

  void AddL1Entry(uint64_t GuestAddress, uint64_t HostCode) {
    auto& [First, Second] = L1Set(GuestAddress).Entries;
    if (First.GuestCode != GuestAddress) {
      Second = First;
    }
    First.GuestCode = GuestAddress;
    First.HostCode = HostCode;
  }

  void CacheBlockMapping(uint64_t Address, const GuestToHostMap::BlockEntry& Entry, bool L1Only, const LookupCacheBaseLockToken& lk) {
    for (const auto& CodePage : Entry.CodePages) {
      CachedCodePages[CodePage >> 12].insert(Address);
    }

    // Do L1
    AddL1Entry(Address, Entry.HostCode);

    if (!DisableL2Cache() && !L1Only) {
      // Do ful map
      auto FullAddress = Address;
      Address = Address & (VirtualMemSize - 1);

      uint64_t PageOffset = Address & (0x0FFF);
      Address >>= 12;

      uintptr_t* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      uint64_t LocalPagePointer = Pointers[Address];
      if (!LocalPagePointer) {
        // We don't have a page pointer for this address
        // Allocate one now if we can
        uintptr_t NewPageBacking = AllocateBackingForPage();
        if (!NewPageBacking) {
          // Couldn't allocate, clear L2 and retry
          ClearL2Cache(lk);
          CacheBlockMapping(FullAddress, Entry, false, lk);
          return;
        }
        Pointers[Address] = NewPageBacking;
        LocalPagePointer = NewPageBacking;
      }

      // Add the new pointer to the page block
      auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);

      // This silently replaces existing mappings
      BlockPointers[PageOffset].GuestCode = FullAddress;
      BlockPointers[PageOffset].HostCode = Entry.HostCode;
    }
  }

  uintptr_t AllocateBackingForPage() {
    uintptr_t NewBase = AllocateOffset;
    uintptr_t NewEnd = AllocateOffset + SIZE_PER_PAGE;

    if (NewEnd >= CODE_SIZE) {
      // We ran out of block backing space. Need to clear the block cache and tell the JIT cores to clear their caches as well
      // Tell whatever is calling this that it needs to do it.
      return 0;
    }

    AllocateOffset = NewEnd;
    return PageMemory + NewBase;
  }

  // Maps from a page index to all blocks in the page that have at some point been fetched into L1/L2
  fextl::map<uint64_t, fextl::robin_set<uint64_t>> CachedCodePages;

  // The L2 cache (PagePointer and PageMemory) followed by the L1 cache, without L2 when it is disabled.
  uintptr_t CacheBase;
  uintptr_t PagePointer {};
  uintptr_t PageMemory {};
  uintptr_t L1Pointer;
  uintptr_t L1PointerMask;

  size_t L2CacheSize;
  size_t TotalCacheSize;

  // Start with 8k entries in L1 to give 128KB of L1 cache to each thread.
  // Max out at 1 million entries to give each thread 16MB of L1 cache maximum.
  constexpr static size_t MIN_L1_ENTRIES = 8 * 1024;        // Must be a power of 2
  constexpr static size_t MAX_L1_ENTRIES = 1 * 1024 * 1024; // Must be a power of 2

  constexpr static size_t CODE_SIZE = 128 * 1024 * 1024;
  constexpr static size_t SIZE_PER_PAGE = FEXCore::Utils::FEX_PAGE_SIZE * sizeof(LookupCacheEntry);
  constexpr static size_t MAX_L1_SIZE = MAX_L1_ENTRIES * sizeof(LookupCacheEntry);

  size_t AllocateOffset {};

  FEXCore::Context::ContextImpl* ctx;
  uint64_t VirtualMemSize {};

  size_t CurrentL1Entries = MIN_L1_ENTRIES;
  uint64_t L2L3CacheHits {};
  std::chrono::time_point<std::chrono::system_clock> LastPeriod {};
  constexpr static std::chrono::seconds SamplePeriod {1};
  FEX_CONFIG_OPT(DynamicL1CacheIncreaseCountHeuristic, DYNAMICL1CACHEINCREASECOUNTHEURISTIC);
  FEX_CONFIG_OPT(DynamicL1CacheDecreaseCountHeuristic, DYNAMICL1CACHEDECREASECOUNTHEURISTIC);

  FEX_CONFIG_OPT(DynamicL1Cache, DYNAMICL1CACHE);
  FEX_CONFIG_OPT(DisableL2Cache, DISABLEL2CACHE);
};
} // namespace FEXCore
