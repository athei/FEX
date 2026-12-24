// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/SpinWaitLock.h>

#include <atomic>
#include <chrono>
#include <cstdint>

namespace FEXCore::Utils {
/**
 * @brief The process-wide lock of the atomics that cross a 16-byte or cacheline granularity, see StrictInProcessSplitLocks.
 *
 * Another process can terminate the holder at any point. A plain lock would then stop every later split lock of the process.
 * So the lock holds the ID of its thread, and a waiter takes it over once that thread has ended. A holder that is only
 * stopped keeps it, for however long.
 *
 * A thread can also leave the lock behind and live on, when an access to guest memory under it faults and the guest handles
 * that. The frontend calls Abandon for it. And an ID can belong to a new thread, which calls Abandon when it starts.
 *
 * Without thread IDs from the syscall handler this is a plain lock.
 */
class SplitLockMutex final {
public:
  // When a waiter looks whether the holder still exists, and how often. An acquisition covers one emulated atomic.
  static constexpr std::chrono::nanoseconds CheckInterval = std::chrono::milliseconds(10);

  void SetHandler(HLE::SyscallHandler* NewHandler) {
    Handler = NewHandler;
  }

  // Returns the owner to pass to unlock
  uint32_t lock() {
    const uint32_t ID = Handler ? Handler->GetThreadID() : 0;
    const uint32_t Owner = ID ? ID : AnonymousOwner;
    std::atomic_ref<uint32_t> Word {Futex};
    uint32_t Holder {};
    while (!Word.compare_exchange_strong(Holder, Owner)) {
      // Left behind by this thread itself, without an Abandon
      if (ID && Holder == ID) {
        break;
      }
      const bool Released = SpinWaitLock::Wait(&Futex, 0, CheckInterval);
      if (!Released && ID && Handler->TakeFromEndedThread(&Futex, Holder, Owner)) {
        break;
      }
      Holder = 0;
    }
    return Owner;
  }

  // Changes nothing after an Abandon
  void unlock(uint32_t Owner) {
    std::atomic_ref<uint32_t> {Futex}.compare_exchange_strong(Owner, 0);
  }

  // Frees the lock if the current thread, or an earlier one with its ID, has left it behind
  void Abandon() {
    if (const uint32_t ID = Handler ? Handler->GetThreadID() : 0) {
      unlock(ID);
    }
  }

  // Frees the lock taken before a fork, in the parent and in the child, whose other threads are gone
  void Reset() {
    std::atomic_ref<uint32_t> {Futex}.store(0);
  }

private:
  // Not the ID of any thread
  static constexpr uint32_t AnonymousOwner = 1;

  // The thread ID of the holder, 0 when the lock is free
  uint32_t Futex {};
  HLE::SyscallHandler* Handler {};
};

class ScopedSplitLock final {
public:
  explicit ScopedSplitLock(SplitLockMutex* Mutex)
    : Mutex {Mutex}
    , Owner {Mutex->lock()} {}

  ScopedSplitLock(const ScopedSplitLock&) = delete;
  ScopedSplitLock& operator=(const ScopedSplitLock&) = delete;

  ~ScopedSplitLock() {
    Mutex->unlock(Owner);
  }

private:
  SplitLockMutex* Mutex;
  uint32_t Owner;
};
} // namespace FEXCore::Utils
