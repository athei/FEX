// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <optional>

#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/IR/IR.h>
#include <FEXCore/fextl/string.h>

namespace FEXCore::Context {
class Context;
}

namespace FEXCore::Core {
struct InternalThreadState;
struct CpuStateFrame;
} // namespace FEXCore::Core

namespace FEXCore::HLE {
struct ExecutableRangeInfo {
  uint64_t Base;
  uint64_t Size;
  bool Writable;
  // Writes to the range don't fault, so code compiled from it checks each instruction before it runs it
  bool ValidateCode {};
};

class SyscallHandler;
class SourcecodeResolver;

class SyscallHandler {
public:
  virtual ~SyscallHandler() = default;

  virtual void HandleSyscall(FEXCore::Core::CpuStateFrame* Frame) = 0;

  virtual void MarkGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) {}
  virtual void InvalidateGuestCodeRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) {}
  virtual void MarkOvercommitRange(uint64_t Start, uint64_t Length) {}
  virtual void UnmarkOvercommitRange(uint64_t Start, uint64_t Length) {}
  virtual ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) = 0;
  virtual std::optional<ExecutableFileSectionInfo> LookupExecutableFileSection(Core::InternalThreadState* Thread, uint64_t GuestAddr) = 0;

  // Called before a compile, and at a serializing instruction (CPUID, IRET, SERIALIZE). The guest may run code after it that
  // another thread wrote before, so the frontend has to drop the old code of a write it was told of but hasn't handled yet.
  // All guest registers are in the thread's state.
  virtual void PreCompile() {}

  // For the split lock, see SplitLockMutex. The ID of the current thread, larger than 1, or 0 if TakeFromEndedThread
  // can't tell anything about the threads.
  virtual uint32_t GetThreadID() {
    return 0;
  }
  // Called in the handler of an unaligned atomic, so it can't take FEX locks
  // Replaces Holder in Word with Owner if Holder is the ID of a thread that has ended. Returns whether it did.
  virtual bool TakeFromEndedThread(uint32_t* Word, uint32_t Holder, uint32_t Owner) {
    return false;
  }

  virtual SourcecodeResolver* GetSourcecodeResolver() {
    return nullptr;
  }

  virtual void SleepThread(FEXCore::Context::Context* CTX, FEXCore::Core::CpuStateFrame* Frame) {}
};
} // namespace FEXCore::HLE
