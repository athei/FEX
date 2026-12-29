// SPDX-License-Identifier: MIT
/*
$info$
category: backend ~ IR to host code generation
tags: backend|shared
$end_info$
*/

#pragma once

#include "Interface/Core/SharedCodeBufferManager.h"

#include <FEXCore/Utils/CompilerDefs.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/vector.h>
#include <FEXCore/fextl/map.h>

#include <cstdint>
#include <span>

namespace FEXCore::CPU {
union Relocation;
}

namespace FEXCore {

namespace IR {
  class IRListView;
} // namespace IR

namespace Core {
  struct DebugData;
  struct ThreadState;
  struct CpuStateFrame;
  struct InternalThreadState;
} // namespace Core

namespace CodeSerialize {
  struct CodeObjectFileSection;
}

struct GuestToHostMap;

namespace CPU {
  /**
   * @brief Makes returns to the entry point of a block that was dropped lead to the dispatcher, or into the block again.
   *
   * A call-return stack can still lead there. Called with the lookup cache's write lock, inside a ScopedJITWrite, and
   * followed by FlushReturnTargets before the lock is released.
   * Does nothing outside of Windows, whose frontends call HandleDroppedReturnTarget.
   */
  void SetReturnTargetDropped(uint64_t HostCode, bool Dropped);

  /**
   * @brief Makes the changes of SetReturnTargetDropped visible to the instruction fetches of all threads.
   *
   * On Windows ClearICache is a system call, which is slow for a drop of many blocks, so this takes all of them.
   */
  void FlushReturnTargets(std::span<const uint64_t> HostCodes);

  class CPUBackend {
  public:

    CPUBackend(SharedCodeBufferManager&, FEXCore::Core::InternalThreadState*);

    virtual ~CPUBackend();

    struct CompiledCode {
      // Where this code block begins.
      uint8_t* BlockBegin;
      fextl::map<uint64_t, uint8_t*> EntryPoints;
      // The total size of the codeblock from [BlockBegin, BlockBegin+Size).
      size_t Size;
      // Offset of BlockBegin from the start of the CodeBuffer it lives in
      uint64_t HostCodeOffset;
      // Whether a direct branch goes to ARM64EC code
      bool HasECExit {};
    };

    // Header that can live at the start of a JIT block.
    // We want the header to be quite small, with most data living in the tail object.
    struct JITCodeHeader {
      // Offset from the start of this header to where the tail lives.
      // Only 32-bit since the tail block won't ever be more than 4GB away.
      uint32_t OffsetToBlockTail;
    };

    // Words between the header and the code of a JIT block, which never run.
    // The NOP before each entry point (see SetReturnTargetDropped) moves the first one from 4 to 8 bytes behind a 16-byte
    // boundary. On an M5 Max, x86_64 code that goes to several indirect call targets in turn then takes up to four times as
    // long, at 12 bytes as well. These words put the entry point back at 4.
#ifdef _WIN32
    static constexpr size_t NumPaddingWords = 3;
    static constexpr size_t FirstEntryPointOffset = sizeof(JITCodeHeader) + (NumPaddingWords + 1) * sizeof(uint32_t);
#else
    static constexpr size_t NumPaddingWords = 0;
    static constexpr size_t FirstEntryPointOffset = sizeof(JITCodeHeader);
#endif

    // Header that can live at the end of the JIT block.
    // For any state reconstruction or other data, this is where it should live.
    // Any data that is explicitly tied to the JIT code and needs to be cached with it
    // should end up in this data structure.
    struct JITCodeTail {
      // The total size of the codeblock from [BlockBegin, BlockBegin+Size).
      size_t Size;

      // RIP that the block's entry comes from.
      uint64_t RIP;

      // The length of the guest code for this block.
      size_t GuestSize;

      // Number of RIP entries for this JIT Code section.
      uint32_t NumberOfRIPEntries;

      // Offset after this block to the start of the RIP entries.
      uint32_t OffsetToRIPEntries;

      // Shared-code modification spin-loop futex.
      uint32_t SpinLockFutex;

      // If this block represents a single guest instruction.
      bool SingleInst;

      // If the RIP entries are followed by the X87StackMap entries: a vl64
      // count, the vl64 number of spill slots of the block, a u8 that is 1
      // for reduced precision, then each entry as its changes to the last
      // entry without X87StackMapUnknown. Before the first, Push, the masks
      // and the locations of all eight slots are 0.
      //   vl64 HostPCOffset, the offset from the previous entry in instructions
      //   u8 X87StackMapHeader: Push and which of the four masks follow, or
      //     X87StackMapUnknown alone
      //   u8 ValidMask, u8 EmptyMask, u8 ValueMask, u8 ChangedMask, those that follow
      //   for each bit s of ChangedMask, the new location of slot s:
      //     u8 X87StackMapLocation, then for a spill slot its vl64 number
      // Slot s is the register (TOP + s) & 7 for the TOP in the context,
      // which is ST((s + Push) & 7). Bit s of ValidMask and EmptyMask sets
      // its tag to valid or empty, and bit s of ValueMask says that it has a
      // value. A slot keeps its location until an entry changes it, also
      // while it has no value, so the value is at the last location given
      // for the slot. An entry holds for the host code from its offset up to
      // the next one. Each guest instruction with an op that can fault starts
      // with the entry for its state; an X87StackMapUnknown entry starts one
      // without such an op after the state changed, and leaves the state in
      // the context as it is, so no reconstruction is worse than none.
      bool HasX87StackMap;

      // If the RIP entries are followed, before the X87StackMap entries, by the
      // PendingVector entries: the vl64 number of spill slots of the block, the
      // vl64 size of the entries in bytes, then for each entry
      //   vl64 HostPCOffset, the offset from the previous entry in instructions
      //   u8 PendingVectorHeader: the register, see IR.json, and its state
      //   for a value: the u8 host V register or, if PendingVectorInSpillSlot is
      //   added to the state, the vl64 number of the spill slot
      // An entry holds for the host code from its offset up to the next one of
      // its register. Before the first one, the context has the register.
      bool HasPendingVectors;

      uint8_t _Pad[1];
    };
    enum PendingVectorHeader : uint8_t {
      PendingVectorIndex = 0x1f,
      PendingVectorStateShift = 5,
      PendingVectorInSpillSlot = 2,
    };
    // ReconstructX87State converts each to the register slot's format: an
    // 80-bit float, or a 64-bit float with its upper half as FlushCachedRegs
    // and X87PCStoreLiveOut write it.
    enum X87StackMapFormat : uint8_t {
      X87StackMapF80,
      X87StackMapDouble,
      X87StackMapSingle,
      // A 64-bit integer from FILD m64.
      X87StackMapInt64,
    };
    enum X87StackMapHeader : uint8_t {
      X87StackMapPush = 7,
      X87StackMapUnknown = 1 << 3,
      X87StackMapHasValidMask = 1 << 4,
      X87StackMapHasEmptyMask = 1 << 5,
      X87StackMapHasValueMask = 1 << 6,
      X87StackMapHasChangedMask = 1 << 7,
    };
    // The host V register, or 0 for a spill slot, the X87StackMapFormat and
    // whether the value is in a spill slot.
    enum X87StackMapLocation : uint8_t {
      X87StackMapRegister = 0x1f,
      X87StackMapFormatShift = 5,
      X87StackMapInSpillSlot = 1 << 7,
    };

    /**
     * @brief Tells this CPUBackend to compile code for the provided IR and DebugData
     *
     * The returned pointer needs to be long lived and be executable in the host environment
     * FEXCore's frontend will store this pointer in to a cache for the current RIP when this was executed
     *
     * This is a thread specific compilation unit since there is one CPUBackend per guest thread
     *
     * @param Size - The byte size of the guest code for this block
     * @param SingleInst - If this block represents a single guest instruction
     * @param IR -  IR that maps to the IR for this RIP
     * @param DebugData - Debug data that is available for this IR indirectly
     * @param CheckTF - If EFLAGS.TF checks should be emitted at the start of the block
     *
     * @return Information about the compiled code block.
     */
    [[nodiscard]]
    virtual CompiledCode EmitJITCode(uint64_t Entry, uint64_t Size, bool SingleInst, const FEXCore::IR::IRListView* IR,
                                     FEXCore::Core::DebugData* DebugData, bool CheckTF) = 0;

    virtual CompiledCode LoadCachedCode(std::span<const uint8_t> HostBytes) {
      return {};
    }

    virtual fextl::vector<FEXCore::CPU::Relocation> TakeRelocations(uint64_t GuestBaseAddress) = 0;

    virtual void ClearCache() {}

    /**
     * @brief Clear any relocations after JIT compiling
     */
    virtual void ClearRelocations() {}

    bool IsAddressInCodeBuffer(uintptr_t Address) const;

    // Updates the CodeBuffer if needed and returns a reference to the old one.
    // The returned reference should be kept alive carefully to avoid early deletion of resources.
    [[nodiscard]]
    fextl::shared_ptr<CodeBuffer> CheckCodeBufferUpdate();

    // Max spill slot size in bytes. We need at most 32 bytes
    // to be able to handle a 256-bit vector store to a slot.
    constexpr static uint32_t MaxSpillSlotSize = 32;

  protected:
    FEXCore::Core::InternalThreadState* ThreadState;

    // Acquires a new shared code buffer, setting `CurrentCodeBuffer` and returning a pointer to it.
    [[nodiscard]]
    CodeBuffer* AcquireNewSharedCodeBuffer();

    // This is the code buffer containing the main code under execution by this thread.
    // CheckCodeBufferUpdate must be used before compiling new code.
    fextl::shared_ptr<CodeBuffer> CurrentCodeBuffer;

    // Old CodeBuffer generations required to be valid until returning from signal handlers
    fextl::vector<fextl::shared_ptr<CodeBuffer>> SignalHandlerCodeBuffers;

    SharedCodeBufferManager& SharedCodeBuffers;

  private:
    void RegisterForSignalHandler(fextl::shared_ptr<CodeBuffer>);
  };

} // namespace CPU
} // namespace FEXCore
