// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/CompilerDefs.h>

#include <stddef.h>
#include <stdint.h>
#include <optional>

namespace FEXCore::Core {
struct InternalThreadState;
}

namespace FEXCore::ArchHelpers::Arm64 {
enum class UnalignedHandlerType {
  ///< Backpatch unaligned access to half-barrier based atomic.
  HalfBarrier,
  ///< Backpatch unaligned access to non-atomic.
  NonAtomic,
};

/**
 * @brief On ARM64 handles an unaligned memory access that the JIT has done.
 *
 * This is an OS agnostic handler where the frontend must provide FEXCore with the information necessary to know if this is safe.
 * This does not check if the PC is within a JIT code buffer, the frontend must provide that safety with `CPUBackend::IsAddressInCodeBuffer`.
 *
 * @param HandleType Type of TSO handling to use.
 * @param ProgramCounter The location in memory for the instruction that did the access
 * @param GPRs The array of GPRs from the signal context. This will be modified and the host context needs to be updated on signal return.
 *
 * @return Returns a value if the unaligned access has been handled with how many bytes to modify the host PC
 * by. FEXCore will return a positive or negative offset depending on internal handling.
 */
[[nodiscard]]
FEX_DEFAULT_VISIBILITY std::optional<int32_t> HandleUnalignedAccess(
  FEXCore::Core::InternalThreadState* Thread, UnalignedHandlerType HandleType, uintptr_t ProgramCounter, uint64_t* GPRs, bool IsJIT = true);

/**
 * @brief The instructions that the JIT runs on Windows when the thread has to suspend.
 *
 * SUSPEND_INST is where the check is. ENTRY_SUSPEND_INST is that of an entry point, at the end of the unit, with a branch
 * back to the check behind it.
 */
constexpr uint32_t SUSPEND_INST = 0xD4395FC0;       // brk #0xCAFE
constexpr uint32_t ENTRY_SUSPEND_INST = 0xD4395FA0; // brk #0xCAFD

/**
 * @brief Handles an illegal instruction exception in JIT code or the dispatcher that comes from a suspend check.
 *
 * Changes ProgramCounter to the check, as the guest state is reconstructed from the host address. The registers are those
 * of a thread there. The frontend then suspends the thread and resumes at the top of the dispatcher loop.
 *
 * @return false if the exception is another one.
 */
FEX_DEFAULT_VISIBILITY bool HandleSuspendInterrupt(uint64_t& ProgramCounter);

/**
 * @brief The instruction before each entry point of a block, on Windows. Only a return by the call-return stack runs it.
 *
 * It is a NOP, and a BRK while the block is dropped. The architecture allows to change one into the other while other
 * threads run it.
 */
constexpr uint32_t RETURN_TARGET_INST = 0xD503201F;         // nop
constexpr uint32_t DROPPED_RETURN_TARGET_INST = 0xD4395FE0; // brk #0xCAFF

/**
 * @brief Handles an illegal instruction exception in JIT code that comes from a return into a dropped block.
 *
 * Changes the thread's state and ProgramCounter to those of a thread at the entry point. The frontend then reconstructs
 * the guest state and resumes at the top of the dispatcher loop.
 *
 * @return false if the exception is another one.
 */
FEX_DEFAULT_VISIBILITY bool HandleDroppedReturnTarget(FEXCore::Core::InternalThreadState* Thread, uint64_t& ProgramCounter);

/**
 * @brief The guest memory that HandleUnalignedAccess accesses itself for an instruction.
 */
struct UnalignedOperand {
  uint64_t Address;
  uint32_t Size;
  /// False for a plain load. An atomic that stores depending on what it reads counts as a write, as on x86.
  bool IsWrite;
};

/**
 * @brief Returns the operand of the instruction, or nothing if HandleUnalignedAccess only patches it or doesn't handle it.
 *
 * Takes the same GPRs and IsJIT as HandleUnalignedAccess.
 */
FEX_DEFAULT_VISIBILITY std::optional<UnalignedOperand> GetUnalignedOperand(uint32_t Instr, const uint64_t* GPRs, bool IsJIT);

/**
 * @brief Whether HandleUnalignedAccess and ProbeWrite can use the atomics of ARMv8.1 LSE. They do not until this is called.
 */
void SetSupportsLSE(bool Supported);

/**
 * @brief Faults as a write if the byte can't be written, and doesn't change it.
 */
FEX_DEFAULT_VISIBILITY void ProbeWrite(uint64_t Addr);

/**
 * @brief Copies Size bytes from Src to Dst, for reads of memory that can go away at any moment, such as guest code.
 *
 * A fault in a read of Src ends the copy when the frontend's fault handler resumes it at `FaultSafeCopyResumePC`. On
 * Windows that is the handler's first step, which takes only the InvalidationTracker's IntervalsLock, so a caller must
 * not hold that one. Without that the fault is raised as from any other read.
 *
 * @return The number of bytes copied. The reads are 8 bytes wide while 8 remain, so where one straddles two pages and the
 * second faults, the readable bytes it covers on the first are not copied either.
 */
FEX_DEFAULT_VISIBILITY size_t FaultSafeCopy(void* Dst, const void* Src, size_t Size);

/**
 * @brief The host PC to resume a fault at ProgramCounter at, if that is a read of `FaultSafeCopy`, or 0.
 */
FEX_DEFAULT_VISIBILITY uint64_t FaultSafeCopyResumePC(uint64_t ProgramCounter);
} // namespace FEXCore::ArchHelpers::Arm64
