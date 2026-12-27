// SPDX-License-Identifier: MIT
#include <FEXCore/Core/Context.h>
#include <FEXCore/Utils/TypeDefines.h>

#include "UnalignedAccess.h"

#include <algorithm>

#include <ntstatus.h>

namespace FEX::Windows {
namespace {
  // Calls Function(Argument) with ResumeSp set to the stack pointer of this frame. A thread that the exception handler
  // resumes at FEX_RunUntilFault_Resume with that stack pointer returns from here with false.
  __attribute__((naked)) bool RunUntilFault(void (*Function)(void*), void* Argument, uint64_t* ResumeSp) {
    __asm volatile(R"(
    stp x29, x30, [sp, #-0xb0]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x25, x26, [sp, #0x30]
    str x27, [sp, #0x40]
)"
#ifndef ARCHITECTURE_arm64ec
                   // ARM64EC code doesn't use these
                   R"(
    str x28, [sp, #0x48]
    stp x23, x24, [sp, #0x50]
)"
#endif
                   R"(
    stp d8, d9, [sp, #0x60]
    stp d10, d11, [sp, #0x70]
    stp d12, d13, [sp, #0x80]
    stp d14, d15, [sp, #0x90]
    str x2, [sp, #0xa0]
    mov x9, sp
    str x9, [x2]
    mov x9, x0
    mov x0, x1
    blr x9
    mov w0, #1
    b 1f
  .globl FEX_RunUntilFault_Resume
  FEX_RunUntilFault_Resume:
    mov w0, #0
    ldp x19, x20, [sp, #0x10]
    ldp x21, x22, [sp, #0x20]
    ldp x25, x26, [sp, #0x30]
    ldr x27, [sp, #0x40]
)"
#ifndef ARCHITECTURE_arm64ec
                   R"(
    ldr x28, [sp, #0x48]
    ldp x23, x24, [sp, #0x50]
)"
#endif
                   R"(
    ldp d8, d9, [sp, #0x60]
    ldp d10, d11, [sp, #0x70]
    ldp d12, d13, [sp, #0x80]
    ldp d14, d15, [sp, #0x90]
  1:
    ldr x9, [sp, #0xa0]
    str xzr, [x9]
    ldp x29, x30, [sp], #0xb0
    ret
  )" ::
                     : "memory");
  }

  extern "C" const uint32_t FEX_RunUntilFault_Resume[];
} // namespace

std::optional<int32_t> UnalignedAccess::Handle(FEXCore::Context::Context& CTX, FEXCore::Core::InternalThreadState* Thread,
                                               FEXCore::ArchHelpers::Arm64::UnalignedHandlerType HandlerType, uint64_t ProgramCounter,
                                               uint64_t* GPRs, bool IsJIT, EXCEPTION_RECORD& Rec) {
  struct Arguments {
    const FEXCore::ArchHelpers::Arm64::UnalignedOperand& Operand;
    FEXCore::Core::InternalThreadState* Thread;
    FEXCore::ArchHelpers::Arm64::UnalignedHandlerType HandlerType;
    uint64_t ProgramCounter;
    uint64_t* GPRs;
    bool IsJIT;
    volatile bool& Probing;
    std::optional<int32_t> Result;
  } Args {Operand, Thread, HandlerType, ProgramCounter, GPRs, IsJIT, Probing, std::nullopt};

  Restart = false;
  const auto GuestOperand = FEXCore::ArchHelpers::Arm64::GetUnalignedOperand(*reinterpret_cast<const uint32_t*>(ProgramCounter), GPRs, IsJIT);
  if (!GuestOperand) {
    // Accesses no guest memory
    return FEXCore::ArchHelpers::Arm64::HandleUnalignedAccess(Thread, HandlerType, ProgramCounter, GPRs, IsJIT);
  }
  Operand = *GuestOperand;

  const auto Emulate = [](void* Argument) {
    auto& Args = *static_cast<Arguments*>(Argument);
    const uint64_t First = Args.Operand.Address;
    const uint64_t Last = First + Args.Operand.Size - 1;
    // The emulation stores the two halves one after the other. If the second store faulted, the operation would take
    // place once more when the guest resumes. As on x86 the lower page comes first, and a compare exchange that doesn't
    // store needs write access too. In the JIT an operand within one page is probed too: the write may be one into the
    // block that runs, which has to start again before anything is stored, see RestartBlock.
    const bool SplitsPage = (First ^ Last) & FEXCore::Utils::FEX_PAGE_MASK;
    if (Args.Operand.IsWrite && (SplitsPage || Args.IsJIT)) {
      Args.Probing = Args.IsJIT;
      FEXCore::ArchHelpers::Arm64::ProbeWrite(First);
      if (SplitsPage) {
        FEXCore::ArchHelpers::Arm64::ProbeWrite(Last);
      }
      Args.Probing = false;
    }
    Args.Result = FEXCore::ArchHelpers::Arm64::HandleUnalignedAccess(Args.Thread, Args.HandlerType, Args.ProgramCounter, Args.GPRs, Args.IsJIT);
  };
  if (RunUntilFault(Emulate, &Args, &ResumeSp)) {
    return Args.Result;
  }
  Probing = false;
  if (Restart) {
    return std::nullopt;
  }

  // The fault can have ended the emulation with the lock held
  CTX.AbandonSplitLock();

  Rec.ExceptionCode = Fault.ExceptionCode;
  Rec.NumberParameters = Fault.NumberParameters;
  std::copy_n(Fault.ExceptionInformation, EXCEPTION_MAXIMUM_PARAMETERS, Rec.ExceptionInformation);
  if (Operand.IsWrite) {
    Rec.ExceptionInformation[0] = EXCEPTION_WRITE_FAULT;
  }
  // The first byte of the operand that can't be accessed
  Rec.ExceptionInformation[1] = std::max<uint64_t>(Rec.ExceptionInformation[1] & FEXCore::Utils::FEX_PAGE_MASK, Operand.Address);
  return std::nullopt;
}

bool UnalignedAccess::HandleFault(const EXCEPTION_RECORD& Rec, uint64_t& Pc, uint64_t& Sp) {
  if (!ResumeSp || Rec.NumberParameters < 2 ||
      (Rec.ExceptionCode != EXCEPTION_ACCESS_VIOLATION && Rec.ExceptionCode != STATUS_GUARD_PAGE_VIOLATION &&
       Rec.ExceptionCode != STATUS_STACK_OVERFLOW && Rec.ExceptionCode != EXCEPTION_IN_PAGE_ERROR)) {
    return false;
  }

  // The emulation accesses the 16-byte granules of the operand whole
  constexpr uint64_t GranuleMask = ~uint64_t {15};
  const uint64_t Granule = Rec.ExceptionInformation[1] & GranuleMask;
  if (Granule < (Operand.Address & GranuleMask) || Granule > ((Operand.Address + Operand.Size - 1) & GranuleMask)) {
    return false;
  }

  Fault = Rec;
  Pc = reinterpret_cast<uint64_t>(FEX_RunUntilFault_Resume);
  Sp = ResumeSp;
  return true;
}

void UnalignedAccess::RestartBlock(uint64_t& Pc, uint64_t& Sp) {
  Restart = true;
  Pc = reinterpret_cast<uint64_t>(FEX_RunUntilFault_Resume);
  Sp = ResumeSp;
}
} // namespace FEX::Windows
