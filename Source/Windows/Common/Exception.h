// SPDX-License-Identifier: MIT
#pragma once

#include <ntstatus.h>
#include <windef.h>
#include <winternl.h>

#include <FEXCore/Core/Context.h>
#include <FEXCore/Utils/ArchHelpers/Arm64.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/Debug/InternalThreadState.h>

#include "InvalidationTracker.h"

#include <algorithm>
#include <cstring>
#include <mutex>

namespace FEX::Windows {

static inline EXCEPTION_RECORD ReconstructExceptionRecordFromSynchronousFault(FEXCore::Core::CpuStateFrame::SynchronousFaultDataStruct& Fault) {
  LOGMAN_THROW_A_FMT(Fault.FaultToTopAndGeneratedException, "Can't reconstruct ExceptionRecord without synchronous fault!");
  EXCEPTION_RECORD Record = {};

  // Need to translate exception record in synchronous fault handler.
  switch (Fault.Signal) {
  case FEXCore::Core::FAULT_SIGILL: Record.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION; break;
  case FEXCore::Core::FAULT_SIGTRAP:
    switch (Fault.TrapNo) {
    case FEXCore::X86State::X86_TRAPNO_DB: Record.ExceptionCode = EXCEPTION_SINGLE_STEP; break;
    case FEXCore::X86State::X86_TRAPNO_BP: Record.ExceptionCode = EXCEPTION_BREAKPOINT; break;
    default: LogMan::Msg::EFmt("Unknown SIGTRAP trap: {}", Fault.TrapNo); break;
    }
    break;
  case FEXCore::Core::FAULT_SIGSEGV: Record.ExceptionCode = EXCEPTION_ACCESS_VIOLATION; break;
  default: ERROR_AND_DIE_FMT("Unknown fault signal"); break;
  }

  return Record;
}

// Copies as much as can be read of the guest instruction at Rip, leaving the rest of Code as it is. A block keeps running
// while another thread takes its code away, so an exception it raised can get here after the code is gone. Mutex is
// ThreadCreationMutex, which the notifications of alloc, free, protect and unmap hold across their syscalls. Those are the
// syscalls of this process that can take a page, so none takes it between the query and the copy.
template<typename TMutex>
static inline void ReadGuestInstruction(TMutex& Mutex, uint64_t Rip, uint8_t (&Code)[16]) {
  std::scoped_lock Lock(Mutex);

  size_t Copied = 0;
  while (Copied < sizeof(Code)) {
    auto* Address = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(Rip + Copied));
    MEMORY_BASIC_INFORMATION Info;
    if (NtQueryVirtualMemory(NtCurrentProcess(), Address, MemoryBasicInformation, &Info, sizeof(Info), nullptr) ||
        Info.State != MEM_COMMIT || (Info.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
      return;
    }

    const auto* RegionEnd = static_cast<const uint8_t*>(Info.BaseAddress) + Info.RegionSize;
    const size_t Size = std::min<size_t>(sizeof(Code) - Copied, RegionEnd - Address);
    std::memcpy(Code + Copied, Address, Size);
    Copied += Size;
  }
}

// The opcode of the guest instruction at Code, past its legacy and (64-bit only) REX prefixes, or nullptr when the
// prefixes take up the 15 bytes an instruction can have.
template<typename TReg>
static inline const uint8_t* SkipPrefixes(const uint8_t* Code) {
  for (size_t i = 0; i < 15; i++, Code++) {
    switch (*Code) {
    case 0x26:
    case 0x2e:
    case 0x36:
    case 0x3e:
    case 0x64:
    case 0x65:
    case 0x66:
    case 0x67:
    case 0xf2:
    case 0xf3: continue;
    default:
      if (sizeof(TReg) == 8 && (*Code & 0xf0) == 0x40) {
        continue;
      }
      return Code;
    }
  }
  return nullptr;
}

// Whether the guest instruction at Rip loads a segment register and so raises #GP from the segment checks: IRET, RETF, a
// far JMP or CALL, MOV to a segment register or POP of one.
template<typename TReg, typename TMutex>
static inline bool IsSegmentLoad(TMutex& ThreadCreationMutex, TReg Rip) {
  uint8_t Instruction[16] {};
  ReadGuestInstruction(ThreadCreationMutex, Rip, Instruction);
  const auto* Code = SkipPrefixes<TReg>(Instruction);
  if (!Code) {
    return false;
  }
  switch (Code[0]) {
  case 0xca: // RETF imm16
  case 0xcb: // RETF
  case 0xcf: // IRET
  case 0x8e: // MOV Sreg, r/m16
    return true;
  case 0xff: { // CALL m16:32, /3, and JMP m16:32, /5
    const uint8_t Reg = (Code[1] >> 3) & 0b111;
    return Reg == 3 || Reg == 5;
  }
  case 0x9a: // CALL ptr16:32
  case 0xea: // JMP ptr16:32
  case 0x07: // POP ES
  case 0x17: // POP SS
  case 0x1f: // POP DS
    return sizeof(TReg) == 4;
  case 0x0f: return Code[1] == 0xa1 || Code[1] == 0xa9; // POP FS, POP GS
  default: return false;
  }
}

// A compile reads guest code with FaultSafeCopy, and another process can take the page away meanwhile: it doesn't wait
// for the code invalidation mutex the compile holds shared. An access violation there ends the copy, and the compile
// stops at the byte as at one it can't fetch, see Decoder::FetchInstBytes. A read that used up a guard reads again, as
// the guard is gone, so the guest never gets that guard's exception. Runs before anything else that handles an exception,
// as the compile holds the code invalidation mutex shared, which ThreadCreationMutex comes before. It takes only
// IntervalsLock, which a caller of FaultSafeCopy must not hold. Returns true if the thread continues at Pc.
static inline bool HandleFaultSafeCopyFault(InvalidationTracker* Tracker, const EXCEPTION_RECORD& Rec, uint64_t& Pc) {
  const auto ResumePc = FEXCore::ArchHelpers::Arm64::FaultSafeCopyResumePC(Pc);
  if (!ResumePc) {
    return false;
  }
  if (Rec.ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
    return true;
  }
  if (Rec.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || Rec.NumberParameters < 2) {
    return false;
  }
  if (Tracker) {
    Tracker->HandleCompileReadFault(static_cast<uint64_t>(Rec.ExceptionInformation[1]));
  }
  Pc = ResumePc;
  return true;
}

// Whether an access violation can be one of FEX's own faults. The call-ret stack, the lookup cache, the JIT guard page and
// trapped pages only take data accesses, as guest code is compiled and never run in place. An execute fault is a failed
// guest fetch that FEX raised, or on ARM64EC a native jump into memory that can't run. Handling either as one of these
// would resume at the same instruction, to fault again.
static inline bool IsDataAccessViolation(const EXCEPTION_RECORD& Record) {
  return Record.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && Record.ExceptionInformation[0] != EXCEPTION_EXECUTE_FAULT;
}

// Whether an access violation can come from the trap of a page. Trapped pages stay readable, so an atomic that faults on
// one reports a write as a store does. It reports a read only on a page that can't be read either.
static inline bool IsWriteAccessViolation(const EXCEPTION_RECORD& Record) {
  return Record.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && Record.ExceptionInformation[0] == EXCEPTION_WRITE_FAULT;
}

template<typename TMutex, typename TReg>
static inline EXCEPTION_RECORD HandleGuestException(TMutex& ThreadCreationMutex, FEXCore::Core::CpuStateFrame::SynchronousFaultDataStruct& Fault,
                                                    const EXCEPTION_RECORD& Src, TReg& Rip, TReg Rax, TReg Cx, BOOL& FirstChance) {
  EXCEPTION_RECORD Dst = Src;
  Dst.ExceptionAddress = reinterpret_cast<void*>(Rip);

  if (!Fault.FaultToTopAndGeneratedException) {
    return Dst;
  }
  Fault.FaultToTopAndGeneratedException = false;

  Dst.ExceptionFlags = 0;
  Dst.NumberParameters = 0;

  // What Windows makes of a #GP that is not from a privileged instruction
  const auto AccessViolationAtUnknownAddress = [&Dst] {
    Dst.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
    Dst.NumberParameters = 2;
    Dst.ExceptionInformation[0] = 0;
    Dst.ExceptionInformation[1] = static_cast<TReg>(~TReg {0});
    return Dst;
  };

  switch (Fault.Signal) {
  case FEXCore::Core::FAULT_SIGILL: Dst.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION; return Dst;
  case FEXCore::Core::FAULT_SIGTRAP:
    switch (Fault.TrapNo) {
    case FEXCore::X86State::X86_TRAPNO_DB: Dst.ExceptionCode = EXCEPTION_SINGLE_STEP; return Dst;
    case FEXCore::X86State::X86_TRAPNO_BP:
      Dst.ExceptionAddress = reinterpret_cast<void*>(Rip - 1);
      Dst.ExceptionCode = EXCEPTION_BREAKPOINT;
      Dst.NumberParameters = 1;
      Dst.ExceptionInformation[0] = 0;
      return Dst;
    default: LogMan::Msg::EFmt("Unknown SIGTRAP trap: {}", Fault.TrapNo); break;
    }
    break;
  case FEXCore::Core::FAULT_SIGSEGV:
    switch (Fault.TrapNo) {
    case FEXCore::X86State::X86_TRAPNO_GP:
      if ((Fault.err_code & 0b111) == 0b010) {
        switch (Fault.err_code >> 3) {
        case 3:
          Rip += 2;
          Dst.ExceptionAddress = reinterpret_cast<void*>(Rip - 1);
          Dst.ExceptionCode = EXCEPTION_BREAKPOINT;
          Dst.NumberParameters = 1;
          Dst.ExceptionInformation[0] = 0;
          return Dst;
        case 4:
          if (sizeof(TReg) == 8) {
            // What Windows does in 64-bit code is not known
            return AccessViolationAtUnknownAddress();
          }
          Rip += 2;
          Dst.ExceptionAddress = reinterpret_cast<void*>(Rip - 1);
          Dst.ExceptionCode = EXCEPTION_INT_OVERFLOW;
          return Dst;
        case 0x29:
          Dst.ExceptionCode = STATUS_STACK_BUFFER_OVERRUN;
          Dst.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
          Dst.ExceptionAddress = reinterpret_cast<void*>(Rip);
          Dst.NumberParameters = 1;
          Dst.ExceptionInformation[0] = Cx;
          FirstChance = FALSE;
          return Dst;
        case 0x2c: Dst.ExceptionCode = STATUS_ASSERTION_FAILURE; return Dst;
        case 0x2d:
          Rip += 3;
          Dst.ExceptionCode = EXCEPTION_BREAKPOINT;
          Dst.ExceptionAddress = reinterpret_cast<void*>(Rip);
          Dst.NumberParameters = 1;
          Dst.ExceptionInformation[0] = Rax;
          // Note that ExceptionAddress doesn't equal the reported context RIP here, this discrepancy expected and not having it can trigger anti-debug logic.
          return Dst;
        default: return AccessViolationAtUnknownAddress(); // An interrupt that programs may not raise
        }
      } else if (IsSegmentLoad<TReg>(ThreadCreationMutex, Rip)) {
        return AccessViolationAtUnknownAddress();
      } else {
        Dst.ExceptionCode = EXCEPTION_PRIV_INSTRUCTION;
        return Dst;
      }
    case FEXCore::X86State::X86_TRAPNO_OF: Dst.ExceptionCode = EXCEPTION_INT_OVERFLOW; return Dst;
    case FEXCore::X86State::X86_TRAPNO_PF:
      // A page-fault raised by an explicit break in JIT code is always an execute fault
      Dst.NumberParameters = 2;
      Dst.ExceptionInformation[0] = EXCEPTION_EXECUTE_FAULT;
      Dst.ExceptionInformation[1] = Fault.FaultAddress ? Fault.FaultAddress : Rip;
      return Dst;
    default: LogMan::Msg::EFmt("Unknown SIGSEGV trap: {}", Fault.TrapNo); break;
    }
    break;
  default: LogMan::Msg::EFmt("Unknown signal type: {}", Fault.Signal); break;
  }

  // Default to SIGILL
  Dst.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION;
  return Dst;
}

// With full SMC checks, compiled code reads an instruction's bytes before it runs it. A fault in that read, Rec of the
// access at HostPc, is the one the instruction's fetch takes on hardware, at its RIP Rip: [0] says execute, and [1] is
// the first byte that can't be fetched, the instruction's or the faulting page's first. A guard that read used up was
// the fetch's. Called before ApplyFetchFault, which then raises the fault or runs the instruction again.
static inline void ApplyCodeValidationFault(FEXCore::Context::Context& CTX, FEXCore::Core::InternalThreadState* Thread,
                                            EXCEPTION_RECORD& Rec, uint64_t HostPc, uint64_t Rip) {
  if ((Rec.ExceptionCode != EXCEPTION_ACCESS_VIOLATION && Rec.ExceptionCode != STATUS_GUARD_PAGE_VIOLATION) ||
      Rec.NumberParameters != 2 || Rec.ExceptionInformation[0] != EXCEPTION_READ_FAULT || !CTX.IsCodeValidationRead(Thread, HostPc)) {
    return;
  }
  Rec.ExceptionInformation[0] = EXCEPTION_EXECUTE_FAULT;
  Rec.ExceptionInformation[1] = std::max<uint64_t>(Rec.ExceptionInformation[1] & FEXCore::Utils::FEX_PAGE_MASK, Rip);
}

// The decoder stays out of guard pages, so executing one ends in the execute fault of a block that stopped there. Passes
// the fault in Rec, as returned by HandleGuestException, to Handle(Address), which takes the first byte that couldn't be
// fetched. Rec becomes the guard page's one exception if that's what Handle says, after which the guest's next attempt
// runs the code, or faults if the page isn't executable. Returns true if the thread must run the instruction again
// instead of raising Rec.
template<typename THandleFetchFault>
static inline bool ApplyFetchFault(EXCEPTION_RECORD& Rec, THandleFetchFault&& Handle) {
  if (Rec.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || Rec.NumberParameters != 2 || Rec.ExceptionInformation[0] != EXCEPTION_EXECUTE_FAULT) {
    return false;
  }

  switch (Handle(static_cast<uint64_t>(Rec.ExceptionInformation[1]))) {
  case InvalidationTracker::FetchFault::GuardPage: Rec.ExceptionCode = STATUS_GUARD_PAGE_VIOLATION; return false;
  case InvalidationTracker::FetchFault::Retry: return true;
  case InvalidationTracker::FetchFault::Raise: return false;
  }
  return false;
}
} // namespace FEX::Windows
