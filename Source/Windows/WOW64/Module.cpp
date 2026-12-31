// SPDX-License-Identifier: MIT
/*
$info$
tags: Bin|WOW64
desc: Implements the WOW64 BT module API using FEXCore
$end_info$
*/

// Thanks to André Zwing, whose ideas from https://github.com/AndreRH/hangover this code is based upon

#include <FEXCore/fextl/fmt.h>
#include <FEXCore/fextl/vector.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/DiskCacheFileMapper.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Config/Config.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/Threads.h>
#include <FEXCore/Utils/Profiler.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/Utils/EnumOperators.h>
#include <FEXCore/Utils/EnumUtils.h>
#include <FEXCore/Utils/FPState.h>
#include <FEXCore/Utils/ArchHelpers/Arm64.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/Utils/SignalScopeGuards.h>

#include "Windows/Common/Allocator.h"
#include "Windows/Common/EnvironmentVariablesHandling.h"
#include "Windows/Common/FEXUnixLib.h"
#include "Windows/Common/HardwareTSO.h"
#include "Windows/Common/X87Context.h"
#include "Common/CallRetStack.h"
#include "Common/JITGuardPage.h"
#include "Common/Config.h"
#include "Common/Exception.h"
#include "Common/TSOHandlerConfig.h"
#include "Common/UnalignedAccess.h"
#include "Common/ImageTracker.h"
#include "Common/InvalidationTracker.h"
#include "Common/Threads.h"
#include "Common/OvercommitTracker.h"
#include "Common/CPUFeatures.h"
#include "Common/Logging.h"
#include "Common/Module.h"
#include "Common/CRT/CRT.h"
#include "Common/PortabilityInfo.h"
#include "Common/Handle.h"
#include "DummyHandlers.h"
#include "BTInterface.h"
#include "Windows/Common/SHMStats.h"

#include <algorithm>
#include <cstdint>
#include <type_traits>
#include <atomic>
#include <mutex>
#include <utility>
#include <unordered_map>
#include <ntstatus.h>
#include <windef.h>
#include <winternl.h>
#include <wine/debug.h>
#include <wine/unixlib.h>

struct TLS {
  // Slots of the 64-bit TEB below WOW64_TLS_MAX_NUMBER, which ntdll reserves in a WOW64 process, that no Wine code
  // writes. Slot 16 is not one of them: 64-bit ntdll keeps errno there (NTDLL_TLS_ERRNO).
  enum class Slot : size_t {
    ENTRY_CONTEXT = WOW64_TLS_MAX_NUMBER - 1,
    CONTROL_WORD = WOW64_TLS_MAX_NUMBER - 2,
    THREAD_STATE = WOW64_TLS_MAX_NUMBER - 5,
    CACHED_CALLRET_SP = WOW64_TLS_MAX_NUMBER - 4,
  };

  _TEB* TEB;

  explicit TLS(_TEB* TEB)
    : TEB(TEB) {}

  WOW64INFO& Wow64Info() const {
    return *reinterpret_cast<WOW64INFO*>(TEB->TlsSlots[WOW64_TLS_WOW64INFO]);
  }

  std::atomic<uint32_t>& ControlWord() const {
    // TODO: Change this when libc++ gains std::atomic_ref support
    return reinterpret_cast<std::atomic<uint32_t>&>(TEB->TlsSlots[FEXCore::ToUnderlying(Slot::CONTROL_WORD)]);
  }

  uint32_t* ControlWordAddress() const {
    return reinterpret_cast<uint32_t*>(&TEB->TlsSlots[FEXCore::ToUnderlying(Slot::CONTROL_WORD)]);
  }

  CONTEXT*& EntryContext() const {
    return reinterpret_cast<CONTEXT*&>(TEB->TlsSlots[FEXCore::ToUnderlying(Slot::ENTRY_CONTEXT)]);
  }

  FEXCore::Core::InternalThreadState*& ThreadState() const {
    return reinterpret_cast<FEXCore::Core::InternalThreadState*&>(TEB->TlsSlots[FEXCore::ToUnderlying(Slot::THREAD_STATE)]);
  }

  // This is used to work around user callback handling (see Wow64KiUserCallbackDispatcher in wine) unbalancing the
  // call-ret stace since user callbacks are returned from using a syscall that we can't really intercept.
  uint64_t& CachedCallRetSp() const {
    return reinterpret_cast<uint64_t&>(TEB->TlsSlots[FEXCore::ToUnderlying(Slot::CACHED_CALLRET_SP)]);
  }

  CHPE_V2_CPU_AREA_INFO*& CpuArea() const {
    return reinterpret_cast<__TEB*>(TEB)->ChpeV2CpuAreaInfo;
  }
};

struct FrontendThreadData {
  EXCEPTION_RECORD TmpRecord {};
  // The context in the thread's WOW64 CPU area, looked up once: Wine places the area at the top of the thread's 64-bit
  // stack when it creates the thread and never moves it, and the lookup is too slow for every syscall.
  WOW64_CONTEXT* WowContext {};
  bool InLockedRWXRead {};
  // Set while the thread processes the cross-process work, see ProcessCrossProcessWork
  bool InCrossProcessWork {};
  // Set from the first to the second notification around a syscall when the first one entered the syscall callback state
  bool NotifyEnteredSyscallCallback {};
  // Set from the first to the second notification around a syscall that takes code away, see NotifyAroundSyscall
  bool HoldsCodeLock {};
  FEX::Windows::InvalidationTracker::FaultRetry LastFetchRetry {};
  FEX::Windows::InvalidationTracker::FaultRetry LastWriteRetry {};
  FEX::Windows::UnalignedAccess UnalignedAccess {};
  // For the thread that terminates this one
  void* Heap {FEX::Windows::GetThreadHeap()};
  FEX::Windows::X87Context::Copy X87Registers {};
  // The untracked write of an NtWriteVirtualMemory in progress, see __wine_notify_memory_write
  bool InUntrackedWrite {};
  uint64_t UntrackedWriteAddress {};
  uint64_t UntrackedWriteSize {};
  // The range of the thread's last write Wine notified, whose flush kernelbase's WriteProcessMemory makes next, see
  // BTCpuFlushInstructionCache2
  uint64_t LastNotifiedWriteAddress {};
  uint64_t LastNotifiedWriteSize {};
  CHPE_V2_CPU_AREA_INFO CpuArea {};
  // The guest's FPCR rounding mode and flush to zero when the thread last left the JIT, with the x87 control word and
  // MXCSR at that time, see Context::RestoreGuestFPCR.
  struct {
    uint32_t FPCRBits {};
    uint32_t MXCSR {};
    uint16_t FCW {};
    bool Valid {};
  } GuestFPCR;

  // Takes over from the CPU area that BTCpuThreadInit set up for the thread: its syscall callback state, and a suspend
  // that Wine requested through its doorbell. The doorbell is read again once Wine sees only the new area.
  FrontendThreadData(const TLS& TLS) {
    RtlWow64GetCurrentCpuArea(nullptr, reinterpret_cast<void**>(&WowContext), nullptr);
    CpuArea.SuspendDoorbell = reinterpret_cast<ULONG*>(&TLS.ThreadState()->CurrentFrame->SuspendDoorbell);
    const auto* InitCpuArea = TLS.CpuArea();
    if (InitCpuArea) {
      CpuArea.InSyscallCallback = InitCpuArea->InSyscallCallback;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
    TLS.CpuArea() = &CpuArea;
    std::atomic_signal_fence(std::memory_order_seq_cst);
    if (InitCpuArea && *static_cast<volatile ULONG*>(InitCpuArea->SuspendDoorbell)) {
      *CpuArea.SuspendDoorbell = *InitCpuArea->SuspendDoorbell;
    }
  }
};

class WowSyscallHandler;

namespace {
namespace BridgeInstrs {
  // These directly jumped to by the guest to make system calls
  void* Syscall {};
  void* UnixCall {};
} // namespace BridgeInstrs

fextl::unique_ptr<FEXCore::Context::Context> CTX;
fextl::unique_ptr<FEX::DummyHandlers::DummySignalDelegator> SignalDelegator;
fextl::unique_ptr<WowSyscallHandler> SyscallHandler;
fextl::unique_ptr<FEX::Windows::StatAlloc> StatAllocHandler;

std::optional<FEX::Windows::InvalidationTracker> InvalidationTracker;
std::optional<FEX::Windows::CPUFeatures> CPUFeatures;
std::optional<FEX::Windows::OvercommitTracker> OvercommitTracker;
std::optional<FEX::Windows::ImageTracker> ImageTracker;
// Set before BTCpuProcessInit by a Wine that calls __wine_fix_memory_info after each query of the guest
bool WineFixesMemoryInfo {};

// With reduced precision x87, x87 arithmetic rounds by FPCR, see FPCRForControlWords.
bool X87ReducedPrecision {};

// The thread terminating the process, see BTCpuProcessTerm. Claimed with acquire-release, and cleared with release once
// TerminationSuspendedThreads is empty again.
std::atomic<DWORD> TerminatingThread {};
// Threads that BTCpuProcessTerm suspended, resumed again if the termination fails. Only the terminating thread uses it.
fextl::vector<HANDLE> TerminationSuspendedThreads;

// Waits until the thread is killed by the thread terminating the process, or until that termination fails. The wait is
// a syscall, in which Wine suspends the thread at once.
void WaitForTermination() {
  LARGE_INTEGER Timeout {.QuadPart = -100'000}; // 10ms
  while (TerminatingThread.load(std::memory_order_acquire)) {
    NtDelayExecution(FALSE, &Timeout);
  }
}

// Wine suspends a thread that is in the JIT (InSimulation) or a syscall callback cooperatively, where it holds no FEX
// locks, and any other thread immediately, wherever it is. The hooks that take FEX locks outside of the JIT enter the
// syscall callback state when they can, see EnterSyscallCallback.
bool IsSuspendCooperative() {
  const auto* CpuArea = TLS {NtCurrentTeb()}.CpuArea();
  return CpuArea && (CpuArea->InSimulation || CpuArea->InSyscallCallback);
}

// Outside of the JIT, FEX takes its locks with this mutex held, so once a thread has started terminating the process,
// any other thread outside of the JIT that takes the mutex waits for its end instead, holding no FEX locks. Recursive,
// since a fault on overcommitted memory takes it again in a thread that holds it. A nested lock never waits: the thread
// already holds the mutex, and waiting would keep it held.
class ThreadCreationMutexType final {
public:
  void lock() {
    const auto Self = GetCurrentThreadId();
    if (Owner.load(std::memory_order_relaxed) == Self) {
      Mutex.lock();
      ++Depth;
      return;
    }

    while (true) {
      Mutex.lock();
      const auto Terminating = TerminatingThread.load(std::memory_order_acquire);
      if (!Terminating || Terminating == Self || IsSuspendCooperative()) {
        Owner.store(Self, std::memory_order_relaxed);
        Depth = 1;
        return;
      }
      Mutex.unlock();
      WaitForTermination();
    }
  }

  void unlock() {
    if (--Depth == 0) {
      Owner.store(0, std::memory_order_relaxed);
    }
    Mutex.unlock();
  }

private:
  std::recursive_mutex Mutex;
  // The thread holding the mutex and how often, only changed by that thread
  std::atomic<DWORD> Owner {};
  uint32_t Depth {};
};

ThreadCreationMutexType ThreadCreationMutex;
// Map of TIDs to their FEX thread state, `ThreadCreationMutex` must be locked when accessing
std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*> Threads;

decltype(__wine_unix_call_dispatcher) WineUnixCall;

std::pair<NTSTATUS, TLS> GetThreadTLS(HANDLE Thread) {
  THREAD_BASIC_INFORMATION Info;
  const NTSTATUS Err = NtQueryInformationThread(Thread, ThreadBasicInformation, &Info, sizeof(Info), nullptr);
  return {Err, TLS {reinterpret_cast<_TEB*>(Info.TebBaseAddress)}};
}

TLS GetTLS() {
  return TLS {NtCurrentTeb()};
}

FrontendThreadData* GetFrontendThreadData(FEXCore::Core::InternalThreadState* Thread) {
  return static_cast<FrontendThreadData*>(Thread->FrontendPtr);
}

// The frontend data of the current thread, null until BTCpuThreadInit has set it up and after BTCpuThreadTerm
FrontendThreadData* GetCurrentFrontendThreadData() {
  const auto TLS = GetTLS();
  auto* Thread = TLS.CpuArea() ? TLS.ThreadState() : nullptr;
  return Thread ? GetFrontendThreadData(Thread) : nullptr;
}

WOW64_CONTEXT* GetWow64Context(FEXCore::Core::InternalThreadState* Thread) {
  return GetFrontendThreadData(Thread)->WowContext;
}

// Wine suspends a thread in a syscall callback cooperatively, as one in the JIT, and any other thread at once. Wine runs
// the ARM64EC notification hooks in a syscall callback, but wow64 calls the WOW64 ones outside of one. A thread suspended
// at once in such a hook can hold a FEX lock, such as the code invalidation mutex, that a thread in the JIT needs before
// it reaches the point where it suspends, and whoever waits for both suspends then waits forever. So the hooks that take
// FEX locks outside of the JIT enter the syscall callback state themselves. Returns whether this call entered it.
// No wait in the server may happen in that state: the server marks a thread suspended at once, and holds every wait of a
// suspended thread until it is resumed, so a thread with a deferred suspend that waits there never reaches the point
// where it takes the suspend. FEX's own locks are critical sections and SRW locks, which Wine waits for in the process
// (RtlWaitOnAddress). A wait for a handle goes to the server when msync is off, so code in that state must not wait for
// one, such as BTCpuProcessTerm waiting for its suspends.
bool EnterSyscallCallback() {
  auto* CpuArea = GetTLS().CpuArea();
  if (!CpuArea || CpuArea->InSimulation || CpuArea->InSyscallCallback) {
    return false;
  }
  CpuArea->InSyscallCallback = 1;
  return true;
}

// Leaves the syscall callback state if EnterSyscallCallback entered it, and takes a suspend requested meanwhile, as
// UnlockJITContext does for the JIT.
void LeaveSyscallCallback(bool Entered) {
  if (!Entered) {
    return;
  }
  CHPE_V2_CPU_AREA_INFO* CpuArea = GetTLS().CpuArea();
  CpuArea->InSyscallCallback = 0;
  if (*CpuArea->SuspendDoorbell) {
    CONTEXT ResumeContext;
    RtlCaptureContext(&ResumeContext);
    if (*CpuArea->SuspendDoorbell) {
      NtContinue(&ResumeContext, FALSE);
    }
  }
}

class ScopedSyscallCallback final {
public:
  explicit ScopedSyscallCallback(bool Enter = true)
    : Entered {Enter && EnterSyscallCallback()} {}
  ~ScopedSyscallCallback() {
    LeaveSyscallCallback(Entered);
  }
  ScopedSyscallCallback(const ScopedSyscallCallback&) = delete;
  ScopedSyscallCallback& operator=(const ScopedSyscallCallback&) = delete;

private:
  bool Entered;
};

// Set while a thread processes the cross-process work, with ThreadCreationMutex held. Wine takes all items off the list before
// it passes the first one on, so an empty list alone doesn't tell that the code they are about is gone.
UINT CrossProcessWorkRunning {};

// Wine's wow64 queues the memory notifications and instruction cache flushes that other processes make for this one,
// and a thread of this one processes them at its next syscall or compile. The two notifications around a syscall become
// two items there, which different threads can process, and when the queue is full Wine drops the work and has FEX flush
// all code instead, see BTCpuFlushInstructionCacheHeavy. Holding ThreadCreationMutex from the first to the second, as
// around a syscall of this process, could keep it held for long or for good, and orders nothing, as the other process
// makes its syscall without waiting for this one. So for queued items the first notification does nothing, and the
// mutex is only held while this thread processes what is on the list, which waits for nobody.
//
// Called on the ways into the JIT, which can be hot. Code that another process or the unix side wrote is dropped before
// anything runs that waited for the write.
void ProcessCrossProcessWork() {
  auto* List = reinterpret_cast<CROSS_PROCESS_WORK_LIST*>(GetTLS().Wow64Info().CrossProcessWorkList);
  if (!List || (!std::atomic_ref(List->WorkList.First).load(std::memory_order_acquire) &&
                !std::atomic_ref(CrossProcessWorkRunning).load(std::memory_order_acquire))) {
    return;
  }

  auto* Data = GetFrontendThreadData(GetTLS().ThreadState());
  const bool Prev = Data->InCrossProcessWork;
  Data->InCrossProcessWork = true;
  // Set before Wine empties the list, so whoever finds the list empty because of that finds this set, or the work done.
  // It then comes here too and waits for the mutex. A value left behind only costs the next one that way.
  {
    std::scoped_lock Lock(ThreadCreationMutex);
    std::atomic_ref(CrossProcessWorkRunning).store(1);
    Wow64ProcessPendingCrossProcessItems();
    std::atomic_ref(CrossProcessWorkRunning).store(0, std::memory_order_release);
  }
  Data->InCrossProcessWork = Prev;
}

// Handles a notification of a pair around a syscall, with Work done in the second one (After), see ProcessCrossProcessWork.
// Work's second argument says whether the notification is a queued one of another process.
// Around a syscall of this process, the thread stays in the syscall callback state from the first to the second.
// If TakesCodeAway returns true, which it does with ThreadCreationMutex held, the code invalidation mutex is held from the
// first notification to the end of Work, which gets true for that, see InvalidationTracker::ProtectTakesCodeAway. wow64
// only calls these hooks from its syscall thunks and FEX calls ntdll directly, so no compile is waited for by the thread
// running it, and a suspend or termination of the thread waits for the end of the second one. That is not done for queued
// items: the other process doesn't wait for this one, so it can't be held off by a lock here. Returns whether the first
// notification took the code invalidation mutex.
template<typename TakesCodeAwayFunc, typename WorkFunc>
bool NotifyAroundSyscall(BOOL After, TakesCodeAwayFunc&& TakesCodeAway, WorkFunc&& Work) {
  auto* Data = GetCurrentFrontendThreadData();
  if (Data && Data->InCrossProcessWork) {
    if (After) {
      Work(false, true);
    }
    return false;
  }

  if (!After) {
    if (Data) {
      Data->NotifyEnteredSyscallCallback = EnterSyscallCallback();
    }
    ThreadCreationMutex.lock();
    if (Data && TakesCodeAway()) {
      CTX->GetCodeInvalidationMutex().lock();
      Data->HoldsCodeLock = true;
      return true;
    }
  } else {
    const bool CodeLockHeld = Data && std::exchange(Data->HoldsCodeLock, false);
    Work(CodeLockHeld, false);
    if (CodeLockHeld) {
      CTX->GetCodeInvalidationMutex().unlock();
    }
    ThreadCreationMutex.unlock();
    if (Data) {
      LeaveSyscallCallback(std::exchange(Data->NotifyEnteredSyscallCallback, false));
    }
  }
  return false;
}

uint64_t GetWowTEB(void* TEB) {
  static constexpr size_t WowTEBOffsetMemberOffset {0x180c};
  return static_cast<uint64_t>(
    *reinterpret_cast<LONG*>(reinterpret_cast<uintptr_t>(TEB) + WowTEBOffsetMemberOffset) + reinterpret_cast<uint64_t>(TEB));
}

bool IsDispatcherAddress(uint64_t Address) {
  const auto& Config = SignalDelegator->GetConfig();
  return Address >= Config.DispatcherBegin && Address < Config.DispatcherEnd;
}

bool IsAddressInJit(uint64_t Address) {
  if (IsDispatcherAddress(Address)) {
    return true;
  }

  auto Thread = GetTLS().ThreadState();
  return Thread->CTX->IsAddressInCodeBuffer(Thread, Address);
}

void HandleImageMap(uint64_t Address, bool MainImage = false) {
  fextl::string ModulePath = FEX::Windows::GetSectionFilePath(Address);
  fextl::string ModuleName = fextl::string {FEX::Windows::BaseName(ModulePath)};
  InvalidationTracker->HandleImageMap(ModuleName, Address);
  ImageTracker->HandleImageMap(ModulePath, Address, MainImage);
}

void HandleImageUnmap(uint64_t Address, uint64_t Size) {
  ImageTracker->HandleImageUnmap(Address, Size);
}
} // namespace

namespace Context {
// Whether a change of the x87 control word or MXCSR from Old to New changes what FPCRForControlWords returns.
static bool FPCRControlWordsChanged(uint16_t OldFCW, uint32_t OldMXCSR, uint16_t NewFCW, uint32_t NewMXCSR) {
  return (X87ReducedPrecision && ((OldFCW ^ NewFCW) & 0xc00)) || ((OldMXCSR ^ NewMXCSR) & 0xe000);
}

// Returns FPCR with the rounding mode and flush to zero of the x87 control word FCW and MXCSR, combined as FXRSTOR
// does (see RestoreMXCSRState): MXCSR's rounding control, or with reduced precision x87, which rounds by FPCR as well,
// the x87 one when MXCSR asks for round to nearest. FZ follows MXCSR.FTZ. DAZ reaches FPCR.FIZ when the JIT is entered.
static uint64_t FPCRForControlWords(uint64_t FPCR, uint16_t FCW, uint32_t MXCSR) {
  // x86 orders the rounding modes nearest, down, up, toward zero, FPCR.RMode nearest, up, down, toward zero.
  static constexpr uint64_t RModeFromX86[4] = {0, 2, 1, 3};
  uint32_t RoundingControl = (MXCSR >> 13) & 3;
  if (RoundingControl == 0 && X87ReducedPrecision) {
    RoundingControl = (FCW >> 10) & 3;
  }
  const uint64_t FZ = (MXCSR >> 15) & 1;
  return (FPCR & ~((3ULL << 22) | (1ULL << 24))) | (RModeFromX86[RoundingControl] << 22) | (FZ << 24);
}

static constexpr uint64_t FPCRRoundingBits = (3ULL << 22) | (1ULL << 24); // RMode and FZ

static uint64_t ReadFPCR() {
  uint64_t FPCR;
  __asm volatile("mrs %[fpcr], fpcr" : [fpcr] "=r"(FPCR));
  return FPCR;
}

// Saves the guest's FPCR rounding mode and flush to zero as the thread leaves the JIT, with the control words they were
// set under, for RestoreGuestFPCR.
static void SaveGuestFPCR(FEXCore::Core::InternalThreadState* Thread, uint64_t FPCR) {
  auto* Data = GetFrontendThreadData(Thread);
  if (!Data) {
    return;
  }
  const auto& State = Thread->CurrentFrame->State;
  Data->GuestFPCR = {.FPCRBits = static_cast<uint32_t>(FPCR & FPCRRoundingBits), .MXCSR = State.mxcsr, .FCW = State.FCW, .Valid = true};
}

// Gives FPCR the guest's rounding mode and flush to zero as the thread enters the JIT. FPCR is what native code left
// there, such as the one of the entry context saved at an earlier entry after an exception a handler continued from, or
// the one restored when a kernel callback returns. While the x87 control word and MXCSR are the ones the thread left
// the JIT with, the bits saved then are the guest's own, set by the last of FLDCW, LDMXCSR and the like. A context that
// changed either one, through SetThreadContext or NtContinue, applies them as FXRSTOR does.
static void RestoreGuestFPCR(FEXCore::Core::InternalThreadState* Thread) {
  const auto& State = Thread->CurrentFrame->State;
  const auto* Data = GetFrontendThreadData(Thread);
  const uint64_t FPCR = ReadFPCR();
  uint64_t NewFPCR;
  if (Data && Data->GuestFPCR.Valid && !FPCRControlWordsChanged(Data->GuestFPCR.FCW, Data->GuestFPCR.MXCSR, State.FCW, State.mxcsr)) {
    NewFPCR = (FPCR & ~FPCRRoundingBits) | Data->GuestFPCR.FPCRBits;
  } else {
    NewFPCR = FPCRForControlWords(FPCR, State.FCW, State.mxcsr);
  }
  if (NewFPCR != FPCR) {
    __asm volatile("msr fpcr, %[fpcr]" ::[fpcr] "r"(NewFPCR));
  }
}

void LoadStateFromWowContext(FEXCore::Core::InternalThreadState* Thread) {
  auto& State = Thread->CurrentFrame->State;
  WOW64_CONTEXT* Context = GetWow64Context(Thread);

  // General register state

  State.gregs[FEXCore::X86State::REG_RAX] = Context->Eax;
  State.gregs[FEXCore::X86State::REG_RBX] = Context->Ebx;
  State.gregs[FEXCore::X86State::REG_RCX] = Context->Ecx;
  State.gregs[FEXCore::X86State::REG_RDX] = Context->Edx;
  State.gregs[FEXCore::X86State::REG_RSI] = Context->Esi;
  State.gregs[FEXCore::X86State::REG_RDI] = Context->Edi;
  State.gregs[FEXCore::X86State::REG_RBP] = Context->Ebp;
  State.gregs[FEXCore::X86State::REG_RSP] = Context->Esp;

  State.rip = Context->Eip;
  CTX->SetFlagsFromCompactedEFLAGS(Thread, Context->EFlags);

  State.es_idx = Context->SegEs & 0xffff;
  State.cs_idx = Context->SegCs & 0xffff;
  State.ss_idx = Context->SegSs & 0xffff;
  State.ds_idx = Context->SegDs & 0xffff;
  State.fs_idx = Context->SegFs & 0xffff;
  State.gs_idx = Context->SegGs & 0xffff;

  // The TEB is the only populated GDT entry by default
  auto GDT = State.GetSegmentFromIndex(State, (Context->SegFs & 0xffff));
  uint64_t WowTEB = GetWowTEB(NtCurrentTeb());
  State.SetGDTBase(GDT, WowTEB);
  State.SetGDTLimit(GDT, 0xF'FFFFU);
  State.fs_cached = WowTEB;
  State.es_cached = 0;
  State.cs_cached = 0;
  State.ss_cached = 0;
  State.ds_cached = 0;

  // Floating-point register state
  const auto* XSave = reinterpret_cast<XSAVE_FORMAT*>(Context->ExtendedRegisters);

  const __uint128_t* Ymm = nullptr;
  if ((Context->ContextFlags & CONTEXT_I386_XSTATE) == CONTEXT_I386_XSTATE) {
    auto ContextEx = reinterpret_cast<CONTEXT_EX*>(Context + 1);
    XSTATE* XState = reinterpret_cast<XSTATE*>(reinterpret_cast<char*>(ContextEx) + ContextEx->XState.Offset);
    static const __uint128_t ZeroYmm[8] {};
    Ymm = (XState->Mask & XSTATE_MASK_AVX) ? reinterpret_cast<__uint128_t*>(&XState->YmmContext) : ZeroYmm;
  }
  CTX->SetXMMRegistersFromState(Thread, reinterpret_cast<const __uint128_t*>(XSave->XmmRegisters), Ymm);

  State.FCW = XSave->ControlWord;
  // Exception flags are not kept, as in LDMXCSR.
  State.mxcsr = XSave->MxCsr & 0xffc0;
  RestoreGuestFPCR(Thread);
  State.flags[FEXCore::X86State::X87FLAG_IE_LOC] = XSave->StatusWord & 1;
  State.flags[FEXCore::X86State::X87FLAG_C0_LOC] = (XSave->StatusWord >> 8) & 1;
  State.flags[FEXCore::X86State::X87FLAG_C1_LOC] = (XSave->StatusWord >> 9) & 1;
  State.flags[FEXCore::X86State::X87FLAG_C2_LOC] = (XSave->StatusWord >> 10) & 1;
  State.flags[FEXCore::X86State::X87FLAG_C3_LOC] = (XSave->StatusWord >> 14) & 1;
  State.flags[FEXCore::X86State::X87FLAG_TOP_LOC] = (XSave->StatusWord >> 11) & 0b111;
  State.AbridgedFTW = XSave->TagWord;
  GetFrontendThreadData(Thread)->X87Registers.Load(
    State.mm, reinterpret_cast<const FEX::Windows::X87Context::RegisterFile&>(XSave->FloatRegisters),
    State.flags[FEXCore::X86State::X87FLAG_TOP_LOC], State.AbridgedFTW, State.FCW, X87ReducedPrecision);

  // If any of the debug register state changed then we need to invalidate.
  const bool Dr0Changed = (Context->Dr0 != State.Dr[0]) || ((Context->Dr7 ^ State.Dr7) & ((0b1111 << 16) | (0b11 << 0)));
  const bool Dr1Changed = (Context->Dr1 != State.Dr[1]) || ((Context->Dr7 ^ State.Dr7) & ((0b1111 << 20) | (0b11 << 2)));
  const bool Dr2Changed = (Context->Dr2 != State.Dr[2]) || ((Context->Dr7 ^ State.Dr7) & ((0b1111 << 24) | (0b11 << 4)));
  const bool Dr3Changed = (Context->Dr3 != State.Dr[3]) || ((Context->Dr7 ^ State.Dr7) & ((0b1111 << 28) | (0b11 << 6)));

  if (Dr0Changed || Dr1Changed || Dr2Changed || Dr3Changed) {
    std::scoped_lock Lock(ThreadCreationMutex);
    // Need to clear both context and state addresses if changed.
    // Only if the BP type was instruction class.
    if (Dr0Changed) {
      if (Context->Dr0 && ((Context->Dr7 >> 16) & 0b11) == 0) {
        InvalidationTracker->InvalidateAlignedInterval(Context->Dr0, 8, false);
      }

      if (State.Dr[0] && ((State.Dr7 >> 16) & 0b11) == 0) {
        InvalidationTracker->InvalidateAlignedInterval(State.Dr[0], 8, false);
      }
    }
    if (Dr1Changed) {
      if (Context->Dr1 && ((Context->Dr7 >> 20) & 0b11) == 0) {
        InvalidationTracker->InvalidateAlignedInterval(Context->Dr1, 8, false);
      }

      if (State.Dr[1] && ((State.Dr7 >> 20) & 0b11) == 0) {
        InvalidationTracker->InvalidateAlignedInterval(State.Dr[1], 8, false);
      }
    }
    if (Dr2Changed) {
      if (Context->Dr2 && ((Context->Dr7 >> 24) & 0b11) == 0) {
        InvalidationTracker->InvalidateAlignedInterval(Context->Dr2, 8, false);
      }

      if (State.Dr[2] && ((State.Dr7 >> 24) & 0b11) == 0) {
        InvalidationTracker->InvalidateAlignedInterval(State.Dr[2], 8, false);
      }
    }
    if (Dr3Changed) {
      if (Context->Dr3 && ((Context->Dr7 >> 28) & 0b11) == 0) {
        InvalidationTracker->InvalidateAlignedInterval(Context->Dr3, 8, false);
      }

      if (State.Dr[3] && ((State.Dr7 >> 28) & 0b11) == 0) {
        InvalidationTracker->InvalidateAlignedInterval(State.Dr[3], 8, false);
      }
    }
  }

  // Update context now that we have invalidated.
  State.Dr[0] = Context->Dr0;
  State.Dr[1] = Context->Dr1;
  State.Dr[2] = Context->Dr2;
  State.Dr[3] = Context->Dr3;
  State.Dr6 = Context->Dr6;
  State.Dr7 = Context->Dr7;
}

void StoreWowContextFromState(WOW64_CONTEXT* Context) {
  auto Thread = GetTLS().ThreadState();
  auto& State = Thread->CurrentFrame->State;

  // General register state

  Context->Eax = State.gregs[FEXCore::X86State::REG_RAX];
  Context->Ebx = State.gregs[FEXCore::X86State::REG_RBX];
  Context->Ecx = State.gregs[FEXCore::X86State::REG_RCX];
  Context->Edx = State.gregs[FEXCore::X86State::REG_RDX];
  Context->Esi = State.gregs[FEXCore::X86State::REG_RSI];
  Context->Edi = State.gregs[FEXCore::X86State::REG_RDI];
  Context->Ebp = State.gregs[FEXCore::X86State::REG_RBP];
  Context->Esp = State.gregs[FEXCore::X86State::REG_RSP];

  Context->Eip = State.rip;
  Context->EFlags = CTX->ReconstructCompactedEFLAGS(Thread, false, nullptr, 0);

  Context->SegEs = State.es_idx;
  Context->SegCs = State.cs_idx;
  Context->SegSs = State.ss_idx;
  Context->SegDs = State.ds_idx;
  Context->SegFs = State.fs_idx;
  Context->SegGs = State.gs_idx;

  // Floating-point register state

  auto* XSave = reinterpret_cast<XSAVE_FORMAT*>(Context->ExtendedRegisters);

  __uint128_t* Ymm = nullptr;
  if ((Context->ContextFlags & CONTEXT_I386_XSTATE) == CONTEXT_I386_XSTATE) {
    auto ContextEx = reinterpret_cast<CONTEXT_EX*>(Context + 1);
    XSTATE* XState = reinterpret_cast<XSTATE*>(reinterpret_cast<char*>(ContextEx) + ContextEx->XState.Offset);
    XState->Mask = XSTATE_MASK_AVX;
    Ymm = reinterpret_cast<__uint128_t*>(&XState->YmmContext);
  }
  CTX->ReconstructXMMRegisters(Thread, reinterpret_cast<__uint128_t*>(XSave->XmmRegisters), Ymm);
  auto& X87Registers = GetFrontendThreadData(Thread)->X87Registers.Store(State.mm, State.flags[FEXCore::X86State::X87FLAG_TOP_LOC],
                                                                         State.FCW, X87ReducedPrecision);
  memcpy(XSave->FloatRegisters, X87Registers, sizeof(X87Registers));

  XSave->ControlWord = FEXCore::FPState::ReconstructFCW(State.FCW);
  XSave->MxCsr = State.mxcsr;
  XSave->StatusWord = (State.flags[FEXCore::X86State::X87FLAG_TOP_LOC] << 11) | (State.flags[FEXCore::X86State::X87FLAG_C0_LOC] << 8) |
                      (State.flags[FEXCore::X86State::X87FLAG_C1_LOC] << 9) | (State.flags[FEXCore::X86State::X87FLAG_C2_LOC] << 10) |
                      (State.flags[FEXCore::X86State::X87FLAG_C3_LOC] << 14) | State.flags[FEXCore::X86State::X87FLAG_IE_LOC];
  XSave->TagWord = State.AbridgedFTW;

  Context->FloatSave.ControlWord = XSave->ControlWord;
  Context->FloatSave.StatusWord = XSave->StatusWord;
  Context->FloatSave.TagWord = FEXCore::FPState::ConvertFromAbridgedFTW(XSave->StatusWord, X87Registers, XSave->TagWord);
  for (size_t i = 0; i < std::size(X87Registers); ++i) {
    memcpy(&Context->FloatSave.RegisterArea[i * 10], X87Registers[i], 10);
  }
  Context->FloatSave.ErrorOffset = XSave->ErrorOffset;
  Context->FloatSave.ErrorSelector = XSave->ErrorSelector | (XSave->ErrorOpcode << 16);
  Context->FloatSave.DataOffset = XSave->DataOffset;
  Context->FloatSave.DataSelector = XSave->DataSelector;
  Context->FloatSave.Cr0NpxState = XSave->StatusWord | 0xffff0000;

  // Save the debug register state to the context.
  Context->Dr0 = State.Dr[0];
  Context->Dr1 = State.Dr[1];
  Context->Dr2 = State.Dr[2];
  Context->Dr3 = State.Dr[3];
  Context->Dr6 = State.Dr6;
  Context->Dr7 = State.Dr7;
}

void FlushThreadStateContext() {
  StoreWowContextFromState(GetWow64Context(GetTLS().ThreadState()));
}

void ReconstructThreadState(CONTEXT* Context) {
  const auto& Config = SignalDelegator->GetConfig();
  auto* Thread = GetTLS().ThreadState();
  auto& State = Thread->CurrentFrame->State;

  State.rip = CTX->RestoreRIPFromHostPC(Thread, Context->Pc);
  CTX->ReconstructX87State(Thread, Context->Pc, reinterpret_cast<const __uint128_t*>(Context->V), Context->Sp);
  CTX->ReconstructPendingVectors(Thread, Context->Pc, reinterpret_cast<const __uint128_t*>(Context->V), Context->Sp);

  // Spill all SRA GPRs
  for (size_t i = 0; i < Config.SRAGPRCount; i++) {
    State.gregs[i] = Context->X[Config.SRAGPRMapping[i]];
  }

  // Spill all SRA FPRs
  for (size_t i = 0; i < Config.SRAFPRCount; i++) {
    memcpy(State.xmm.sse.data[i], &Context->V[Config.SRAFPRMapping[i]], sizeof(__uint128_t));
  }

  // Spill EFlags
  uint32_t EFlags = CTX->ReconstructCompactedEFLAGS(Thread, true, Context->X, Context->Cpsr);
  CTX->SetFlagsFromCompactedEFLAGS(Thread, EFlags);
}

WOW64_CONTEXT* ReconstructWowContext(CONTEXT* Context) {
  if (!IsDispatcherAddress(Context->Pc)) {
    ReconstructThreadState(Context);
  }

  WOW64_CONTEXT* WowContext = GetWow64Context(GetTLS().ThreadState());
  StoreWowContextFromState(WowContext);
  return WowContext;
}

static std::optional<FEX::Windows::TSOHandlerConfig> HandlerConfig;

// If the access faults, Exception becomes the exception to raise for it, see UnalignedAccess::Handle
bool HandleUnalignedAccess(CONTEXT* Context, EXCEPTION_RECORD& Exception) {
  auto Thread = GetTLS().ThreadState();
  if (!Thread->CTX->IsAddressInCodeBuffer(Thread, Context->Pc)) {
    return false;
  }

  const auto Result = GetFrontendThreadData(Thread)->UnalignedAccess.Handle(*CTX, Thread, HandlerConfig->GetUnalignedHandlerType(),
                                                                            Context->Pc, &Context->X0, true, Exception);
  Context->Pc += Result.value_or(0);
  return Result.has_value();
}

void LockJITContext() {
  TLS TLS = GetTLS();
  FEX::Windows::HardwareTSO::EnsureOn(TLS.ThreadState()->CurrentFrame);
  TLS.CpuArea()->InSimulation = -1;
  LoadStateFromWowContext(TLS.ThreadState());
}

void UnlockJITContext() {
  CHPE_V2_CPU_AREA_INFO* CpuArea = GetTLS().CpuArea();
  CpuArea->InSimulation = 0;
  if (*CpuArea->SuspendDoorbell) {
    CONTEXT ResumeContext;
    RtlCaptureContext(&ResumeContext);
    if (*CpuArea->SuspendDoorbell) {
      NtContinue(&ResumeContext, FALSE);
    }
  }
}

// Makes the faulting context resume at the top of the dispatcher loop, reloading SRA from thread state, with
// ENTRY_FILL_SRA_SINGLE_INST_REG set to SingleInst. The loop top does not set sp, and a block's entry lowers it by the
// block's spill slots, so the context also gets back the sp the dispatcher entered the loop with. The thread state must
// have been reconstructed from the context first: that reads the spill slots.
static void ResumeAtLoopTop(CONTEXT* Context, bool SingleInst) {
  Context->Pc = SignalDelegator->GetConfig().AbsoluteLoopTopAddressFillSRA;
  Context->Sp = GetTLS().ThreadState()->CurrentFrame->ReturningStackLocation;
  Context->X1 = SingleInst; // ENTRY_FILL_SRA_SINGLE_INST_REG
}

bool HandleSuspendInterrupt(CONTEXT* Context) {
  if (!FEXCore::ArchHelpers::Arm64::HandleSuspendInterrupt(Context->Pc)) {
    return false;
  }

  // Interrupts only happen at the start of blocks and at backward branches, where the RIP entries give the instruction
  // the state belongs to, so the reconstructed state is accurate. Nothing runs past the brk: this resumes at the
  // dispatcher.
  ReconstructThreadState(Context);
  FlushThreadStateContext();

  SaveGuestFPCR(GetTLS().ThreadState(), Context->Fpcr);

  // Yield to the suspender
  UnlockJITContext();
  LockJITContext();
  // The suspender may have written the thread's code from another process. The dispatcher can find the old block without a
  // compile, which would do this.
  ProcessCrossProcessWork();

  // Resuming restores FPCR from Context, so give it the rounding mode and flush to zero LockJITContext gave FPCR, which
  // a context the suspender set may have changed.
  Context->Fpcr = static_cast<uint32_t>((Context->Fpcr & ~FPCRRoundingBits) | (ReadFPCR() & FPCRRoundingBits));

  // Adjust context to return to the dispatcher
  ResumeAtLoopTop(Context, false);
  return true;
}
} // namespace Context

namespace Exception {
// Raises the guest exception of Rec, or returns true if the thread must run the instruction again instead, see
// ApplyFetchFault. The caller then gets back into the dispatcher, with the thread state in the frame.
static bool RaiseException(FEXCore::Core::InternalThreadState* Thread, const PEXCEPTION_RECORD Rec, WOW64_CONTEXT* GuestContext,
                           FEXCore::Core::CpuStateFrame::SynchronousFaultDataStruct& Fault) {
  auto FrontendData = GetFrontendThreadData(Thread);
  BOOL FirstChance = TRUE;

  // Needs to be stored in not a stack-variable otherwise WINE can overwrite it on NtRaiseException.
  FrontendData->TmpRecord =
    FEX::Windows::HandleGuestException(ThreadCreationMutex, Fault, *Rec, GuestContext->Eip, GuestContext->Eax, GuestContext->Ecx, FirstChance);
  const bool Retry = FEX::Windows::ApplyFetchFault(FrontendData->TmpRecord, [FrontendData](uint64_t Address) {
    std::scoped_lock Lock(ThreadCreationMutex);
    return InvalidationTracker->HandleFetchFault(Address, FrontendData->LastFetchRetry);
  });
  if (Retry) {
    // The instruction had its single step already: as from a context a handler continues with, TF comes back blocked for it.
    CTX->SetFlagsFromCompactedEFLAGS(Thread, GuestContext->EFlags);
    return true;
  }

  if (FrontendData->TmpRecord.ExceptionCode == EXCEPTION_SINGLE_STEP) {
    GuestContext->EFlags &= ~(1 << FEXCore::X86State::RFLAG_TF_RAW_LOC);
  }
  // wow64.dll will handle adjusting PC in the dispatched context after a breakpoint

  Context::UnlockJITContext();
  NtRaiseException(&FrontendData->TmpRecord, GetTLS().EntryContext(), FirstChance);
  return false;
}

// Gets back into the dispatcher from a synchronous fault, at the top of its loop with the static registers filled from
// Frame, on Sp, the stack its blocks run on. The fault came from a block, so nothing else is on that stack.
__attribute__((naked)) static void EnterDispatcherFillSRA(FEXCore::Core::CpuStateFrame* Frame, uint64_t Sp, uint64_t LoopTop) {
  asm("mov sp, x1;"
      "mov x28, x0;" // STATE
      "mov x1, xzr;" // Clear ENTRY_FILL_SRA_SINGLE_INST_REG
      "br x2;");
}

[[noreturn]]
static void SynchronousExceptionHandler(FEXCore::Context::Context* CTX, FEXCore::Core::CpuStateFrame* Frame) {
  auto Thread = Frame->Thread;
  // The guest's handlers run on an entry context saved at an earlier entry into the JIT, see RestoreGuestFPCR.
  Context::SaveGuestFPCR(Thread, Context::ReadFPCR());
  WOW64_CONTEXT* WowContext = GetWow64Context(Thread);
  Context::StoreWowContextFromState(WowContext);

  EXCEPTION_RECORD Record = FEX::Windows::ReconstructExceptionRecordFromSynchronousFault(Frame->SynchronousFaultData);

  // wow64.dll will handle adjusting PC in the dispatched context after a breakpoint
  if (RaiseException(Thread, &Record, WowContext, Frame->SynchronousFaultData)) {
    FEX::Windows::HardwareTSO::EnsureOn(Frame);
    EnterDispatcherFillSRA(Frame, Frame->ReturningStackLocation, SignalDelegator->GetConfig().AbsoluteLoopTopAddressFillSRA);
  }

  ERROR_AND_DIE_FMT("This should always noreturn");
}
} // namespace Exception

// Calls a 1-argument function `Func` setting the parent unwind frame information to the given SP and PC
__attribute__((naked)) extern "C" uint64_t SEHFrameTrampoline1Args(void* Arg0, void* Func, uint64_t Sp, uint64_t Pc) {
  asm(".seh_proc SEHFrameTrampoline1Args;"
      "stp x2, x3, [sp, #-0x10]!;"
      ".seh_pushframe;"
      "stp x29, x30, [sp, #-0x10]!;"
      ".seh_save_fplr_x 16;"
      ".seh_endprologue;"
      "blr x1;"
      "ldp x29, x30, [sp], 0x20;"
      "ret;"
      ".seh_endproc;");
}

// Calls a 2-argument function `Func` setting the parent unwind frame information to the given SP and PC
__attribute__((naked)) extern "C" uint64_t SEHFrameTrampoline2Args(void* Arg0, void* Arg1, void* Func, uint64_t Sp, uint64_t Pc) {
  asm(".seh_proc SEHFrameTrampoline2Args;"
      "stp x3, x4, [sp, #-0x10]!;"
      ".seh_pushframe;"
      "stp x29, x30, [sp, #-0x10]!;"
      ".seh_save_fplr_x 16;"
      ".seh_endprologue;"
      "blr x2;"
      "ldp x29, x30, [sp], 0x20;"
      "ret;"
      ".seh_endproc;");
}

class WowSyscallHandler : public FEXCore::HLE::SyscallHandler, public FEXCore::Allocator::FEXAllocOperators {
public:
  WowSyscallHandler() = default;

  static bool IsAt(const FEXCore::Core::CpuStateFrame* Frame, const void* BridgeInstr) {
    return Frame->State.rip == static_cast<uint32_t>(reinterpret_cast<uintptr_t>(BridgeInstr));
  }

  static void HandleSyscallImpl(FEXCore::Core::CpuStateFrame* Frame) {
    const bool IsUnixCall = IsAt(Frame, BridgeInstrs::UnixCall);
    if (!IsUnixCall && !IsAt(Frame, BridgeInstrs::Syscall)) [[unlikely]] {
      // An INT 2Eh of the program's own, which is no system call in 32-bit code: Windows raises an illegal instruction
      // exception at it. The JIT can't tell the two apart, as a block from the disk cache can be used at any address
      // that has the same code.
      Frame->SynchronousFaultData = {
        .FaultToTopAndGeneratedException = true,
        .Signal = FEXCore::Core::FAULT_SIGILL,
        .TrapNo = FEXCore::X86State::X86_TRAPNO_UD,
      };
      Exception::SynchronousExceptionHandler(CTX.get(), Frame);
    }

    const uint32_t ReturnRIP = *(uint32_t*)(Frame->State.gregs[FEXCore::X86State::REG_RSP]); // Return address from the stack
    uint32_t ReturnRSP = Frame->State.gregs[FEXCore::X86State::REG_RSP] + 4;                 // Stack pointer after popping return address
    uint32_t ReturnRAX = 0;

    // Native code may change FPCR before the thread enters the JIT again, see RestoreGuestFPCR.
    Context::SaveGuestFPCR(Frame->Thread, Context::ReadFPCR());

    if (IsUnixCall) {
      struct StackLayout {
        unixlib_handle_t Handle;
        UINT32 ID;
        ULONG32 Args;
      }* StackArgs = reinterpret_cast<StackLayout*>(ReturnRSP);

      Frame->State.gregs[FEXCore::X86State::REG_RSP] = ReturnRSP + sizeof(StackLayout);
      Frame->State.rip = ReturnRIP;

      Context::FlushThreadStateContext();
      Context::UnlockJITContext();
      FEX::Windows::HardwareTSO::EnsureOff(Frame);
      ReturnRAX = static_cast<uint32_t>(WineUnixCall(StackArgs->Handle, StackArgs->ID, ULongToPtr(StackArgs->Args)));
      Context::LockJITContext();
      ProcessCrossProcessWork();
      Frame->State.gregs[FEXCore::X86State::REG_RAX] = ReturnRAX;
    } else {
      const uint32_t EntryRAX = Frame->State.gregs[FEXCore::X86State::REG_RAX];

      Frame->State.gregs[FEXCore::X86State::REG_RSP] = ReturnRSP;
      Frame->State.rip = ReturnRIP;

      Context::FlushThreadStateContext();
      // The cross-process work takes FEX locks, so process it while InSimulation is still set, as PreCompile does. Wine
      // keeps a single alert per thread, and these locks wait for it too. The guest code may have registered a wait for
      // the alert just before this syscall, as RtlWaitOnAddress does. Our Wine's ntdll hands an alert that a lock wait
      // took on to the thread's next wait outside the emulator only if InSimulation or InSyscallCallback was set during
      // the lock wait. A suspend requested meanwhile is taken in UnlockJITContext, and ThreadCreationMutex is taken even
      // while another thread terminates the process, as in PreCompile.
      ProcessCrossProcessWork();
      Context::UnlockJITContext();
      FEX::Windows::HardwareTSO::EnsureOff(Frame);
      ReturnRAX = static_cast<uint32_t>(Wow64SystemServiceEx(static_cast<UINT>(EntryRAX), reinterpret_cast<UINT*>(ReturnRSP + 4)));
      Context::LockJITContext();
      ProcessCrossProcessWork();
      Frame->State.gregs[FEXCore::X86State::REG_RAX] = ReturnRAX;
    }
  }

  void HandleSyscall(FEXCore::Core::CpuStateFrame* Frame) override {
    const auto TLS = GetTLS();
    // Stash the the context pointer on the stack, as Simulate can be called from this syscall handler which would overwrite it
    CONTEXT* EntryContext = TLS.EntryContext();
    // The same for the dispatcher's entry sp, where SynchronousExceptionHandler enters it again. The Simulate of a user
    // callback or APC stores its own and is left by a longjmp or an NtContinue, so nothing else puts this one back.
    const uint64_t ReturningStackLocation = Frame->ReturningStackLocation;
    // Call the syscall handler with unwind information pointing to Simulate as its caller
    SEHFrameTrampoline1Args(reinterpret_cast<void*>(Frame), reinterpret_cast<void*>(&HandleSyscallImpl), EntryContext->Sp, EntryContext->Pc);
    TLS.EntryContext() = EntryContext;
    Frame->ReturningStackLocation = ReturningStackLocation;
  }

  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t Address) override {
    return ImageTracker->LookupExecutableFileSection(Address);
  }

  void MarkGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) override {
    InvalidationTracker->ReprotectRWXIntervals(Start, Length);
  }

  void InvalidateGuestCodeRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) override {
    std::scoped_lock Lock(ThreadCreationMutex);
    InvalidationTracker->InvalidateAlignedInterval(Start, Length, false);
  }

  void MarkOvercommitRange(uint64_t Start, uint64_t Length) override {
    OvercommitTracker->MarkRange(Start, Length);
  }

  void UnmarkOvercommitRange(uint64_t Start, uint64_t Length) override {
    OvercommitTracker->UnmarkRange(Start, Length);
  }

  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) override {
    return InvalidationTracker->QueryExecutableRange(Address);
  }

  void PreCompile() override {
    ProcessCrossProcessWork();
  }

  uint32_t GetThreadID() override {
    return GetCurrentThreadId();
  }

  bool TakeFromEndedThread(uint32_t* Word, uint32_t Holder, uint32_t Owner) override {
    return FEX::Windows::TakeFromEndedThread(Word, Holder, Owner);
  }
};

void BTCpuProcessInit() {
  FEX::Windows::InitCRTProcess();
  FEX::Windows::SetupThreadHandlers();
  const auto ExecutablePath = FEX::Windows::GetExecutableFilePath();
  const auto ExecutableName = FEX::Windows::BaseName(ExecutablePath);
  FEX::Config::LoadConfig(fextl::string {ExecutableName}, _environ, FEX::ReadPortabilityInformation());
  FEXCore::Config::ReloadMetaLayer();
  FEX::Windows::Logging::Init();

  FEXCore::Config::Set(FEXCore::Config::CONFIG_INTERPRETER_INSTALLED, "0");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "0");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_APP_FILENAME, ExecutablePath);
  FEXCore::Config::Set(FEXCore::Config::CONFIG_APP_CONFIG_NAME, ExecutableName);

  FEXCore::Profiler::Init("", "");

  SignalDelegator = fextl::make_unique<FEX::DummyHandlers::DummySignalDelegator>();
  SyscallHandler = fextl::make_unique<WowSyscallHandler>();
  const auto NtDll = GetModuleHandleW(L"ntdll.dll");
  const bool IsWine = !!GetProcAddress(NtDll, "wine_get_version");
  OvercommitTracker.emplace(IsWine);

  FEX::Windows::Allocator::SetupHooks(NtDll);
  FEX::Windows::UnixLib::Init(NtDll);
  if (FEX::Windows::UnixLib::Available()) {
    FEXCore::DiskCache::SetFileMapper(FEX::Windows::UnixLib::MapFile);
  }
  if (FEX::Windows::UnixLib::JITWriteProtectSupported()) {
    FEX::Windows::Allocator::EnableJITWriteProtect();
  }

  {
    auto HostFeatures =
      FEX::Windows::CPUFeatures::FetchHostFeatures(IsWine, FEXCore::HostFeatures::HostTypeEnum::Wow64, FEX::Windows::UnixLib::GetPID());
    HostFeatures.SupportsHardwareTSO = FEX::Windows::HardwareTSO::Init();
    CTX = FEXCore::Context::Context::CreateNewContext(HostFeatures);
    CTX->SetCPUIDHostFeatures(FEX::Windows::FetchCPUIDFeatureRegisters());
  }

  CTX->SetSignalDelegator(SignalDelegator.get());
  CTX->SetSyscallHandler(SyscallHandler.get());
  CTX->InitCore();
  Context::HandlerConfig.emplace();
  InvalidationTracker.emplace(*CTX, Threads, WineFixesMemoryInfo);
  ImageTracker.emplace(*CTX, false);

  auto MainModule = reinterpret_cast<__TEB*>(NtCurrentTeb())->Peb->ImageBaseAddress;
  HandleImageMap(reinterpret_cast<uint64_t>(MainModule), true);

  auto NtDllX86 = reinterpret_cast<SYSTEM_DLL_INIT_BLOCK*>(GetProcAddress(NtDll, "LdrSystemDllInitBlock"))->ntdll_handle;
  HandleImageMap(NtDllX86);

  CPUFeatures.emplace(*CTX);

  // Allocate the syscall/unixcall trampolines in the lower 2GB of the address space
  SIZE_T Size = 4;
  void* Addr = nullptr;
  NtAllocateVirtualMemory(NtCurrentProcess(), &Addr, (1U << 31) - 1, &Size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
  InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(Addr), Size, PAGE_EXECUTE);
  *reinterpret_cast<uint32_t*>(Addr) = 0x2ecd2ecd;
  BridgeInstrs::Syscall = Addr;
  BridgeInstrs::UnixCall = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(Addr) + 2);

  const auto Sym = GetProcAddress(NtDll, "__wine_unix_call_dispatcher");
  if (Sym) {
    WineUnixCall = *reinterpret_cast<decltype(WineUnixCall)*>(Sym);
  }

  FEX::Windows::SetupEnvironmentVariableValues(NtDll);

  // wow64.dll will only initialise the cross-process queue if this is set
  GetTLS().Wow64Info().CpuFlags = WOW64_CPUFLAGS_SOFTWARE;

  FEX_CONFIG_OPT(ProfileStats, PROFILESTATS);
  FEX_CONFIG_OPT(StartupSleep, STARTUPSLEEP);
  FEX_CONFIG_OPT(StartupSleepProcName, STARTUPSLEEPPROCNAME);
  FEX_CONFIG_OPT(X87ReducedPrecisionConfig, X87REDUCEDPRECISION);
  X87ReducedPrecision = X87ReducedPrecisionConfig();

  if (IsWine && ProfileStats()) {
    StatAllocHandler = fextl::make_unique<FEX::Windows::StatAlloc>(FEXCore::SHMStats::AppType::WIN_WOW64);
  }

  if (StartupSleep() && (StartupSleepProcName().empty() || ExecutableName == StartupSleepProcName())) {
    LogMan::Msg::IFmt("[{}][{}] Sleeping for {} seconds", GetCurrentProcessId(), ExecutableName, StartupSleep());
    std::this_thread::sleep_for(std::chrono::seconds(StartupSleep()));
  }
}

// Wine calls this around NtTerminateProcess(0), which kills every other thread wherever it is before the caller runs the
// DLL detach routines. A thread killed while it holds a JIT lock, such as the lookup cache lock taken to compile or look
// up a block, leaves it held for good, and the caller hangs once it needs that lock. So suspend the other threads first,
// as BTCpuThreadTerm does for one thread, and pause FEX's own background threads. A call for another process, or for the
// current one by handle, which ends it without running more code in it, needs nothing.
void BTCpuProcessTerm(HANDLE Handle, BOOL After, ULONG Status) {
  if (Handle) {
    return;
  }

  if (After) {
    for (auto Thread : TerminationSuspendedThreads) {
      if (!NT_SUCCESS(Status)) {
        NtResumeThread(Thread, nullptr);
      }
      NtClose(Thread);
    }
    TerminationSuspendedThreads.clear();
    if (!NT_SUCCESS(Status)) {
      CTX->ResumeBackgroundThreads();
      TerminatingThread.store(0, std::memory_order_release);
    }
    return;
  }

  // Claimed before taking the mutex, so that a thread suspending this one in BTCpuThreadTerm from now on sees the claim,
  // and so that any other thread terminating the process at the same time waits here to be killed.
  const auto Self = GetCurrentThreadId();
  for (DWORD Expected = 0;
       !TerminatingThread.compare_exchange_strong(Expected, Self, std::memory_order_acq_rel, std::memory_order_acquire) && Expected != Self;
       Expected = 0) {
    WaitForTermination();
  }

  // The threads FEX knows are collected with the mutex held, in the syscall callback state, see EnterSyscallCallback.
  // Their suspends are requested and waited for once this thread has left that state and taken a suspend of it requested
  // meanwhile, see SuspendThreadsForTermination, outside of that state as the wait goes to the server without msync.
  fextl::vector<HANDLE> Candidates;
  {
    ScopedSyscallCallback Callback;
    std::scoped_lock Lock(ThreadCreationMutex);

    constexpr ACCESS_MASK Access = THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT;
    HANDLE Thread {};
    bool Keep {};
    HANDLE Next;
    while (!NtGetNextThread(NtCurrentProcess(), Thread, Access, 0, 0, &Next)) {
      if (Thread && !Keep) {
        NtClose(Thread);
      }
      Thread = Next;
      Keep = false;

      THREAD_BASIC_INFORMATION Info;
      if (NtQueryInformationThread(Thread, ThreadBasicInformation, &Info, sizeof(Info), nullptr)) {
        continue;
      }
      const auto ThreadTID = static_cast<DWORD>(reinterpret_cast<uintptr_t>(Info.ClientId.UniqueThread));
      if (ThreadTID == Self || !Threads.contains(ThreadTID)) {
        continue;
      }
      Candidates.push_back(Thread);
      Keep = true;
    }
    if (Thread && !Keep) {
      NtClose(Thread);
    }
  }

  // Without the mutex, which a thread in the JIT may need before it can suspend. A thread that starts after the claim
  // waits in BTCpuThreadInit, and one that ends meanwhile fails the suspend.
  TerminationSuspendedThreads =
    FEX::Windows::SuspendThreadsForTermination(Candidates, [](HANDLE Thread) { return RtlWow64SuspendThread(Thread, nullptr); });
  for (auto Thread : Candidates) {
    if (std::ranges::find(TerminationSuspendedThreads, Thread) == TerminationSuspendedThreads.end()) {
      NtClose(Thread);
    }
  }

  // With the guest threads stopped, a store the disk cache writer has in progress can finish. With a disk cache, this
  // waits for the writer's mutex outside of the syscall callback state. Our arm64 builds don't enable the disk cache, so
  // there is no writer and this takes no lock.
  CTX->PauseBackgroundThreads();
}

// The part of BTCpuThreadInit that runs with ThreadCreationMutex held
static void InitThreadLocked() {
  static constexpr size_t DefaultWow64CS {4};
  FEX::Windows::InitCRTThread();
  // An ended thread with this one's ID can have left the lock behind
  CTX->AbandonSplitLock();
  auto* Thread = CTX->CreateThread();

  // Default segment setup.
  auto Frame = Thread->CurrentFrame;
  auto NewSegments = new FEXCore::Core::CPUState::gdt_segment[32]();

  // Setup initial code-segment GDT
  auto& GDT = NewSegments[DefaultWow64CS];
  FEXCore::Core::CPUState::SetGDTBase(&GDT, 0);
  FEXCore::Core::CPUState::SetGDTLimit(&GDT, 0xF'FFFFU);
  GDT.L = 0; // L = Long Mode = 32-bit
  GDT.D = 1; // D = Default Operand Size = 32-bit
  // A present user code segment: execute/read and accessed, not a system descriptor
  GDT.Type = 0xB;
  GDT.S = 1;
  GDT.DPL = 3;
  GDT.P = 1;

  // The data segments Windows gives user code, 0x2b and 0x53 (the 32-bit TEB's, whose base the context sets): present
  // read/write data of DPL 3, which SS takes. An SS load of an entry left zero faults, as of the ones Windows has
  // there, the 64-bit code segment at 0x33 among them.
  for (const size_t Index : {5, 10}) {
    auto& Data = NewSegments[Index];
    Data.Type = 0x3;
    Data.S = 1;
    Data.DPL = 3;
    Data.P = 1;
  }

  Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = &NewSegments[0];
  // TODO: LDTs are currently unsupported, mirror them to GDT.
  Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = &NewSegments[0];
  // No LDT, so an LDT selector raises #GP.
  Frame->State.segment_array_entries[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = 0;

  Frame->State.cs_idx = DefaultWow64CS << 3;
  Frame->State.cs_cached = FEXCore::Core::CPUState::CalculateGDTBase(GDT);

  FEX::Windows::CallRetStack::InitializeThread(Thread);
  FEX::Windows::HardwareTSO::InitThread(Frame);

  Frame->Pointers.SynchronousExceptionHandler = reinterpret_cast<uintptr_t>(&Exception::SynchronousExceptionHandler);

  const auto TLS = GetTLS();
  TLS.ThreadState() = Thread;

  auto ThreadTID = GetCurrentThreadId();
  Thread->FrontendPtr = new FrontendThreadData(TLS);
  // Replaces the state of a thread another process terminated, whose TID this one can get
  Threads.insert_or_assign(ThreadTID, Thread);
  if (StatAllocHandler) {
    Thread->ThreadStats = StatAllocHandler->AllocateSlot(ThreadTID);
  }
}

void BTCpuThreadInit() {
  // Wine suspends a thread without a CPU area at once, which could leave ThreadCreationMutex held by a suspended thread.
  // So until FrontendThreadData sets up the thread's own area, the thread uses one on the stack and enters the syscall
  // callback state in it, see EnterSyscallCallback. Taking the mutex is then cooperative, so a thread that starts while
  // another thread terminates the process checks for that itself, and waits to be killed instead of entering the JIT.
  ULONG InitDoorbell {};
  CHPE_V2_CPU_AREA_INFO InitCpuArea {};
  InitCpuArea.SuspendDoorbell = &InitDoorbell;
  GetTLS().CpuArea() = &InitCpuArea;

  const auto Self = GetCurrentThreadId();
  bool Entered;
  while (true) {
    Entered = EnterSyscallCallback();
    ThreadCreationMutex.lock();
    const auto Terminating = TerminatingThread.load(std::memory_order_acquire);
    if (!Terminating || Terminating == Self) {
      break;
    }
    ThreadCreationMutex.unlock();
    LeaveSyscallCallback(Entered);
    WaitForTermination();
  }

  {
    std::scoped_lock Lock(std::adopt_lock, ThreadCreationMutex);
    InitThreadLocked();
  }
  // In the thread's own area by now
  LeaveSyscallCallback(Entered);
}

void BTCpuThreadTerm(HANDLE Thread, LONG ExitCode) {
  if (!FEX::Windows::ValidateHandleAccess(Thread, THREAD_TERMINATE)) {
    return;
  }

  auto ThreadDup = FEX::Windows::DupHandle(Thread, THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT);

  THREAD_BASIC_INFORMATION Info;
  if (auto Err = NtQueryInformationThread(*ThreadDup, ThreadBasicInformation, &Info, sizeof(Info), nullptr); Err) {
    return;
  }

  // A thread of another process has no state in this one to tear down.
  if (reinterpret_cast<uint64_t>(Info.ClientId.UniqueProcess) != GetCurrentProcessId()) {
    return;
  }

  LogMan::Msg::IFmt("Terminating {}", Info.ClientId.UniqueThread);
  const auto ThreadTID = reinterpret_cast<uint64_t>(Info.ClientId.UniqueThread);
  bool Self = ThreadTID == GetCurrentThreadId();
  // Set for a thread that another process has terminated. It can still be ending, or its TEB belong to a new thread by now.
  bool Ended = false;
  // Set for another thread that is stopped until it is killed
  bool Stopped = false;
  if (!Self) {
    CONTEXT TmpContext;
    // If we are suspending a thread that isn't ourselves, try to suspend it first so we know internal JIT locks aren't being held.
    const NTSTATUS SuspendStatus = RtlWow64SuspendThread(*ThreadDup, NULL);
    Ended = SuspendStatus == STATUS_ACCESS_DENIED;
    // This will wait for the thread to be suspended
    TmpContext.ContextFlags = CONTEXT_CONTROL;
    Stopped = NT_SUCCESS(NtGetContextThread(*ThreadDup, &TmpContext)) && NT_SUCCESS(SuspendStatus);

    // The target may be terminating the process, which it claimed before taking any FEX lock. It kills this thread, so
    // let it go on and wait for that, and try again if the termination fails.
    if (TerminatingThread.load(std::memory_order_acquire) == ThreadTID) {
      NtResumeThread(*ThreadDup, nullptr);
      WaitForTermination();
      return BTCpuThreadTerm(Thread, ExitCode);
    }
  }

  auto [Err, TLS] = GetThreadTLS(*ThreadDup);
  if (Err) {
    return;
  }

  // The teardown runs in the syscall callback state, see EnterSyscallCallback. The current thread's own CPU area goes away
  // in its teardown, so the thread switches to one on its stack first, which takes over a suspend requested through the
  // old one, as in BTCpuThreadInit. It drops that area once it holds no FEX locks any more.
  class TermCpuAreaSwitch final {
  public:
    TermCpuAreaSwitch(const ::TLS& TLS, bool Self)
      : TLS {TLS}
      , Own {Self ? TLS.CpuArea() : nullptr} {
      if (!Own) {
        return;
      }
      CpuArea.SuspendDoorbell = &Doorbell;
      std::atomic_signal_fence(std::memory_order_seq_cst);
      TLS.CpuArea() = &CpuArea;
      std::atomic_signal_fence(std::memory_order_seq_cst);
      if (*static_cast<volatile ULONG*>(Own->SuspendDoorbell)) {
        Doorbell = *Own->SuspendDoorbell;
      }
    }
    ~TermCpuAreaSwitch() {
      if (Own) {
        TLS.CpuArea() = TornDown ? nullptr : Own;
      }
    }
    TermCpuAreaSwitch(const TermCpuAreaSwitch&) = delete;
    TermCpuAreaSwitch& operator=(const TermCpuAreaSwitch&) = delete;

    bool TornDown {};

  private:
    ::TLS TLS;
    CHPE_V2_CPU_AREA_INFO* Own;
    ULONG Doorbell {};
    CHPE_V2_CPU_AREA_INFO CpuArea {};
  } AreaSwitch {TLS, Self};
  ScopedSyscallCallback Callback;

  {
    // Held for the whole teardown, which takes FEX locks outside of the JIT, see ThreadCreationMutexType
    std::scoped_lock Lock(ThreadCreationMutex);
    auto it = Threads.find(ThreadTID);
    if (it == Threads.end()) {
      // Thread already terminated
      return;
    }

    auto ThreadState = it->second;
    Threads.erase(it);
    if (StatAllocHandler) {
      StatAllocHandler->DeallocateSlot(ThreadState->ThreadStats);
    }

    // The readers of the slot take a null one for a thread without FEX state, see BTCpuResetToConsistentStateImpl
    if (!Ended) {
      TLS.ThreadState() = nullptr;
      if (!Self) {
        TLS.CpuArea() = nullptr;
      }
    }
    AreaSwitch.TornDown = true;
    // Terminated in the middle of an untracked write, see __wine_notify_memory_write
    if (const auto* FrontendData = GetFrontendThreadData(ThreadState); FrontendData->InUntrackedWrite) {
      InvalidationTracker->EndUntrackedWrite(FrontendData->UntrackedWriteAddress, FrontendData->UntrackedWriteSize);
    }
    void* const Heap = GetFrontendThreadData(ThreadState)->Heap;
    delete GetFrontendThreadData(ThreadState);

    // GDT and LDT are mirrored, only free one.
    delete[] ThreadState->CurrentFrame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT];

    FEX::Windows::CallRetStack::DestroyThread(ThreadState);
    CTX->DestroyThread(ThreadState);
    if (Stopped) {
      FEX::Windows::ReleaseStoppedThreadHeap(Heap);
    }
  }
  if (Self) {
    FEX::Windows::DeinitCRTThread();
  }
}

void* BTCpuGetBopCode() {
  return BridgeInstrs::Syscall;
}

void* __wine_get_unix_opcode() {
  return BridgeInstrs::UnixCall;
}

NTSTATUS BTCpuGetContext(HANDLE Thread, HANDLE Process, void* Unknown, WOW64_CONTEXT* Context) {
  return RtlWow64GetThreadContext(Thread, Context);
}

NTSTATUS BTCpuSetContext(HANDLE Thread, HANDLE Process, void* Unknown, WOW64_CONTEXT* Context) {
  return RtlWow64SetThreadContext(Thread, Context);
}

// .seh_pushframe doesn't restore the frame pointer, so if when unwinding from RtlCaptureContext an operation is used
// that sets SP from FP, the unwound SP value will be incorrect. Wrap RtlCaptureContext so the correct FP is immediately
// restored from the stack to prevent this.
__attribute__((naked)) void BTCpuSimulate() {
  asm(".seh_proc BTCpuSimulate;"
      "sub sp, sp, #0x390;"
      ".seh_stackalloc 0x390;"
      "stp x29, x30, [sp, #-0x10]!;"
      ".seh_save_fplr_x 16;"
      ".seh_endprologue;"
      "add x0, sp, #0x10;"
      "bl RtlCaptureContext;"
      "add x0, sp, #0x10;"
      "bl BTCpuSimulateImpl;"
      "ldp x29, x30, [sp], 0x10;"
      "add sp, sp, #0x390;"
      "ret;"
      ".seh_endproc;");
}

extern "C" void BTCpuSimulateImpl(CONTEXT* entry_context) {
  const auto TLS = GetTLS();
  TLS.EntryContext() = entry_context;
  TLS.CachedCallRetSp() = TLS.ThreadState()->CurrentFrame->State.callret_sp;

  Context::LockJITContext();
  ProcessCrossProcessWork();
  CTX->ExecuteThread(TLS.ThreadState());
  Context::UnlockJITContext();
}

NTSTATUS BTCpuSuspendLocalThread(HANDLE Thread, ULONG* Count) {
  return NtSuspendThread(Thread, Count);
}

// Returns true if exception dispatch should be halted and the execution context restored to Ptrs->Context
bool BTCpuResetToConsistentStateImpl(EXCEPTION_POINTERS* Ptrs) {
  auto* Context = Ptrs->ContextRecord;
  auto* Exception = Ptrs->ExceptionRecord;
  auto Thread = GetTLS().ThreadState();
  // A thread that never ran BTCpuThreadInit, such as one Wine runs on its 64-bit context, has no state here, and its
  // exceptions are not FEX's
  if (!Thread) {
    return false;
  }
  FEXCORE_PROFILE_ACCUMULATION(Thread, AccumulatedSignalTime);

  if (FEX::Windows::HandleFaultSafeCopyFault(InvalidationTracker ? &*InvalidationTracker : nullptr, *Exception, Context->Pc)) {
    return true;
  }

  if (FEX::Windows::IsDataAccessViolation(*Exception)) {
    const auto FaultAddress = static_cast<uint64_t>(Exception->ExceptionInformation[1]);
    // A fault outside of the JIT, in a syscall that writes guest memory for one, takes FEX locks below
    ScopedSyscallCallback Callback;

    if (FEX::Windows::CallRetStack::HandleAccessViolation(Thread, FaultAddress, Context->X25)) {
      return true;
    }

    if (OvercommitTracker) {
      // The tracker's lock is a FEX lock taken outside of the JIT here, see ThreadCreationMutexType
      std::unique_lock Lock(ThreadCreationMutex, std::defer_lock);
      if (!IsSuspendCooperative()) {
        Lock.lock();
      }
      if (OvercommitTracker->HandleAccessViolation(FaultAddress)) {
        return true;
      }
    }

    if (FEX::Windows::JITGuardPage::HandleJITGuardPage(Thread, reinterpret_cast<void*>(FaultAddress), Context->X,
                                                       reinterpret_cast<__uint128_t*>(Context->V), &Context->Pc)) {
      return true;
    }

    std::scoped_lock Lock(ThreadCreationMutex);
    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSMCCount, 1);
    auto* FrontendData = GetFrontendThreadData(Thread);
    if (InvalidationTracker->HandleRWXAccessViolation(Thread, Context->Pc, FaultAddress, FEX::Windows::IsWriteAccessViolation(*Exception),
                                                      FrontendData ? &FrontendData->LastWriteRetry : nullptr)) {
      // The write of a split atomic comes from FEX's emulation of it, not from the JIT
      const bool InAtomic = FrontendData && FrontendData->UnalignedAccess.IsProbing();
      const bool InlineSMC = (InAtomic || CTX->IsAddressInCodeBuffer(Thread, Context->Pc)) && !CTX->IsCurrentBlockSingleInst(Thread) &&
                             CTX->IsAddressInCurrentBlock(Thread, FaultAddress & FEXCore::Utils::FEX_PAGE_MASK, FEXCore::Utils::FEX_PAGE_SIZE);
      if (InlineSMC && InAtomic) {
        LogMan::Msg::DFmt("Handled inline self-modifying code of a split atomic: fault: {:X}", FaultAddress);
        FrontendData->UnalignedAccess.RestartBlock(Context->Pc, Context->Sp);
      } else if (InlineSMC) {
        Context::ReconstructThreadState(Context);
        LogMan::Msg::DFmt("Handled inline self-modifying code: pc: {:X} rip: {:X} fault: {:X}", Context->Pc,
                          Thread->CurrentFrame->State.rip, FaultAddress);

        // Adjust context to return to the dispatcher, forcing a single step
        Context::ResumeAtLoopTop(Context, true);
      } else {
        LogMan::Msg::DFmt("Handled self-modifying code: pc: {:X} fault: {:X}", Context->Pc, FaultAddress);
      }
      return true;
    }
  }

  if (Context->Pc == reinterpret_cast<uint64_t>(&FEXCore::Assert::ForcedAssert)) {
    LogMan::Msg::DFmt("FEX: Forced assert");
    NtTerminateProcess(NtCurrentProcess(), 0x42);
  }

  if (auto* FrontendData = GetFrontendThreadData(Thread);
      FrontendData && FrontendData->UnalignedAccess.HandleFault(*Exception, Context->Pc, Context->Sp)) {
    return true;
  }

  if (!IsAddressInJit(Context->Pc)) {
    return false;
  }

  if (Exception->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION && Context::HandleSuspendInterrupt(Context)) {
    LogMan::Msg::DFmt("Resumed from suspend");
    return true;
  }

  if (Exception->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION && FEXCore::ArchHelpers::Arm64::HandleDroppedReturnTarget(Thread, Context->Pc)) {
    Context::ReconstructThreadState(Context);
    LogMan::Msg::DFmt("Returned to a dropped block: pc: {:X} rip: {:X}", Context->Pc, Thread->CurrentFrame->State.rip);
    // The callers of the block were often dropped with it, and each return to one would take an exception
    FEX::Windows::CallRetStack::Reset(Thread);
    Context::ResumeAtLoopTop(Context, false);
    return true;
  }

  FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSIGBUSCount, 1);
  if (Exception->ExceptionCode == EXCEPTION_DATATYPE_MISALIGNMENT) {
    if (Context::HandleUnalignedAccess(Context, *Exception)) {
      LogMan::Msg::DFmt("Handled unaligned atomic: new pc: {:X}", Context->Pc);
      return true;
    }
    if (GetFrontendThreadData(Thread)->UnalignedAccess.RestartsBlock()) {
      // Inline self-modifying code, as for a store of the JIT above
      Context::ReconstructThreadState(Context);
      Context::ResumeAtLoopTop(Context, true);
      return true;
    }
  }

  LogMan::Msg::DFmt("Reconstructing context");

  // The guest's handlers run on an entry context saved at an earlier entry into the JIT, see RestoreGuestFPCR.
  Context::SaveGuestFPCR(Thread, Context->Fpcr);
  WOW64_CONTEXT* WowContext = Context::ReconstructWowContext(Context);

  LogMan::Msg::DFmt("pc: {:X} eip: {:X} code: {:X}", Context->Pc, WowContext->Eip, Exception->ExceptionCode);
  EXCEPTION_RECORD GuestException = *Exception;
  FEX::Windows::ApplyCodeValidationFault(*CTX, Thread, GuestException, Context->Pc, WowContext->Eip);
  if (Exception::RaiseException(Thread, &GuestException, WowContext, Thread->CurrentFrame->SynchronousFaultData)) {
    // The thread state is in the frame, so this only has to get back into the dispatcher, as for a suspend
    Context::ResumeAtLoopTop(Context, false);
    return true;
  }
  return false;
}

NTSTATUS BTCpuResetToConsistentState(EXCEPTION_POINTERS* Ptrs) {
  if (BTCpuResetToConsistentStateImpl(Ptrs)) {
    // Resuming JIT code does not pass through LockJITContext.
    if (auto Thread = GetTLS().ThreadState(); Thread && IsAddressInJit(Ptrs->ContextRecord->Pc)) {
      FEX::Windows::HardwareTSO::EnsureOn(Thread->CurrentFrame);
    }
    NtContinue(Ptrs->ContextRecord, FALSE);
  }

  return STATUS_SUCCESS;
}

// wow64 calls this for a flush of this process's own, and in the cross-process work for one another process queued.
// Only an own flush that isn't the one kernelbase's WriteProcessMemory makes after its write, of the range Wine just
// notified, tells that the writer of a view flushes, see InvalidationTracker::HandleWriterFlush. A queued one can be
// the flush of another process's WriteProcessMemory, which doesn't tell anything about the view's writer.
void BTCpuFlushInstructionCache2(const void* Address, SIZE_T Size) {
  ScopedSyscallCallback Callback;
  auto* Data = GetCurrentFrontendThreadData();
  bool WriterFlush = false;
  if (Data) {
    const bool OfNotifiedWrite =
      Data->LastNotifiedWriteAddress == reinterpret_cast<uint64_t>(Address) && Data->LastNotifiedWriteSize == static_cast<uint64_t>(Size);
    Data->LastNotifiedWriteAddress = 0;
    Data->LastNotifiedWriteSize = 0;
    WriterFlush = !Data->InCrossProcessWork && !OfNotifiedWrite;
  }

  std::scoped_lock Lock(ThreadCreationMutex);
  if (WriterFlush) {
    InvalidationTracker->HandleWriterFlush(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size));
  }
  InvalidationTracker->InvalidateAlignedInterval(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), false);
}

// Wine calls this with a null range, once it had no room for the work of another process
void BTCpuFlushInstructionCacheHeavy(const void*, SIZE_T) {
  ScopedSyscallCallback Callback;
  std::scoped_lock Lock(ThreadCreationMutex);
  InvalidationTracker->HandleLostWork();
}

void __wine_fix_memory_info(MEMORY_BASIC_INFORMATION* Info) {
  // Wine calls this once without a query, before BTCpuProcessInit, to say that it passes on every query this process
  // makes of its own memory
  if (!Info) {
    WineFixesMemoryInfo = true;
    return;
  }
  if (!InvalidationTracker || !GetTLS().ThreadState()) {
    return;
  }
  ScopedSyscallCallback Callback;
  InvalidationTracker->FixMemoryInfo(*Info);
}

// Wine calls this around NtWriteVirtualMemory into this process. The wineserver writes the memory, which faults on a page
// FEX trapped, so the pages are made writable for the write and code compiled from them meanwhile is dropped at its end,
// see BeginUntrackedWrite. A query reports such a page writable, so kernelbase's WriteProcessMemory doesn't protect it
// first.
void __wine_notify_memory_write(void* Address, SIZE_T Size, BOOL After) {
  auto* ThreadState = GetTLS().ThreadState();
  if (!InvalidationTracker || !ThreadState || !Address || !Size) {
    return;
  }

  auto* FrontendData = GetFrontendThreadData(ThreadState);
  if (After) {
    FrontendData->LastNotifiedWriteAddress = reinterpret_cast<uint64_t>(Address);
    FrontendData->LastNotifiedWriteSize = static_cast<uint64_t>(Size);
  }
  if (!After) {
    // The lookup takes IntervalsLock, a FEX lock, see EnterSyscallCallback
    if (ScopedSyscallCallback Callback; !InvalidationTracker->MayBeTrapped(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size))) {
      return;
    }
    // The thread stays in the syscall callback state until the second call, as around the syscalls of NotifyAroundSyscall,
    // so that a suspend during the write doesn't keep the range untracked
    FrontendData->NotifyEnteredSyscallCallback = EnterSyscallCallback();
    {
      std::scoped_lock Lock(ThreadCreationMutex);
      FrontendData->UntrackedWriteAddress = reinterpret_cast<uint64_t>(Address);
      FrontendData->UntrackedWriteSize = static_cast<uint64_t>(Size);
      FrontendData->InUntrackedWrite = InvalidationTracker->BeginUntrackedWrite(FrontendData->UntrackedWriteAddress, FrontendData->UntrackedWriteSize);
    }
    if (!FrontendData->InUntrackedWrite) {
      LeaveSyscallCallback(std::exchange(FrontendData->NotifyEnteredSyscallCallback, false));
    }
  } else if (FrontendData->InUntrackedWrite) {
    {
      std::scoped_lock Lock(ThreadCreationMutex);
      FrontendData->InUntrackedWrite = false;
      InvalidationTracker->EndUntrackedWrite(FrontendData->UntrackedWriteAddress, FrontendData->UntrackedWriteSize);
    }
    LeaveSyscallCallback(std::exchange(FrontendData->NotifyEnteredSyscallCallback, false));
  }
}

void BTCpuNotifyMemoryDirty(void* Address, SIZE_T Size) {
  ScopedSyscallCallback Callback;
  std::scoped_lock Lock(ThreadCreationMutex);
  InvalidationTracker->InvalidateAlignedInterval(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), false);
}

void BTCpuNotifyMemoryAlloc(void* Address, SIZE_T Size, ULONG Type, ULONG Prot, BOOL After, ULONG Status) {
  const bool CodeLockTaken = NotifyAroundSyscall(
    After,
    [&] { return InvalidationTracker->AllocTakesCodeAway(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), Type, Prot); },
    [&](bool CodeLockHeld, bool Queued) {
      // MEM_RESET(_UNDO) ignores the passed permissions.
      // MEM_RESERVE doesn't actually allow anything to use the memory.
      const bool WasSuccess = Status == STATUS_SUCCESS;
      const bool IsNotReset = (Type & (MEM_RESET | MEM_RESET_UNDO)) == 0;
      // (Type & MEM_COMMIT) = Need to track
      // (Type & (MEM_COMMIT | MEM_RESERVE)) = Need to track
      // (TYPE & MEM_RESERVE) = No need to track
      const bool IsNotReserveWithoutCommit = (Type & (MEM_COMMIT | MEM_RESERVE)) != MEM_RESERVE;
      if (WasSuccess && IsNotReset && IsNotReserveWithoutCommit) {
        if (Queued) {
          InvalidationTracker->HandleCrossProcessProtectNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), Prot);
        } else {
          InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), Prot,
                                                                  CodeLockHeld);
        }
      }
    });
  if (CodeLockTaken) {
    InvalidationTracker->UntrapForProtect(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size));
  }
}

void BTCpuNotifyMemoryProtect(void* Address, SIZE_T Size, ULONG NewProt, BOOL After, ULONG Status) {
  const bool CodeLockTaken = NotifyAroundSyscall(
    After,
    [&] { return InvalidationTracker->ProtectTakesCodeAway(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), NewProt); },
    [&](bool CodeLockHeld, bool Queued) {
      if (Status) {
        return;
      }
      if (Queued) {
        InvalidationTracker->HandleCrossProcessProtectNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), NewProt);
      } else {
        InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), NewProt,
                                                                CodeLockHeld);
      }
    });
  if (CodeLockTaken) {
    InvalidationTracker->UntrapForProtect(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size));
  }
}

void BTCpuNotifyMemoryFree(void* Address, SIZE_T Size, ULONG FreeType, BOOL After, ULONG Status) {
  NotifyAroundSyscall(
    After, [&] { return InvalidationTracker->FreeTakesCodeAway(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size)); },
    [&](bool CodeLockHeld, bool) {
      if (!Status) {
        InvalidationTracker->HandleMemoryFreeNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), CodeLockHeld);
      }
    });
}

NTSTATUS BTCpuNotifyMapViewOfSection(void* Unk1, void* Address, void* Unk2, SIZE_T Size, ULONG AllocType, ULONG Prot) {
  ScopedSyscallCallback Callback;
  std::scoped_lock Lock(ThreadCreationMutex);
  HandleImageMap(reinterpret_cast<uint64_t>(Address));
  return STATUS_SUCCESS;
}

// Only made for a syscall of this process, which stays in the syscall callback state from the first to the second
void BTCpuNotifyUnmapViewOfSection(void* Address, BOOL After, ULONG Status) {
  auto* Data = GetCurrentFrontendThreadData();
  if (!After) {
    if (Data) {
      Data->NotifyEnteredSyscallCallback = EnterSyscallCallback();
    }
    ThreadCreationMutex.lock();
    auto [Start, Size] = InvalidationTracker->InvalidateContainingSection(reinterpret_cast<uint64_t>(Address), true);
    if (Size) {
      HandleImageUnmap(Start, Size);
    }
  } else {
    InvalidationTracker->FinishSectionUnmap();
    ThreadCreationMutex.unlock();
    if (Data) {
      LeaveSyscallCallback(std::exchange(Data->NotifyEnteredSyscallCallback, false));
    }
  }
}

void BTCpuNotifyReadFile(HANDLE Handle, void* Address, SIZE_T Size, BOOL After, NTSTATUS Status) {
  auto* ThreadState = GetTLS().ThreadState();
  // A read into a NULL buffer or of no bytes writes no memory
  if (!InvalidationTracker || !ThreadState || !Address || !Size) {
    return;
  }

  // See arm64ec `BTCpu64NotifyReadFile` for why this like this.
  if (After && Status == STATUS_SUCCESS) {
    // The check takes IntervalsLock, a FEX lock, see EnterSyscallCallback
    ScopedSyscallCallback Callback;
    if (!InvalidationTracker->OverlapsExecutableInterval(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size))) {
      return;
    }
    std::scoped_lock Lock(ThreadCreationMutex);
    InvalidationTracker->InvalidateAlignedInterval(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), false);
  }
}

void BTCpuNotifyProcessExecuteFlagsChange(ULONG Flags) {
  ScopedSyscallCallback Callback;
  std::scoped_lock Lock(ThreadCreationMutex);
  InvalidationTracker->HandleProcessExecuteFlagsChange(Flags);
}

BOOLEAN WINAPI BTCpuIsProcessorFeaturePresent(UINT Feature) {
  return CPUFeatures->IsFeaturePresent(Feature) ? TRUE : FALSE;
}

void BTCpuUpdateProcessorInformation(SYSTEM_CPU_INFORMATION* Info) {
  CPUFeatures->UpdateInformation(Info);
}
