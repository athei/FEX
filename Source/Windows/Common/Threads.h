// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/fextl/vector.h>

#include <winternl.h>

namespace FEX::Windows {
void SetupThreadHandlers();

// Suspends the given threads with Suspend for a termination of the process by the current thread, waits until they have
// stopped, and returns the ones it suspended. See the definition. Suspend must be a FEX function: under ARM64EC, the
// address of an ntdll export is its x64 entry, which can't be called from here.
fextl::vector<HANDLE> SuspendThreadsForTermination(const fextl::vector<HANDLE>& Threads, NTSTATUS (*Suspend)(HANDLE));

// Replaces Holder in Word with Owner if Holder is the ID of a thread of this process that has ended, and returns whether it
// did. Only queries the server, as a thread whose suspend is deferred must not wait there.
bool TakeFromEndedThread(uint32_t* Word, uint32_t Holder, uint32_t Owner);
} // namespace FEX::Windows
