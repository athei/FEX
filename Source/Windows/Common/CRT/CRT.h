// SPDX-License-Identifier: MIT
#pragma once

namespace FEX::Windows {
// Makes rpmalloc map its spans as aligned reservations. InitCRTProcess calls it before initializing rpmalloc.
void SetupRpmallocMapHook();
void InitCRTProcess();
void InitCRTThread();
void DeinitCRTThread();
// The allocator's heap of the current thread
void* GetThreadHeap();
// Gives the heap of a thread that is stopped and never runs again to the next new thread. A heap that the thread was
// stopped in the middle of changing is kept.
void ReleaseStoppedThreadHeap(void* Heap);
} // namespace FEX::Windows
