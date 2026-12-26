// SPDX-License-Identifier: MIT
// rpmalloc, with heaps that another thread can take from a terminated one. The top CMakeLists.txt builds this file in
// place of rpmalloc.c, whose internals it uses, and fails if rpmalloc.c isn't the version checked for that.

#define rpmalloc unmarked_rpmalloc
#define rpcalloc unmarked_rpcalloc
#define rprealloc unmarked_rprealloc
#define rpaligned_alloc unmarked_rpaligned_alloc
#define rpmemalign unmarked_rpmemalign
#define rpposix_memalign unmarked_rpposix_memalign
#define rpfree unmarked_rpfree
#include <rpmalloc/rpmalloc.c>
#undef rpmalloc
#undef rpcalloc
#undef rprealloc
#undef rpaligned_alloc
#undef rpmemalign
#undef rpposix_memalign
#undef rpfree

// A thread can be stopped at any instruction, so its heap counts the calls it is in. rpmalloc has the field for a
// finalization state but doesn't use it. Only the heap's own thread writes it. The signal fences keep the compiler from
// moving accesses of the call out of the counted part. They are enough, as another thread only reads the count of a
// thread that has stopped, see FEXReleaseStoppedThreadHeap.
static inline heap_t* EnterHeap(void) {
  heap_t* Heap = get_thread_heap();
  ++Heap->finalize;
  atomic_signal_fence(memory_order_seq_cst);
  return Heap;
}

static inline void LeaveHeap(heap_t* Heap) {
  atomic_signal_fence(memory_order_seq_cst);
  --Heap->finalize;
}

void* rpmalloc(size_t Size) {
  heap_t* Heap = EnterHeap();
  void* Result = unmarked_rpmalloc(Size);
  LeaveHeap(Heap);
  return Result;
}

void* rpcalloc(size_t Count, size_t Size) {
  heap_t* Heap = EnterHeap();
  void* Result = unmarked_rpcalloc(Count, Size);
  LeaveHeap(Heap);
  return Result;
}

void* rprealloc(void* Ptr, size_t Size) {
  heap_t* Heap = EnterHeap();
  void* Result = unmarked_rprealloc(Ptr, Size);
  LeaveHeap(Heap);
  return Result;
}

void* rpaligned_alloc(size_t Alignment, size_t Size) {
  heap_t* Heap = EnterHeap();
  void* Result = unmarked_rpaligned_alloc(Alignment, Size);
  LeaveHeap(Heap);
  return Result;
}

void* rpmemalign(size_t Alignment, size_t Size) {
  heap_t* Heap = EnterHeap();
  void* Result = unmarked_rpmemalign(Alignment, Size);
  LeaveHeap(Heap);
  return Result;
}

int rpposix_memalign(void** Ptr, size_t Alignment, size_t Size) {
  heap_t* Heap = EnterHeap();
  const int Result = unmarked_rpposix_memalign(Ptr, Alignment, Size);
  LeaveHeap(Heap);
  return Result;
}

void rpfree(void* Ptr) {
  heap_t* Heap = EnterHeap();
  unmarked_rpfree(Ptr);
  LeaveHeap(Heap);
}

void* FEXGetThreadHeap(void) {
  heap_t* Heap = get_thread_heap();
  return Heap == global_heap_default ? NULL : Heap;
}

// The caller has suspended the thread and then read its context, which returns once the thread has stopped, so all that
// it stored before is visible here.
// With a count of 0 the heap is in the state between two calls, and only the thread itself goes on from there with what
// it read before, which it never does. Nothing else it can have been stopped in matters to the heap:
// - It doesn't hold rpmalloc's only lock, which guards the list of heaps. It takes it before FEX knows its heap, while
//   it starts, or after FEX has forgotten the thread, while it ends. It also takes it here when it terminates another
//   thread, but in the syscall callback state, in which Wine lets a thread finish before it suspends it.
// - A lock of FEX is held or free as before, whoever has the heap.
// - Other threads free blocks into the heap at any time, with a compare exchange on the free list of the page or of the
//   heap. They don't look at the owner for more than whether it is them, and the lists stay with the heap, so the next
//   owner takes the blocks from there.
void FEXReleaseStoppedThreadHeap(void* StoppedHeap) {
  heap_t* Heap = StoppedHeap;
  if (!Heap) {
    return;
  }
  // The owner is the TEB's address, which a new thread can get. It would take blocks of this heap for its own, also of
  // one that is kept.
  Heap->owner_thread = 0;
  if (!Heap->finalize) {
    heap_release(Heap);
  }
}
