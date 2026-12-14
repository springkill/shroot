#pragma once
#include <malloc.h>

/* Static Shroot runtimes do not inherit the allocator policy that zygote gives
 * Android applications. With no decay interval, Bionic returns each freed
 * large block to the kernel immediately; every catalogue statement that opens
 * a SQLite temporary B-tree or statement journal then refaults its pages.
 * The policy is advisory: an allocator without it keeps its own behaviour. */
static inline void md_process_memory_policy(void) {
#if defined(__BIONIC__) && defined(M_DECAY_TIME)
    (void)mallopt(M_DECAY_TIME, 1);
#endif
}
