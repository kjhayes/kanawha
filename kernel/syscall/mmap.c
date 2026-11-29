
#include <kanawha/assert.h>
#include <kanawha/fs/node.h>
#include <kanawha/irq.h>
#include <kanawha/kmalloc.h>
#include <kanawha/page_alloc.h>
#include <kanawha/proc/file_table.h>
#include <kanawha/proc/mmap.h>
#include <kanawha/proc/process.h>
#include <kanawha/ptree.h>
#include <kanawha/stddef.h>
#include <kanawha/string.h>
#include <kanawha/syscall.h>
#include <kanawha/types.h>
#include <kanawha/vmem.h>

#ifdef CONFIG_DEBUG_SYSCALL_MMAP
#define LOG(fmt, ...)                                                          \
    printk("PID(%ld) syscall_mmap: " fmt, process->id, ##__VA_ARGS__)
#else
#define LOG(...)
#endif

int
syscall_mmap(fd_t file,
             size_t file_offset,
             void __user *__user *where,
             size_t size,
             unsigned long mmap_flags)
{
    int res;

    if(size <= 0) {
        return -EINVAL;
    }

    struct process *process = current_process();

    void __user *requested;
    res =
        process_read_usermem(process, &requested, where, sizeof(void __user *));
    if(res)
    {
        wprintk("syscall_mmap: Failed to read requested address at %p from "
                "usermem (err=%s)\n",
                where,
                errnostr(res));
        return res;
    }

    LOG("file=%ld, file_offset=0x%lx, where=%p, *where=%p, size=0x%lx, "
        "flags=0x%lx\n",
        (sl_t)file,
        (ul_t)file_offset,
        (void *)where,
        (void *)requested,
        (ul_t)size,
        (ul_t)mmap_flags);

    uint8_t type = mmap_flags & 0b11;

    // Mis-aligned/Mis-sized Checks
    if(type != MMAP_ANON && (ptr_orderof(file_offset) < VMEM_MIN_PAGE_ORDER))
    {
        wprintk("syscall_mmap: file_offset is not aligned to the minimum vmem "
                "page size!\n");
        return -EINVAL;
    }
    if(ptr_orderof(size) < VMEM_MIN_PAGE_ORDER)
    {
        if(mmap_flags & MMAP_EXACT) {
            wprintk("syscall_mmap: size is not a multiple of the minimum "
                    "vmem page size with MMAP_EXACT set!\n");
            return -EINVAL;
        } else {
            // Round up to the minimum page size
            size_t mask = ((1ULL<<VMEM_MIN_PAGE_ORDER))-1;
            size = (size + mask) & ~mask;
        }
    }

    if(mmap_flags & MMAP_EXACT)
    {
        if(ptr_orderof(requested) < VMEM_MIN_PAGE_ORDER)
        {
            wprintk("syscall_mmap: virtual address is not aligned to the "
                    "minimum vmem page size!\n");
            return -EINVAL;
        }
        res = mmap_map_region_exact(process,
                                    file,
                                    file_offset,
                                    (uintptr_t)requested,
                                    size,
                                    mmap_flags);
        if(res)
        {
            wprintk("syscall_mmap: mmap_map_region_exact returned %s\n",
                    errnostr(res));
            return res;
        }
    }
    else
    { // The kernel can adjust the offset
        uintptr_t hint_offset = (uintptr_t)requested;
        res = mmap_map_region(process,
                              file,
                              file_offset,
                              &hint_offset,
                              size,
                              mmap_flags);
        if(res)
        {
            wprintk("syscall_mmap: mmap_map_region returned %s\n",
                    errnostr(res));
            return res;
        }

        // If the kernel modified the address,
        // we need to write the actual region base
        // back to usermem
        if(hint_offset != (uintptr_t)requested)
        {
            res = process_write_usermem(process,
                                        where,
                                        &hint_offset,
                                        sizeof(void __user *));
            if(res)
            {
                // TODO: this is tricky, it's not really possible
                // to undo the mapping at this point (especially
                // once we allow over-writing other mappings)
                wprintk("syscall_mmap: Successfully mapped "
                        "region, but failed "
                        "to write address back to user memory! "
                        "(err=%s)\n",
                        errnostr(res));
                return res;
            }
            //            if((uintptr_t)hint_offset !=
            //            (uintptr_t)requested) {
            //                LOG("re-mapped hint offset (%p) to
            //                (%p)\n",
            //                    (void*)requested,
            //                    (void*)hint_offset
            //                    );
            //            }
        }
    }

    res = vmem_flush_region(process->mmap->vmem_region);
    if(res)
    {
        eprintk("syscall_mmap: Failed to flush mmap region!\n");
        return res;
    }

    return 0;
}

int
syscall_munmap(void __user *mapping)
{
    int res;
    struct process *process = current_process();
    struct mmap *mmap = process->mmap;

    LOG("unmapping %p\n", mapping);

    DEBUG_ASSERT(KERNEL_ADDR(mmap));
    DEBUG_ASSERT(KERNEL_ADDR(process));
    if((uintptr_t)mapping >= mmap->vmem_region->size)
    {
        wprintk("syscall_munmap: mapping at (%p) would be outside of "
                "user-memory!\n");
        return -EINVAL;
    }

    res = mmap_unmap_region(process, (uintptr_t)mapping);
    if(res)
    {
        wprintk("syscall_munmap: PID(%ld) mapping=%p, mmap_unmap_region "
                "returned %s\n",
                (sl_t)process->id,
                (void *)mapping,
                errnostr(res));
        return res;
    }

    return 0;
}
