"""Give the desktop Turnip allocator one bounded chance to reclaim native BOs."""


def update(source):
    def replace(before, after):
        nonlocal source
        if source.count(before) != 1:
            raise ValueError(f'Expected one occurrence: {before}')
        source = source.replace(before, after)

    replace('   bool tunnel;\n', '   bool tunnel, desktop;\n')
    replace('   dw.open = true;\n', '''   dw.desktop = ace6_enum && open_type == ACE6_DESKTOP_RENDER_TYPE;
   dw.open = true;
''')
    replace('   uint64_t enqueued, reaped, pressure_waits;',
            '   uint64_t enqueued, reaped, pressure_waits;\n   unsigned pressure_reports;')

    replace('static VkResult\ndarwin_map_failure(', r'''/* The retire lock, VMA lock and connection lock are all released before
 * waiting. A transient pressure stall cannot hold up another allocator or
 * prevent the submitter from publishing the fence we are about to observe. */
static VkResult
darwin_reclaim_for_allocation(struct tu_device *dev, uint64_t size,
                              const char *path, bool *retry)
{
   auto *retire = (struct darwin_retire_state *)dev->darwin_retire;
   *retry = false;
   pthread_mutex_lock(&retire->lock);
   const uint64_t reaped = retire->reaped;
   VkResult result = darwin_reap_locked(dev, retire);
   const bool cached = result == VK_SUCCESS && darwin_cache_flush(dev, retire);
   result = retire->failure != VK_SUCCESS ? retire->failure : result;
   const unsigned pending = retire->count;
   const bool report = retire->pressure_reports < 12;
   if (report)
      ++retire->pressure_reports;
   *retry = result == VK_SUCCESS && (cached || retire->reaped != reaped);
   pthread_mutex_unlock(&retire->lock);

   if (report) {
      mtx_lock(&dev->vma_mutex);
      const struct rb_node *last = rb_tree_last(&retire->va.size);
      const uint64_t largest = last ? rb_node_data(struct darwin_va_hole, last, by_size)->size : 0;
      const uint64_t used = retire->va.used;
      mtx_unlock(&dev->vma_mutex);
      mesa_logw("ACE6 DESKTOP BO PRESSURE path=%s requested=%llu used=%llu limit=%llu largest=%llu pending=%u",
                path, (unsigned long long)size, (unsigned long long)used,
                (unsigned long long)dev->physical_device->va_size, (unsigned long long)largest, pending);
   }
   if (result != VK_SUCCESS || *retry || !pending)
      return result;

   pthread_mutex_lock(&dw.lock);
   const uint32_t fence = dw.last_fence;
   pthread_mutex_unlock(&dw.lock);
   if (!fence)
      return VK_SUCCESS;

   pthread_mutex_lock(&retire->lock);
   ++retire->pressure_waits;
   pthread_mutex_unlock(&retire->lock);
   result = dw_wait_fence_raw(dev, fence, os_time_get_nano() + 50000000);
   if (result == VK_TIMEOUT)
      return VK_SUCCESS;
   if (result != VK_SUCCESS)
      return result;
   pthread_mutex_lock(&retire->lock);
   result = darwin_reap_locked(dev, retire);
   *retry = result == VK_SUCCESS && retire->reaped != reaped;
   pthread_mutex_unlock(&retire->lock);
   if (*retry && report)
      mesa_logi("ACE6 DESKTOP BO RECLAIM path=%s fence=%u", path, fence);
   return result;
}

static bool
darwin_allocation_pressure(kern_return_t status)
{
   return status == kIOReturnNoMemory || status == kIOReturnNoResources ||
          status == kIOReturnNoSpace;
}

static VkResult
darwin_allocate_iova_with_reclaim(struct tu_device *dev, uint64_t size,
                                 uint64_t client_iova, enum tu_bo_alloc_flags flags,
                                 uint64_t *iova, const char *path)
{
   VkResult result = darwin_allocate_iova(dev, size, client_iova, flags, iova);
   if (!dw.desktop || result != VK_ERROR_OUT_OF_DEVICE_MEMORY)
      return result;
   bool retry = false;
   VkResult reclaimed = darwin_reclaim_for_allocation(dev, size, path, &retry);
   if (reclaimed != VK_SUCCESS)
      return reclaimed;
   return retry ? darwin_allocate_iova(dev, size, client_iova, flags, iova) : result;
}

static VkResult
darwin_map_failure(''')

    replace('''      if (result == VK_ERROR_OUT_OF_DEVICE_MEMORY && !flushed) {
         flushed = true;
         pthread_mutex_lock(&retire->lock);
         bool any = darwin_cache_flush(dev, retire);
         pthread_mutex_unlock(&retire->lock);
         if (any)
            continue;
      }''', '''      if (result == VK_ERROR_OUT_OF_DEVICE_MEMORY && !flushed) {
         flushed = true;
         bool retry = false;
         if (dw.desktop) {
            VkResult reclaimed = darwin_reclaim_for_allocation(dev, alloc_size, "bo-va", &retry);
            if (reclaimed != VK_SUCCESS)
               return reclaimed;
         } else {
            pthread_mutex_lock(&retire->lock);
            retry = darwin_cache_flush(dev, retire);
            pthread_mutex_unlock(&retire->lock);
         }
         if (retry)
            continue;
      }''')
    replace('''         if (!flushed) {   /* memory may be held by cached BOs */
            flushed = true;
            pthread_mutex_lock(&retire->lock);
            bool any = darwin_cache_flush(dev, retire);
            pthread_mutex_unlock(&retire->lock);
            if (any)
               continue;
         }''', '''         if (!flushed && (!dw.desktop || darwin_allocation_pressure(kr))) {
            flushed = true;
            bool retry = false;
            if (dw.desktop) {
               VkResult reclaimed = darwin_reclaim_for_allocation(dev, alloc_size, "bo-alloc", &retry);
               if (reclaimed != VK_SUCCESS)
                  return reclaimed;
            } else {
               pthread_mutex_lock(&retire->lock);
               retry = darwin_cache_flush(dev, retire);
               pthread_mutex_unlock(&retire->lock);
            }
            if (retry)
               continue;
         }''')
    replace('''   VkResult result = darwin_allocate_iova(dev, size, 0, TU_BO_ALLOC_NO_FLAGS, &iova);''',
            '''   VkResult result = darwin_allocate_iova_with_reclaim(dev, size, 0, TU_BO_ALLOC_NO_FLAGS,
                                                       &iova, "import-va");''')
    replace('''   VkResult result = darwin_allocate_iova(dev, size, client_iova,
                                          (flags & TU_SPARSE_VMA_REPLAYABLE) ? TU_BO_ALLOC_REPLAYABLE : TU_BO_ALLOC_NO_FLAGS,
                                          &out_vma->msm.iova);''',
            '''   VkResult result = darwin_allocate_iova_with_reclaim(
      dev, size, client_iova,
      (flags & TU_SPARSE_VMA_REPLAYABLE) ? TU_BO_ALLOC_REPLAYABLE : TU_BO_ALLOC_NO_FLAGS,
      &out_vma->msm.iova, "sparse-va");''')
    return source
