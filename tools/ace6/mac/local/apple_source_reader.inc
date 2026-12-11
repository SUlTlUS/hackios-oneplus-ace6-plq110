/* Host-only read adapter for inspecting the original APFS via the production APFS library.
 * Inside file_read(), ctx is a regular image descriptor opened read-only.
 * In pack mode the descriptor is used for logical size only; file_read never reads it. */
{
    const char *pack = getenv("PLQ_INPUT_BLOCKS");
    if (len == 0) return 0;
    if (off >= UINT64_C(9758048256) || len > UINT64_C(9758048256) - off) return EIO;
    if (!pack) {
        fprintf(stderr, "PLQREAD %llu %zu\n", (unsigned long long)off, len);
    } else {
        static FILE *blocks;
        static uint32_t map[1024], count, start;
        if (!blocks) {
            uint8_t h[64];
            blocks = fopen(pack, "rb");
            if (!blocks || fread(h,1,sizeof(h),blocks)!=sizeof(h) || memcmp(h,"PLQOSRC1",8)) return EIO;
            /* This host tool runs on little-endian macOS, as checked before compilation. */
            memcpy(&count,h+24,4); memcpy(&start,h+28,4);
            if (!count || count > 1024 || start != ((64 + count*4 + 4095) & ~4095u) ||
                fread(map,4,count,blocks)!=count) return EIO;
        }
        size_t done=0;
        while (done < len) {
            uint64_t pos = off+done;
            uint32_t k=(uint32_t)(pos/4096), lo=0, hi=count;
            while (lo<hi) { uint32_t mid=lo+(hi-lo)/2; if (map[mid]<k) lo=mid+1; else hi=mid; }
            if (lo==count || map[lo]!=k) { fprintf(stderr,"missing LBA %u\n",k); return EIO; }
            size_t sub=pos%4096, n=4096-sub; if (n>len-done) n=len-done;
            if (pread(fileno(blocks), (uint8_t*)buf+done, n, (off_t)start+(off_t)lo*4096+sub)!=(ssize_t)n) return EIO;
            done += n;
        }
        return 0;
    }
}
