/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include <lzma.h>

#ifdef _WIN32
# define GUM_TEST_EXPORT __declspec (dllexport)
#else
# define GUM_TEST_EXPORT
#endif

typedef struct _WorkloadHeap WorkloadHeap;

struct _WorkloadHeap
{
  const lzma_allocator * backend;
  size_t n_blocks;
};

static void * workload_heap_alloc (void * opaque, size_t nmemb, size_t size);
static void workload_heap_free (void * opaque, void * ptr);

GUM_TEST_EXPORT int
stalker_workload_compress (const uint8_t * input,
                           size_t size,
                           uint32_t preset,
                           const lzma_allocator * backend,
                           uint32_t * checksum)
{
  WorkloadHeap heap = { backend, 0 };
  lzma_allocator allocator = { workload_heap_alloc, workload_heap_free, &heap };
  lzma_stream stream = LZMA_STREAM_INIT;
  lzma_ret ret;
  size_t capacity;
  uint8_t * output;

  stream.allocator = &allocator;

  ret = lzma_easy_encoder (&stream, preset, LZMA_CHECK_CRC64);
  if (ret != LZMA_OK)
    return ret;

  capacity = 2 * size;
  output = workload_heap_alloc (&heap, 1, capacity);

  stream.next_in = input;
  stream.avail_in = size;
  stream.next_out = output;
  stream.avail_out = capacity;

  ret = lzma_code (&stream, LZMA_FINISH);
  *checksum = lzma_crc32 (output, stream.total_out, 0);

  lzma_end (&stream);
  workload_heap_free (&heap, output);

  if (heap.n_blocks != 0)
    return LZMA_PROG_ERROR;

  return ret;
}

static void *
workload_heap_alloc (void * opaque,
                     size_t nmemb,
                     size_t size)
{
  WorkloadHeap * heap = opaque;
  void * ptr;

  ptr = heap->backend->alloc (heap->backend->opaque, nmemb, size);
  heap->n_blocks++;

  return ptr;
}

static void
workload_heap_free (void * opaque,
                    void * ptr)
{
  WorkloadHeap * heap = opaque;

  if (ptr == NULL)
    return;

  heap->backend->free (heap->backend->opaque, ptr);
  heap->n_blocks--;
}
