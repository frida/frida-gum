/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include <lzma.h>
#include <stdlib.h>

#ifdef _WIN32
# define GUM_TEST_EXPORT __declspec (dllexport)
#else
# define GUM_TEST_EXPORT
#endif

GUM_TEST_EXPORT int
stalker_workload_compress (const uint8_t * input,
                           size_t size,
                           uint32_t preset,
                           uint32_t * checksum)
{
  lzma_stream stream = LZMA_STREAM_INIT;
  lzma_ret ret;
  size_t capacity;
  uint8_t * output;

  ret = lzma_easy_encoder (&stream, preset, LZMA_CHECK_CRC64);
  if (ret != LZMA_OK)
    return ret;

  capacity = 2 * size;
  output = malloc (capacity);

  stream.next_in = input;
  stream.avail_in = size;
  stream.next_out = output;
  stream.avail_out = capacity;

  ret = lzma_code (&stream, LZMA_FINISH);
  *checksum = lzma_crc32 (output, stream.total_out, 0);

  lzma_end (&stream);
  free (output);

  return ret;
}
