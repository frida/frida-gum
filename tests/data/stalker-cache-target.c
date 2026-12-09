/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

static int stalker_cache_target_counter;

#ifdef _WIN32
__declspec (dllexport)
#endif
int
stalker_cache_target_function (void)
{
  volatile int n = 10;
  int acc = 0;
  int i;

  for (i = 0; i != n; i++)
    acc = (acc * 3) ^ i;

  return acc;
}

#ifdef _WIN32
__declspec (dllexport)
#endif
int *
stalker_cache_target_get_counter (void)
{
  return &stalker_cache_target_counter;
}
