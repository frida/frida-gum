/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

int
gum_symbolutil_target_function (int n)
{
  volatile int a = n;

  return a * 3;
}
