/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

static __thread unsigned char stalker_static_tls[STALKER_STATIC_TLS_SIZE]
    __attribute__ ((tls_model ("initial-exec"), aligned (8)));

unsigned char *
stalker_static_tls_get_block (void)
{
  return stalker_static_tls;
}

unsigned int
stalker_static_tls_get_size (void)
{
  return sizeof (stalker_static_tls);
}
