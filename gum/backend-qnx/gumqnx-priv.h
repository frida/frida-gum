/*
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_QNX_PRIV_H__
#define __GUM_QNX_PRIV_H__

#include "gummemory.h"

#if GLIB_SIZEOF_VOID_P == 8
# define ElfW(type) Elf64_##type
#else
# define ElfW(type) Elf32_##type
#endif

G_GNUC_INTERNAL GumPageProtection _gum_page_protection_from_posix (
    const gint flags);

#endif
