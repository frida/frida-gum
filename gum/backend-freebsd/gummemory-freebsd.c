/*
 * Copyright (C) 2022-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gummemory.h"

#include "gummemory-priv.h"
#include "gumprocess-priv.h"
#include "valgrind.h"

#include <sys/mman.h>
#ifdef HAVE_PROSPERO
# include <unistd.h>
# include <ps5/kernel.h>
#endif

typedef struct _GumFindRangeContext GumFindRangeContext;

struct _GumFindRangeContext
{
  GumAddress address;

  gboolean found;
  GumMemoryRange range;
  GumPageProtection protection;
};

static gboolean gum_memory_get_protection (gconstpointer address, gsize n,
    gsize * size, GumPageProtection * prot);
static gboolean gum_store_range_if_containing_address (
    const GumRangeDetails * details, GumFindRangeContext * ctx);
static gint gum_mprotect_pages (gpointer address, gsize size, gint prot);

gboolean
gum_memory_is_readable (gconstpointer address,
                        gsize len)
{
  gsize size;
  GumPageProtection prot;

  if (!gum_memory_get_protection (address, len, &size, &prot))
    return FALSE;

  return size >= len && (prot & GUM_PAGE_READ) != 0;
}

static gboolean
gum_memory_is_writable (gconstpointer address,
                        gsize len)
{
  gsize size;
  GumPageProtection prot;

  if (!gum_memory_get_protection (address, len, &size, &prot))
    return FALSE;

  return size >= len && (prot & GUM_PAGE_WRITE) != 0;
}

gboolean
gum_memory_query_region (gconstpointer address,
                         GumMemoryRange * range,
                         GumPageProtection * prot)
{
  GumFindRangeContext ctx;

  ctx.address = GUM_ADDRESS (address);
  ctx.found = FALSE;

  _gum_process_enumerate_ranges (GUM_PAGE_NO_ACCESS,
      (GumFoundRangeFunc) gum_store_range_if_containing_address, &ctx);

  if (!ctx.found)
    return FALSE;

  *range = ctx.range;
  *prot = ctx.protection;

  return TRUE;
}

guint8 *
gum_memory_read (gconstpointer address,
                 gsize len,
                 gsize * n_bytes_read)
{
  guint8 * result = NULL;
  gsize result_len = 0;
  gsize size;
  GumPageProtection prot;

  if (gum_memory_get_protection (address, len, &size, &prot)
      && (prot & GUM_PAGE_READ) != 0)
  {
    result_len = MIN (len, size);
    result = g_memdup (address, result_len);
  }

  if (n_bytes_read != NULL)
    *n_bytes_read = result_len;

  return result;
}

gboolean
_gum_memory_read_page_into (gconstpointer address,
                            gsize len,
                            guint8 * buffer)
{
  gsize readable_size;
  GumPageProtection prot;

  if (!gum_memory_get_protection (address, len, &readable_size, &prot) ||
      readable_size != len ||
      (prot & GUM_PAGE_READ) == 0)
    return FALSE;

  memcpy (buffer, address, len);

  return TRUE;
}

gboolean
gum_memory_write (gpointer address,
                  const guint8 * bytes,
                  gsize len)
{
  gboolean success = FALSE;

  if (gum_memory_is_writable (address, len))
  {
    memcpy (address, bytes, len);
    success = TRUE;
  }

  return success;
}

gboolean
gum_memory_can_remap_writable (void)
{
  return FALSE;
}

gboolean
gum_memory_can_alias_writable (void)
{
  return FALSE;
}

gpointer
gum_memory_try_remap_writable_pages (gpointer first_page,
                                     guint n_pages)
{
  return NULL;
}

void
gum_memory_dispose_writable_pages (gpointer first_page,
                                   guint n_pages)
{
}

gboolean
gum_try_mprotect (gpointer address,
                  gsize size,
                  GumPageProtection prot)
{
  gsize page_size;
  gpointer aligned_address;
  gsize aligned_size;
  gint posix_prot;
  gint result;

  g_assert (size != 0);

  page_size = gum_query_page_size ();
  aligned_address = GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (address) & ~(page_size - 1));
  aligned_size =
      (1 + ((address + size - 1 - aligned_address) / page_size)) * page_size;

  if (_gum_memory_is_protection_hooked ())
    return _gum_memory_protect_via_hooks (aligned_address, aligned_size, prot);

  posix_prot = _gum_page_protection_to_posix (prot);

  result = gum_mprotect_pages (aligned_address, aligned_size, posix_prot);

  return result == 0;
}

void
gum_clear_cache (gpointer address,
                 gsize size)
{
  msync (address, size, MS_INVALIDATE);
  __builtin___clear_cache (address, address + size);

  VALGRIND_DISCARD_TRANSLATIONS (address, size);
}

static gboolean
gum_memory_get_protection (gconstpointer address,
                           gsize n,
                           gsize * size,
                           GumPageProtection * prot)
{
  GumFindRangeContext ctx;

  if (size == NULL || prot == NULL)
  {
    gsize ignored_size;
    GumPageProtection ignored_prot;

    return gum_memory_get_protection (address, n,
        (size != NULL) ? size : &ignored_size,
        (prot != NULL) ? prot : &ignored_prot);
  }

  if (n > 1)
  {
    gboolean success;
    gsize page_size, start_page, end_page, cur_page;

    page_size = gum_query_page_size ();

    start_page = GPOINTER_TO_SIZE (address) & ~(page_size - 1);
    end_page = (GPOINTER_TO_SIZE (address) + n - 1) & ~(page_size - 1);

    success = gum_memory_get_protection (GSIZE_TO_POINTER (start_page), 1, NULL,
        prot);
    if (success)
    {
      *size = page_size - (GPOINTER_TO_SIZE (address) - start_page);
      for (cur_page = start_page + page_size;
          cur_page != end_page + page_size;
          cur_page += page_size)
      {
        GumPageProtection cur_prot;

        if (gum_memory_get_protection (GSIZE_TO_POINTER (cur_page), 1, NULL,
            &cur_prot) && (cur_prot != GUM_PAGE_NO_ACCESS ||
            *prot == GUM_PAGE_NO_ACCESS))
        {
          *size += page_size;
          *prot &= cur_prot;
        }
        else
        {
          break;
        }
      }
      *size = MIN (*size, n);
    }

    return success;
  }

  ctx.address = GUM_ADDRESS (address);
  ctx.found = FALSE;

  _gum_process_enumerate_ranges (GUM_PAGE_NO_ACCESS,
      (GumFoundRangeFunc) gum_store_range_if_containing_address, &ctx);

  if (ctx.found)
  {
    *size = 1;
    *prot = ctx.protection;
  }

  return ctx.found;
}

static gboolean
gum_store_range_if_containing_address (const GumRangeDetails * details,
                                       GumFindRangeContext * ctx)
{
  gboolean proceed = TRUE;

  if (GUM_MEMORY_RANGE_INCLUDES (details->range, ctx->address))
  {
    ctx->found = TRUE;
    ctx->range = *details->range;
    ctx->protection = details->protection;

    proceed = FALSE;
  }

  return proceed;
}

static gint
gum_mprotect_pages (gpointer address,
                    gsize size,
                    gint prot)
{
#ifdef HAVE_PROSPERO
  return kernel_mprotect (getpid (), GPOINTER_TO_SIZE (address), size, prot);
#else
  return mprotect (address, size, prot);
#endif
}
