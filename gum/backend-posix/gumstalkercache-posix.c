/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>

GumStalkerCacheFsHandle
_gum_stalker_cache_fs_open (const gchar * path,
                            GumStalkerCacheFsMode mode)
{
  gint flags;

  switch (mode)
  {
    case GUM_STALKER_CACHE_FS_READ:
    case GUM_STALKER_CACHE_FS_EXECUTE:
      flags = O_RDONLY;
      break;
    case GUM_STALKER_CACHE_FS_UPDATE:
      flags = O_RDWR | O_CREAT;
      break;
    case GUM_STALKER_CACHE_FS_REPLACE:
    default:
      if (!_gum_stalker_cache_fs_remove (path))
        return GUM_STALKER_CACHE_FS_INVALID_HANDLE;
      flags = O_WRONLY | O_CREAT | O_EXCL;
      break;
  }

  return open (path, flags | O_CLOEXEC, 0600);
}

void
_gum_stalker_cache_fs_close (GumStalkerCacheFsHandle handle)
{
  close (handle);
}

void
_gum_stalker_cache_fs_lock (GumStalkerCacheFsHandle handle)
{
  flock (handle, LOCK_EX);
}

void
_gum_stalker_cache_fs_unlock (GumStalkerCacheFsHandle handle)
{
  flock (handle, LOCK_UN);
}

gboolean
_gum_stalker_cache_fs_read (GumStalkerCacheFsHandle handle,
                            gpointer buffer,
                            gsize size,
                            guint64 offset)
{
  return pread (handle, buffer, size, offset) == (gssize) size;
}

gboolean
_gum_stalker_cache_fs_write (GumStalkerCacheFsHandle handle,
                             gconstpointer buffer,
                             gsize size,
                             guint64 offset)
{
  return pwrite (handle, buffer, size, offset) == (gssize) size;
}

gboolean
_gum_stalker_cache_fs_query_size (GumStalkerCacheFsHandle handle,
                                  guint64 * size)
{
  struct stat st;

  if (fstat (handle, &st) != 0)
    return FALSE;

  *size = st.st_size;

  return TRUE;
}

gpointer
_gum_stalker_cache_fs_map (GumStalkerCacheFsHandle handle,
                           gsize size)
{
  gpointer data;

  data = mmap (NULL, size, PROT_READ, MAP_SHARED, handle, 0);
  if (data == MAP_FAILED)
    return NULL;

  return data;
}

void
_gum_stalker_cache_fs_unmap (gpointer data,
                             gsize size)
{
  munmap (data, size);
}

gpointer
_gum_stalker_cache_fs_map_private (GumStalkerCacheFsHandle handle,
                                   guint64 offset,
                                   gsize size,
                                   gpointer address,
                                   GumStalkerCacheView * view)
{
#ifdef HAVE_DARWIN
  return NULL;
#else
  gpointer data;

  view->base = NULL;
  view->size = 0;

  data = mmap (address, size, PROT_READ, MAP_PRIVATE | MAP_FIXED, handle,
      offset);

  return (data != MAP_FAILED) ? data : NULL;
#endif
}

gboolean
_gum_stalker_cache_fs_protect (gpointer address,
                               gsize size,
                               GumStalkerCacheFsAccess access)
{
  return mprotect (address, size, (access == GUM_STALKER_CACHE_FS_CODE)
      ? PROT_READ | PROT_EXEC
      : PROT_READ | PROT_WRITE) == 0;
}

void
_gum_stalker_cache_fs_patch_code (gpointer page,
                                  gsize page_size,
                                  guint32 * location,
                                  guint32 insn)
{
#ifdef HAVE_LINUX
  guint8 * copy;

  copy = mmap (NULL, page_size, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  memcpy (copy, page, page_size);
  *((guint32 *) (copy + ((guint8 *) location - (guint8 *) page))) = insn;
  __builtin___clear_cache ((gchar *) copy, (gchar *) copy + page_size);
  mprotect (copy, page_size, PROT_READ | PROT_EXEC);

  mremap (copy, page_size, page_size, MREMAP_MAYMOVE | MREMAP_FIXED, page);
#else
  mprotect (page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC);
  g_atomic_int_set ((gint *) location, insn);
  mprotect (page, page_size, PROT_READ | PROT_EXEC);
#endif
  __builtin___clear_cache ((gchar *) location, (gchar *) (location + 1));
}

gboolean
_gum_stalker_cache_fs_sync (GumStalkerCacheFsHandle handle)
{
#ifdef HAVE_DARWIN
# ifdef F_BARRIERFSYNC
  if (fcntl (handle, F_BARRIERFSYNC) == 0)
    return TRUE;
# endif
  if (fcntl (handle, F_FULLFSYNC) == 0)
    return TRUE;
  return fsync (handle) == 0;
#else
  return fdatasync (handle) == 0;
#endif
}

gboolean
_gum_stalker_cache_fs_remove (const gchar * path)
{
  return unlink (path) == 0 || errno == ENOENT;
}
