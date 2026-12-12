/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#if defined (HAVE_DARWIN)
# include "gum/gumdarwin.h"
#elif defined (HAVE_LINUX)
# include "backend-linux/gumlinux-priv.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#ifdef HAVE_PROSPERO
# include <ps5/kernel.h>
#endif

#ifdef HAVE_PROSPERO
# define GUM_PROTECT_PAGES(address, size, prot) \
    kernel_mprotect (getpid (), GPOINTER_TO_SIZE (address), size, prot)
#else
# define GUM_PROTECT_PAGES mprotect
#endif

static gboolean gum_system_maps_files_executable (
    GumStalkerCacheFsHandle handle);
static gboolean gum_probe_executable_mapping (GumStalkerCacheFsHandle handle);
#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
static void gum_swap_in_page (gpointer copy, gpointer page, gsize page_size);
#endif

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

#ifdef HAVE_DARWIN

gboolean
_gum_stalker_cache_fs_attach_signature (GumStalkerCacheFsHandle handle,
                                        guint64 offset,
                                        gsize size)
{
  fsignatures_t signatures;

  signatures.fs_file_start = 0;
  signatures.fs_blob_start = GSIZE_TO_POINTER (offset);
  signatures.fs_blob_size = size;

  return fcntl (handle, F_ADDFILESIGS_RETURN, &signatures) == 0;
}

#endif

gpointer
_gum_stalker_cache_fs_map_private (GumStalkerCacheFsHandle handle,
                                   guint64 offset,
                                   gsize size,
                                   gpointer address,
                                   GumStalkerCacheView * view)
{
  gpointer data;

  view->base = NULL;
  view->size = 0;

#ifdef HAVE_DARWIN
  if (_gum_stalker_cache_runs_translated ())
    return NULL;
#endif

  if (!gum_system_maps_files_executable (handle))
    return NULL;

  data = mmap (address, size, PROT_READ, MAP_PRIVATE | MAP_FIXED, handle,
      offset);

  return (data != MAP_FAILED) ? data : NULL;
}

static gboolean
gum_system_maps_files_executable (GumStalkerCacheFsHandle handle)
{
  static gsize verdict = 0;

  if (g_once_init_enter (&verdict))
  {
    g_once_init_leave (&verdict,
        gum_probe_executable_mapping (handle) ? 1 : 2);
  }

  return verdict == 1;
}

static gboolean
gum_probe_executable_mapping (GumStalkerCacheFsHandle handle)
{
  const gsize page_size = gum_query_page_size ();
  gpointer page;
  gboolean executable;

  page = mmap (NULL, page_size, PROT_READ, MAP_PRIVATE, handle, 0);
  if (page == MAP_FAILED)
    return FALSE;

  executable = GUM_PROTECT_PAGES (page, page_size, PROT_READ | PROT_EXEC) == 0;

  munmap (page, page_size);

  return executable;
}

gboolean
_gum_stalker_cache_fs_protect (gpointer address,
                               gsize size,
                               GumStalkerCacheFsAccess access)
{
  return GUM_PROTECT_PAGES (address, size,
      (access == GUM_STALKER_CACHE_FS_CODE)
          ? PROT_READ | PROT_EXEC
          : PROT_READ | PROT_WRITE) == 0;
}

void
_gum_stalker_cache_fs_patch_code (gpointer page,
                                  gsize page_size,
                                  const GumStalkerCacheCodePatch * patches,
                                  guint n_patches)
{
  guint i;
#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
  guint8 * copy;

  copy = mmap (NULL, page_size, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  memcpy (copy, page, page_size);
  for (i = 0; i != n_patches; i++)
  {
    const GumStalkerCacheCodePatch * patch = &patches[i];

    *((guint32 *) (copy + ((guint8 *) patch->location - (guint8 *) page))) =
        patch->value;
  }
  gum_clear_cache (copy, page_size);
  mprotect (copy, page_size, PROT_READ | PROT_EXEC);

  gum_swap_in_page (copy, page, page_size);
#else
  GUM_PROTECT_PAGES (page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC);
  for (i = 0; i != n_patches; i++)
    g_atomic_int_set ((gint *) patches[i].location, patches[i].value);
  GUM_PROTECT_PAGES (page, page_size, PROT_READ | PROT_EXEC);
#endif
  gum_clear_cache (page, page_size);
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

#if defined (HAVE_DARWIN)

static void
gum_swap_in_page (gpointer copy,
                  gpointer page,
                  gsize page_size)
{
  mach_vm_address_t target;
  vm_prot_t cur_prot, max_prot;

  target = GPOINTER_TO_SIZE (page);
  mach_vm_remap (mach_task_self (), &target, page_size, 0,
      VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self (),
      GPOINTER_TO_SIZE (copy), TRUE, &cur_prot, &max_prot, VM_INHERIT_COPY);
  munmap (copy, page_size);
}

#elif defined (HAVE_LINUX)

static void
gum_swap_in_page (gpointer copy,
                  gpointer page,
                  gsize page_size)
{
  mremap (copy, page_size, page_size, MREMAP_MAYMOVE | MREMAP_FIXED, page);
}

#endif
