/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#ifdef HAVE_LINUX
# include "backend-linux/gumlinux-priv.h"
#endif
#ifdef HAVE_FREEBSD
# include "backend-freebsd/gumfreebsd-priv.h"
#endif
#ifdef HAVE_QNX
# include "backend-qnx/gumqnx-priv.h"
#endif
#include "gummemory-priv.h"
#include "gummoduleregistry-elf.h"

#ifdef HAVE_QNX
# include <devctl.h>
# include <fcntl.h>
# include <sys/elf.h>
# include <sys/link.h>
# include <sys/procfs.h>
#else
# include <elf.h>
# include <link.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if defined (HAVE_LINUX) && !defined (HAVE_GLIBC)
# include <sys/auxv.h>
#endif
#include <sys/stat.h>
#ifdef HAVE_LINUX
# include <sys/sysmacros.h>
#endif
#include <sys/utsname.h>

#ifdef HAVE_QNX
# define ELF_NOTE_GNU "GNU"
# define NT_GNU_BUILD_ID 3
# define PN_XNUM 0xffff
#endif

#define GUM_ELF_MAX_NOTES_SIZE 1024
#define GUM_ELF_HEADER_SCAN_LIMIT (64 * 1024 * 1024)
#define GUM_MODULE_DIGEST_INITIAL G_GUINT64_CONSTANT (0xcbf29ce484222325)
#define GUM_MODULE_DIGEST_PRIME   G_GUINT64_CONSTANT (0x100000001b3)
#define GUM_FILE_IDENTITY_TAG G_GUINT64_CONSTANT (0x656c69662d6d7567)

typedef struct _GumElfProgramHeaders GumElfProgramHeaders;
typedef struct _GumMappedFile GumMappedFile;
#ifdef HAVE_FREEBSD
typedef struct _GumMappedModuleSearch GumMappedModuleSearch;
#endif
typedef struct _GumFileIdentity GumFileIdentity;

struct _GumElfProgramHeaders
{
  const ElfW(Phdr) * items;
  guint count;
};

struct _GumMappedFile
{
  GumAddress start;
  GumAddress end;
  guint64 offset;
  guint64 inode;
  const gchar * path;
};

#ifdef HAVE_FREEBSD
struct _GumMappedModuleSearch
{
  GumAddress base;
  guint8 * id;
  gboolean identified;
};
#endif

struct _GumFileIdentity
{
  guint64 tag;
  guint64 major;
  guint64 minor;
  guint64 inode;
  guint64 size;
  guint64 mtime_sec;
  guint64 mtime_nsec;
  guint64 offset;
};

struct _GumStalkerCacheModuleTracker
{
  const struct r_debug * debug;
  gsize page_size;

  GumAddress program_dynamic;
  GumElfProgramHeaders program_phdrs;

  GumMetalArray phdrs;
  GumMetalArray segments;

  guint module_count;
  guint64 module_digest;
};

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
static void gum_stalker_cache_module_tracker_init_program (
    GumStalkerCacheModuleTracker * self);
#endif
#if defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)
static int gum_store_program_phdrs (struct dl_phdr_info * info, size_t size,
    void * data);
#endif
static void gum_stalker_cache_module_tracker_measure (
    GumStalkerCacheModuleTracker * self, guint * count, guint64 * digest);
static guint64 gum_mix_module_digest (guint64 digest,
    const struct link_map * lm);
static gboolean gum_stalker_cache_module_tracker_describe (
    GumStalkerCacheModuleTracker * self, const struct link_map * lm,
    guint8 * id, GumStalkerCacheModule * module);
static void gum_describe_module (GumAddress bias,
    const GumElfProgramHeaders * phdrs, gsize page_size, guint8 * id,
    GumMetalArray * segments, GumStalkerCacheModule * module);
static gboolean gum_stalker_cache_module_tracker_read_phdrs (
    GumStalkerCacheModuleTracker * self, const struct link_map * lm,
    GumElfProgramHeaders * phdrs);
static gboolean gum_read_phdrs_below (const struct link_map * lm,
    GumAddress start, GumAddress end, gsize page_size, GumMetalArray * buffer,
    GumElfProgramHeaders * phdrs);
static gboolean gum_read_phdrs_at (const struct link_map * lm,
    GumAddress header, GumMetalArray * buffer, GumElfProgramHeaders * phdrs);
static gboolean gum_phdrs_describe_dynamic_of (
    const GumElfProgramHeaders * phdrs, const struct link_map * lm);
static GumAddress gum_link_map_get_bias (const struct link_map * lm,
    const GumElfProgramHeaders * phdrs);
static gboolean gum_read_build_id (GumAddress bias,
    const GumElfProgramHeaders * phdrs, guint8 * id);
static gboolean gum_find_build_id_note (const guint8 * notes, gsize size,
    gsize alignment, guint8 * id);
static gboolean gum_r_debug_is_consistent (const struct r_debug * debug);
static gboolean gum_identify_mapped_module (GumAddress base, guint8 * id);
#if defined (HAVE_LINUX)
static void gum_parse_mapped_file (const gchar * line, GumMappedFile * file);
#elif defined (HAVE_FREEBSD)
static gboolean gum_identify_vm_entry_if_containing (
    const struct kinfo_vmentry * entry, gpointer user_data);
#endif
static gboolean gum_identify_mapped_file (const GumMappedFile * file,
    guint8 * id);

G_GNUC_INTERNAL extern const ElfW(Ehdr) __ehdr_start;

GumStalkerCacheModuleTracker *
_gum_stalker_cache_module_tracker_new (void)
{
  GumStalkerCacheModuleTracker * self;

  self = g_new0 (GumStalkerCacheModuleTracker, 1);
  self->debug = _gum_module_registry_find_r_debug ();
  self->page_size = gum_query_page_size ();
  gum_metal_array_init (&self->phdrs, sizeof (ElfW(Phdr)));
  gum_metal_array_init (&self->segments, sizeof (GumStalkerCacheSegment));

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
  gum_stalker_cache_module_tracker_init_program (self);
#endif

  return self;
}

void
_gum_stalker_cache_module_tracker_free (GumStalkerCacheModuleTracker * self)
{
  gum_metal_array_free (&self->segments);
  gum_metal_array_free (&self->phdrs);

  g_free (self);
}

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)

static void
gum_stalker_cache_module_tracker_init_program (
    GumStalkerCacheModuleTracker * self)
{
#if defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)
  struct dl_phdr_info program = { 0, };
#endif
  const ElfW(Phdr) * phdrs;
  guint count, i;
  const ElfW(Phdr) * self_phdr = NULL;
  const ElfW(Phdr) * dynamic_phdr = NULL;

#if defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)
  dl_iterate_phdr (gum_store_program_phdrs, &program);
  phdrs = program.dlpi_phdr;
  count = program.dlpi_phnum;
#else
  phdrs = GSIZE_TO_POINTER (getauxval (AT_PHDR));
  count = getauxval (AT_PHNUM);
#endif
  if (phdrs == NULL)
    return;

  for (i = 0; i != count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs[i];

    if (phdr->p_type == PT_PHDR)
      self_phdr = phdr;
    else if (phdr->p_type == PT_DYNAMIC)
      dynamic_phdr = phdr;
  }
  if (self_phdr == NULL || dynamic_phdr == NULL)
    return;

  self->program_dynamic = GUM_ADDRESS (phdrs) - self_phdr->p_vaddr +
      dynamic_phdr->p_vaddr;
  self->program_phdrs.items = phdrs;
  self->program_phdrs.count = count;
}

#endif

#if defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)

static int
gum_store_program_phdrs (struct dl_phdr_info * info,
                         size_t size,
                         void * data)
{
  struct dl_phdr_info * program = data;

  program->dlpi_phdr = info->dlpi_phdr;
  program->dlpi_phnum = info->dlpi_phnum;

  return 1;
}

#endif

gboolean
_gum_stalker_cache_module_tracker_has_changed (
    GumStalkerCacheModuleTracker * self)
{
  guint count;
  guint64 digest;

  if (self->debug == NULL || !gum_r_debug_is_consistent (self->debug))
    return FALSE;

  gum_stalker_cache_module_tracker_measure (self, &count, &digest);

  return count != self->module_count || digest != self->module_digest;
}

gboolean
_gum_stalker_cache_module_tracker_enumerate_modules (
    GumStalkerCacheModuleTracker * self,
    GumFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  guint count, count_after;
  guint64 digest, digest_after;
  const struct link_map * lm;

  if (self->debug == NULL || !gum_r_debug_is_consistent (self->debug))
    return FALSE;

  count = 0;
  digest = GUM_MODULE_DIGEST_INITIAL;

  for (lm = self->debug->r_map; lm != NULL; lm = lm->l_next)
  {
    guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
    GumStalkerCacheModule module;

    if (gum_stalker_cache_module_tracker_describe (self, lm, id, &module))
      func (&module, user_data);

    count++;
    digest = gum_mix_module_digest (digest, lm);
  }

  if (!gum_r_debug_is_consistent (self->debug))
    return FALSE;

  gum_stalker_cache_module_tracker_measure (self, &count_after, &digest_after);
  if (count_after != count || digest_after != digest)
    return FALSE;

  self->module_count = count;
  self->module_digest = digest;

  return TRUE;
}

static void
gum_stalker_cache_module_tracker_measure (GumStalkerCacheModuleTracker * self,
                                          guint * count,
                                          guint64 * digest)
{
  const struct link_map * lm;

  *count = 0;
  *digest = GUM_MODULE_DIGEST_INITIAL;

  for (lm = self->debug->r_map; lm != NULL; lm = lm->l_next)
  {
    (*count)++;
    *digest = gum_mix_module_digest (*digest, lm);
  }
}

static guint64
gum_mix_module_digest (guint64 digest,
                       const struct link_map * lm)
{
  digest = (digest ^ GUM_ADDRESS (lm)) * GUM_MODULE_DIGEST_PRIME;
  digest = (digest ^ GUM_ADDRESS (lm->l_addr)) * GUM_MODULE_DIGEST_PRIME;
  digest = (digest ^ GUM_ADDRESS (lm->l_ld)) * GUM_MODULE_DIGEST_PRIME;

  return digest;
}

static gboolean
gum_stalker_cache_module_tracker_describe (GumStalkerCacheModuleTracker * self,
                                           const struct link_map * lm,
                                           guint8 * id,
                                           GumStalkerCacheModule * module)
{
  GumElfProgramHeaders phdrs;

  if (!gum_stalker_cache_module_tracker_read_phdrs (self, lm, &phdrs))
    return FALSE;

  gum_describe_module (gum_link_map_get_bias (lm, &phdrs), &phdrs,
      self->page_size, id, &self->segments, module);

  return module->size != 0;
}

static void
gum_describe_module (GumAddress bias,
                     const GumElfProgramHeaders * phdrs,
                     gsize page_size,
                     guint8 * id,
                     GumMetalArray * segments,
                     GumStalkerCacheModule * module)
{
  GumAddress lowest, highest, page_mask;
  guint i;
  GumStalkerCacheSegment * last;

  lowest = G_MAXUINT64;
  highest = 0;
  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];

    if (phdr->p_type != PT_LOAD)
      continue;

    lowest = MIN (lowest, phdr->p_vaddr);
    highest = MAX (highest, phdr->p_vaddr + phdr->p_memsz);
  }

  module->id = gum_read_build_id (bias, phdrs, id) ? id : NULL;
  module->base = bias + lowest;
  module->size = (highest != 0) ? highest - lowest : 0;

  page_mask = ~GUM_ADDRESS (page_size - 1);

  gum_metal_array_remove_all (segments);
  last = NULL;
  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];
    GumAddress start, end;

    if (phdr->p_type != PT_LOAD)
      continue;

    start = MAX ((bias + phdr->p_vaddr) & page_mask, module->base) -
        module->base;
    end = ((bias + phdr->p_vaddr + phdr->p_memsz + page_size - 1) & page_mask) -
        module->base;

    if (last != NULL && start <= last->offset + last->size)
    {
      last->size = MAX (last->size, end - last->offset);
      continue;
    }

    last = gum_metal_array_append (segments);
    last->offset = start;
    last->size = end - start;
  }

  module->segments = segments->data;
  module->n_segments = segments->length;
}

static gboolean
gum_stalker_cache_module_tracker_read_phdrs (
    GumStalkerCacheModuleTracker * self,
    const struct link_map * lm,
    GumElfProgramHeaders * phdrs)
{
  GumAddress dynamic = GUM_ADDRESS (lm->l_ld);

  if (dynamic == 0)
    return FALSE;

  if (dynamic == self->program_dynamic)
  {
    *phdrs = self->program_phdrs;
    return TRUE;
  }

  if (gum_read_phdrs_at (lm, GUM_ADDRESS (lm->l_addr), &self->phdrs, phdrs))
    return TRUE;

  return gum_read_phdrs_below (lm, dynamic & ~GUM_ADDRESS (self->page_size - 1),
      MAX (GUM_ADDRESS (lm->l_addr), (dynamic > GUM_ELF_HEADER_SCAN_LIMIT)
          ? dynamic - GUM_ELF_HEADER_SCAN_LIMIT
          : 0),
      self->page_size, &self->phdrs, phdrs);
}

static gboolean
gum_read_phdrs_below (const struct link_map * lm,
                      GumAddress start,
                      GumAddress end,
                      gsize page_size,
                      GumMetalArray * buffer,
                      GumElfProgramHeaders * phdrs)
{
  GumAddress header;

  for (header = start; header > end; header -= page_size)
  {
    if (gum_read_phdrs_at (lm, header, buffer, phdrs))
      return TRUE;
  }

  return FALSE;
}

static gboolean
gum_read_phdrs_at (const struct link_map * lm,
                   GumAddress header,
                   GumMetalArray * buffer,
                   GumElfProgramHeaders * phdrs)
{
  ElfW(Ehdr) ehdr;

  if (!_gum_memory_read_page_into (GSIZE_TO_POINTER (header), sizeof (ehdr),
      (guint8 *) &ehdr))
  {
    return FALSE;
  }

  if (memcmp (ehdr.e_ident, __ehdr_start.e_ident, EI_OSABI) != 0 ||
      (ehdr.e_type != ET_EXEC && ehdr.e_type != ET_DYN) ||
      ehdr.e_machine != __ehdr_start.e_machine ||
      ehdr.e_version != EV_CURRENT ||
      ehdr.e_ehsize != sizeof (ElfW(Ehdr)) ||
      ehdr.e_phentsize != sizeof (ElfW(Phdr)) ||
      ehdr.e_phnum == 0 ||
      ehdr.e_phnum == PN_XNUM)
  {
    return FALSE;
  }

  gum_metal_array_ensure_capacity (buffer, ehdr.e_phnum);
  if (!_gum_memory_read_page_into (GSIZE_TO_POINTER (header + ehdr.e_phoff),
      ehdr.e_phnum * sizeof (ElfW(Phdr)), buffer->data))
  {
    return FALSE;
  }
  phdrs->items = buffer->data;
  phdrs->count = ehdr.e_phnum;

  return gum_phdrs_describe_dynamic_of (phdrs, lm);
}

static gboolean
gum_phdrs_describe_dynamic_of (const GumElfProgramHeaders * phdrs,
                               const struct link_map * lm)
{
  guint i;

  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];

    if (phdr->p_type == PT_DYNAMIC)
      return gum_link_map_get_bias (lm, phdrs) + phdr->p_vaddr ==
          GUM_ADDRESS (lm->l_ld);
  }

  return FALSE;
}

static GumAddress
gum_link_map_get_bias (const struct link_map * lm,
                       const GumElfProgramHeaders * phdrs)
{
#ifdef HAVE_QNX
  guint i;

  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];

    if (phdr->p_type == PT_LOAD && phdr->p_offset == 0)
      return lm->l_addr - phdr->p_vaddr;
  }
#endif

  return GUM_ADDRESS (lm->l_addr);
}

static gboolean
gum_read_build_id (GumAddress bias,
                   const GumElfProgramHeaders * phdrs,
                   guint8 * id)
{
  guint i;

  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];
    guint64 notes[GUM_ELF_MAX_NOTES_SIZE / sizeof (guint64)];
    gsize size;

    if (phdr->p_type != PT_NOTE)
      continue;

    size = MIN (phdr->p_filesz, sizeof (notes));
    if (!_gum_memory_read_page_into (
        GSIZE_TO_POINTER (bias + phdr->p_vaddr), size,
        (guint8 *) notes))
    {
      continue;
    }

    if (gum_find_build_id_note ((const guint8 *) notes, size,
        (phdr->p_align == 8) ? 8 : 4, id))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_find_build_id_note (const guint8 * notes,
                        gsize size,
                        gsize alignment,
                        guint8 * id)
{
  gsize offset = 0;

  while (offset + sizeof (ElfW(Nhdr)) <= size)
  {
    const ElfW(Nhdr) * note = (const ElfW(Nhdr) *) (notes + offset);
    guint64 name_offset, desc_offset, desc_end;

    name_offset = offset + sizeof (ElfW(Nhdr));
    desc_offset = name_offset + GUM_ALIGN_UINT64 (note->n_namesz, alignment);
    desc_end = desc_offset + note->n_descsz;
    if (desc_end > size)
      return FALSE;

    if (note->n_type == NT_GNU_BUILD_ID &&
        note->n_namesz == sizeof (ELF_NOTE_GNU) &&
        memcmp (notes + name_offset, ELF_NOTE_GNU, sizeof (ELF_NOTE_GNU)) ==
          0 &&
        note->n_descsz != 0)
    {
      memset (id, 0, GUM_STALKER_CACHE_UNIT_ID_SIZE);
      memcpy (id, notes + desc_offset,
          MIN (note->n_descsz, GUM_STALKER_CACHE_UNIT_ID_SIZE));
      return TRUE;
    }

    offset = GUM_ALIGN_SIZE (desc_end, alignment);
  }

  return FALSE;
}

static gboolean
gum_r_debug_is_consistent (const struct r_debug * debug)
{
  return g_atomic_int_get ((const gint *) &debug->r_state) == RT_CONSISTENT;
}

gboolean
_gum_stalker_cache_module_tracker_identify_module (
    GumStalkerCacheModuleTracker * self,
    GumAddress base,
    guint8 * id)
{
  return gum_identify_mapped_module (base, id);
}

#ifdef HAVE_LINUX

gboolean
_gum_stalker_cache_identify_mapping (const gchar * line,
                                     guint8 * id)
{
  GumMappedFile file;

  gum_parse_mapped_file (line, &file);

  return gum_identify_mapped_file (&file, id);
}

#endif

#if defined (HAVE_LINUX)

static gboolean
gum_identify_mapped_module (GumAddress base,
                            guint8 * id)
{
  gboolean identified = FALSE;
  GumProcMapsIter iter;
  const gchar * line;

  gum_proc_maps_iter_init_for_self (&iter);

  while (gum_proc_maps_iter_next (&iter, &line))
  {
    GumMappedFile file;

    gum_parse_mapped_file (line, &file);
    if (base < file.start)
      break;

    if (base < file.end)
    {
      identified = gum_identify_mapped_file (&file, id);
      break;
    }
  }

  gum_proc_maps_iter_destroy (&iter);

  return identified;
}

static void
gum_parse_mapped_file (const gchar * line,
                       GumMappedFile * file)
{
  gchar * cursor;

  file->start = strtoull (line, &cursor, 16);
  file->end = strtoull (cursor + 1, &cursor, 16);
  cursor = strchr (cursor + 1, ' ');
  file->offset = strtoull (cursor, &cursor, 16);
  cursor = strchr (cursor + 1, ' ');
  file->inode = strtoull (cursor, &cursor, 10);
  file->path = cursor + strspn (cursor, " ");
}

#elif defined (HAVE_FREEBSD)

static gboolean
gum_identify_mapped_module (GumAddress base,
                            guint8 * id)
{
  GumMappedModuleSearch search;

  search.base = base;
  search.id = id;
  search.identified = FALSE;

  _gum_freebsd_enumerate_vm_entries (getpid (),
      gum_identify_vm_entry_if_containing, &search);

  return search.identified;
}

static gboolean
gum_identify_vm_entry_if_containing (const struct kinfo_vmentry * entry,
                                     gpointer user_data)
{
  GumMappedModuleSearch * search = user_data;
  GumMappedFile file;

  if (search->base < entry->kve_start)
    return FALSE;

  if (search->base >= entry->kve_end)
    return TRUE;

  if (entry->kve_type == KVME_TYPE_VNODE)
  {
    file.start = entry->kve_start;
    file.end = entry->kve_end;
    file.offset = entry->kve_offset;
    file.inode = entry->kve_vn_fileid;
    file.path = entry->kve_path;

    search->identified = gum_identify_mapped_file (&file, search->id);
  }

  return FALSE;
}

#elif defined (HAVE_QNX)

static gboolean
gum_identify_mapped_module (GumAddress base,
                            guint8 * id)
{
  gboolean identified = FALSE;
  gint fd, count, i;
  procfs_mapinfo * mappings;
  struct
  {
    procfs_debuginfo info;
    gchar path[PATH_MAX];
  } debug;

  fd = open ("/proc/self/as", O_RDONLY | O_CLOEXEC);
  if (fd == -1)
    return FALSE;

  if (devctl (fd, DCMD_PROC_MAPINFO, NULL, 0, &count) != EOK)
    goto beach;

  mappings = g_new (procfs_mapinfo, count);

  if (devctl (fd, DCMD_PROC_MAPINFO, mappings,
      count * sizeof (procfs_mapinfo), &count) == EOK)
  {
    for (i = 0; i != count; i++)
    {
      const procfs_mapinfo * mapping = &mappings[i];
      GumMappedFile file;
      gchar * path;

      if (base < mapping->vaddr || base >= mapping->vaddr + mapping->size)
        continue;

      debug.info.vaddr = mapping->vaddr;
      if (devctl (fd, DCMD_PROC_MAPDEBUG, &debug, sizeof (debug), NULL) != EOK)
        break;

      path = g_strconcat ("/", debug.info.path, NULL);

      file.start = mapping->vaddr;
      file.end = mapping->vaddr + mapping->size;
      file.offset = mapping->offset;
      file.inode = mapping->ino;
      file.path = path;

      identified = gum_identify_mapped_file (&file, id);

      g_free (path);
      break;
    }
  }

  g_free (mappings);

beach:
  close (fd);

  return identified;
}

#endif

static gboolean
gum_identify_mapped_file (const GumMappedFile * file,
                          guint8 * id)
{
  struct stat st;
  GumFileIdentity identity;

  if (stat (file->path, &st) != 0 || st.st_ino != file->inode)
    return FALSE;

  identity.tag = GUM_FILE_IDENTITY_TAG;
  identity.major = major (st.st_dev);
  identity.minor = minor (st.st_dev);
  identity.inode = st.st_ino;
  identity.size = st.st_size;
#ifdef HAVE_QNX
  identity.mtime_sec = st.st_mtime;
  identity.mtime_nsec = 0;
#else
  identity.mtime_sec = st.st_mtim.tv_sec;
  identity.mtime_nsec = st.st_mtim.tv_nsec;
#endif
  identity.offset = file->offset;

  _gum_stalker_cache_hash_identity (&identity, sizeof (identity), id);

  return TRUE;
}

gboolean
_gum_stalker_cache_describe_own_module (GumFoundStalkerCacheModuleFunc func,
                                        gpointer user_data)
{
  const ElfW(Ehdr) * ehdr = &__ehdr_start;
  GumElfProgramHeaders phdrs;
  GumAddress bias;
  guint i;
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumMetalArray segments;
  GumStalkerCacheModule module;
  gboolean identified;

  phdrs.items = (const ElfW(Phdr) *) ((const guint8 *) ehdr + ehdr->e_phoff);
  phdrs.count = ehdr->e_phnum;

  bias = 0;
  for (i = 0; i != phdrs.count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs.items[i];

    if (phdr->p_type == PT_LOAD && phdr->p_offset == 0)
    {
      bias = GUM_ADDRESS (ehdr) - phdr->p_vaddr;
      break;
    }
  }

  gum_metal_array_init (&segments, sizeof (GumStalkerCacheSegment));
  gum_describe_module (bias, &phdrs, gum_query_page_size (), id, &segments,
      &module);

  identified = module.id != NULL ||
      gum_identify_mapped_module (module.base, id);
  if (identified)
  {
    module.id = id;
    func (&module, user_data);
  }

  gum_metal_array_free (&segments);

  return identified;
}

void
_gum_stalker_cache_query_target (GumStalkerCacheTarget * target)
{
  struct utsname name;
  guint major, minor, patch;

  uname (&name);

  major = 0;
  minor = 0;
  patch = 0;
  sscanf (name.release, "%u.%u.%u", &major, &minor, &patch);

  target->os = gum_process_get_native_os ();
  target->os_version = (major << 16) | ((minor & 0xff) << 8) | (patch & 0xff);
  target->page_size = gum_query_page_size ();
}
