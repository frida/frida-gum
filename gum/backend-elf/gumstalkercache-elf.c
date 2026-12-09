/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#include "backend-linux/gumlinux-priv.h"
#include "gummemory-priv.h"
#include "gummoduleregistry-elf.h"

#include <elf.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>

#define GUM_ELF_MAX_PHDRS 32
#define GUM_ELF_MAX_NOTES_SIZE 1024
#define GUM_ELF_HEADER_SCAN_LIMIT (64 * 1024 * 1024)
#define GUM_MODULE_DIGEST_INITIAL G_GUINT64_CONSTANT (0xcbf29ce484222325)
#define GUM_MODULE_DIGEST_PRIME   G_GUINT64_CONSTANT (0x100000001b3)
#define GUM_FILE_IDENTITY_TAG G_GUINT64_CONSTANT (0x656c69662d6d7567)
#define GUM_FILE_IDENTITY_C1 G_GUINT64_CONSTANT (0x87c37b91114253d5)
#define GUM_FILE_IDENTITY_C2 G_GUINT64_CONSTANT (0x4cf5ad432745937f)

typedef struct _GumElfProgramHeaders GumElfProgramHeaders;
typedef struct _GumMappedFile GumMappedFile;
typedef struct _GumFileIdentity GumFileIdentity;

struct _GumElfProgramHeaders
{
  ElfW(Phdr) items[GUM_ELF_MAX_PHDRS];
  guint count;
};

struct _GumMappedFile
{
  GumAddress start;
  GumAddress end;
  guint64 offset;
  guint major;
  guint minor;
  guint64 inode;
  const gchar * path;
};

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

  guint module_count;
  guint64 module_digest;
};

static void gum_stalker_cache_module_tracker_init_program (
    GumStalkerCacheModuleTracker * self);
static void gum_stalker_cache_module_tracker_measure (
    GumStalkerCacheModuleTracker * self, guint * count, guint64 * digest);
static guint64 gum_mix_module_digest (guint64 digest,
    const struct link_map * lm);
static gboolean gum_stalker_cache_module_tracker_describe (
    GumStalkerCacheModuleTracker * self, const struct link_map * lm,
    guint8 * id, GumStalkerCacheModule * module);
static gboolean gum_stalker_cache_module_tracker_read_phdrs (
    GumStalkerCacheModuleTracker * self, const struct link_map * lm,
    GumElfProgramHeaders * phdrs);
static gboolean gum_read_phdrs_below (const struct link_map * lm,
    GumAddress start, GumAddress end, gsize page_size,
    GumElfProgramHeaders * phdrs);
static gboolean gum_read_phdrs_at (const struct link_map * lm,
    GumAddress header, GumElfProgramHeaders * phdrs);
static gboolean gum_phdrs_describe_dynamic_of (
    const GumElfProgramHeaders * phdrs, const struct link_map * lm);
static gboolean gum_identify_module (const struct link_map * lm,
    const GumElfProgramHeaders * phdrs, guint8 * id);
static gboolean gum_read_build_id (const struct link_map * lm,
    const GumElfProgramHeaders * phdrs, guint8 * id);
static gboolean gum_find_build_id_note (const guint8 * notes, gsize size,
    gsize alignment, guint8 * id);
static gboolean gum_r_debug_is_consistent (const struct r_debug * debug);
static void gum_parse_mapped_file (const gchar * line, GumMappedFile * file);
static gboolean gum_identify_mapped_file (const GumMappedFile * file,
    guint8 * id);
static void gum_hash_file_identity (const GumFileIdentity * identity,
    guint8 * id);
static guint64 gum_finalize_hash (guint64 hash);
static guint64 gum_rotate_left (guint64 value, guint n);

static void gum_flat_wrap_cache_image (const GumStalkerCacheImage * image,
    const GumStalkerCacheImageHeader * header,
    const GumStalkerCacheTarget * target, const guint8 * id,
    GumMetalArray * prefix, GumMetalArray * suffix, guint64 * suffix_offset);
static gboolean gum_flat_find_cache_header (gconstpointer file, gsize size,
    GumStalkerCacheImageHeader * header);

const GumStalkerCacheContainer _gum_stalker_cache_flat_container =
{
  gum_flat_wrap_cache_image,
  gum_flat_find_cache_header,
};

GumStalkerCacheModuleTracker *
_gum_stalker_cache_module_tracker_new (void)
{
  GumStalkerCacheModuleTracker * self;

  self = g_new0 (GumStalkerCacheModuleTracker, 1);
  self->debug = _gum_module_registry_find_r_debug ();
  self->page_size = gum_query_page_size ();

  gum_stalker_cache_module_tracker_init_program (self);

  return self;
}

void
_gum_stalker_cache_module_tracker_free (GumStalkerCacheModuleTracker * self)
{
  g_free (self);
}

static void
gum_stalker_cache_module_tracker_init_program (
    GumStalkerCacheModuleTracker * self)
{
  const ElfW(Phdr) * phdrs;
  guint count, i;
  const ElfW(Phdr) * self_phdr = NULL;
  const ElfW(Phdr) * dynamic_phdr = NULL;

  phdrs = GSIZE_TO_POINTER (getauxval (AT_PHDR));
  count = getauxval (AT_PHNUM);
  if (phdrs == NULL || count > GUM_ELF_MAX_PHDRS)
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
  memcpy (self->program_phdrs.items, phdrs, count * sizeof (ElfW(Phdr)));
  self->program_phdrs.count = count;
}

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
  digest = (digest ^ lm->l_addr) * GUM_MODULE_DIGEST_PRIME;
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
  GumAddress lowest, highest;
  guint i;

  if (!gum_stalker_cache_module_tracker_read_phdrs (self, lm, &phdrs))
    return FALSE;

  lowest = G_MAXUINT64;
  highest = 0;
  for (i = 0; i != phdrs.count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs.items[i];

    if (phdr->p_type != PT_LOAD)
      continue;

    lowest = MIN (lowest, phdr->p_vaddr);
    highest = MAX (highest, phdr->p_vaddr + phdr->p_memsz);
  }
  if (highest == 0)
    return FALSE;

  module->id = gum_identify_module (lm, &phdrs, id) ? id : NULL;
  module->base = lm->l_addr + lowest;
  module->size = highest - lowest;

  return TRUE;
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

  if (gum_read_phdrs_at (lm, lm->l_addr, phdrs))
    return TRUE;

  return gum_read_phdrs_below (lm, dynamic & ~GUM_ADDRESS (self->page_size - 1),
      MAX (lm->l_addr, (dynamic > GUM_ELF_HEADER_SCAN_LIMIT)
          ? dynamic - GUM_ELF_HEADER_SCAN_LIMIT
          : 0),
      self->page_size, phdrs);
}

static gboolean
gum_read_phdrs_below (const struct link_map * lm,
                      GumAddress start,
                      GumAddress end,
                      gsize page_size,
                      GumElfProgramHeaders * phdrs)
{
  GumAddress header;

  for (header = start; header > end; header -= page_size)
  {
    if (gum_read_phdrs_at (lm, header, phdrs))
      return TRUE;
  }

  return FALSE;
}

static gboolean
gum_read_phdrs_at (const struct link_map * lm,
                   GumAddress header,
                   GumElfProgramHeaders * phdrs)
{
  ElfW(Ehdr) ehdr;

  if (!_gum_memory_read_page_into (GSIZE_TO_POINTER (header), sizeof (ehdr),
      (guint8 *) &ehdr))
  {
    return FALSE;
  }

  if (memcmp (ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
      ehdr.e_phentsize != sizeof (ElfW(Phdr)) ||
      ehdr.e_phnum == 0 ||
      ehdr.e_phnum > GUM_ELF_MAX_PHDRS)
  {
    return FALSE;
  }

  if (!_gum_memory_read_page_into (GSIZE_TO_POINTER (header + ehdr.e_phoff),
      ehdr.e_phnum * sizeof (ElfW(Phdr)), (guint8 *) phdrs->items))
  {
    return FALSE;
  }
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
      return lm->l_addr + phdr->p_vaddr == GUM_ADDRESS (lm->l_ld);
  }

  return FALSE;
}

static gboolean
gum_identify_module (const struct link_map * lm,
                     const GumElfProgramHeaders * phdrs,
                     guint8 * id)
{
  return gum_read_build_id (lm, phdrs, id);
}

static gboolean
gum_read_build_id (const struct link_map * lm,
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
        GSIZE_TO_POINTER (lm->l_addr + phdr->p_vaddr), size,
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
    desc_offset = name_offset + GUM_ALIGN_SIZE (note->n_namesz, alignment);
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
  file->major = strtoul (cursor, &cursor, 16);
  file->minor = strtoul (cursor + 1, &cursor, 16);
  file->inode = strtoull (cursor, &cursor, 10);
  file->path = cursor + strspn (cursor, " ");
}

static gboolean
gum_identify_mapped_file (const GumMappedFile * file,
                          guint8 * id)
{
  struct stat st;
  GumFileIdentity identity;

  if (stat (file->path, &st) != 0 ||
      major (st.st_dev) != file->major ||
      minor (st.st_dev) != file->minor ||
      st.st_ino != file->inode)
  {
    return FALSE;
  }

  identity.tag = GUM_FILE_IDENTITY_TAG;
  identity.major = file->major;
  identity.minor = file->minor;
  identity.inode = file->inode;
  identity.size = st.st_size;
  identity.mtime_sec = st.st_mtim.tv_sec;
  identity.mtime_nsec = st.st_mtim.tv_nsec;
  identity.offset = file->offset;

  gum_hash_file_identity (&identity, id);

  return TRUE;
}

static void
gum_hash_file_identity (const GumFileIdentity * identity,
                        guint8 * id)
{
  const guint64 * words = (const guint64 *) identity;
  guint64 h1 = 0;
  guint64 h2 = 0;
  guint i;

  for (i = 0; i != sizeof (GumFileIdentity) / sizeof (guint64); i += 2)
  {
    h1 ^= gum_rotate_left (words[i] * GUM_FILE_IDENTITY_C1, 31) *
        GUM_FILE_IDENTITY_C2;
    h1 = (gum_rotate_left (h1, 27) + h2) * 5 + 0x52dce729;

    h2 ^= gum_rotate_left (words[i + 1] * GUM_FILE_IDENTITY_C2, 33) *
        GUM_FILE_IDENTITY_C1;
    h2 = (gum_rotate_left (h2, 31) + h1) * 5 + 0x38495ab5;
  }

  h1 ^= sizeof (GumFileIdentity);
  h2 ^= sizeof (GumFileIdentity);

  h1 += h2;
  h2 += h1;

  h1 = gum_finalize_hash (h1);
  h2 = gum_finalize_hash (h2);

  h1 += h2;
  h2 += h1;

  memcpy (id, &h1, sizeof (h1));
  memcpy (id + sizeof (h1), &h2, sizeof (h2));
}

static guint64
gum_finalize_hash (guint64 hash)
{
  hash ^= hash >> 33;
  hash *= G_GUINT64_CONSTANT (0xff51afd7ed558ccd);
  hash ^= hash >> 33;
  hash *= G_GUINT64_CONSTANT (0xc4ceb9fe1a85ec53);
  hash ^= hash >> 33;

  return hash;
}

static guint64
gum_rotate_left (guint64 value,
                 guint n)
{
  return (value << n) | (value >> (64 - n));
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
}

static void
gum_flat_wrap_cache_image (const GumStalkerCacheImage * image,
                           const GumStalkerCacheImageHeader * header,
                           const GumStalkerCacheTarget * target,
                           const guint8 * id,
                           GumMetalArray * prefix,
                           GumMetalArray * suffix,
                           guint64 * suffix_offset)
{
  gum_metal_array_ensure_capacity (prefix, header->payload_offset);
  prefix->length = header->payload_offset;
  memset (prefix->data, 0, prefix->length);
  memcpy (prefix->data, header, sizeof (GumStalkerCacheImageHeader));

  *suffix_offset = 0;
}

static gboolean
gum_flat_find_cache_header (gconstpointer file,
                            gsize size,
                            GumStalkerCacheImageHeader * header)
{
  if (size < sizeof (GumStalkerCacheImageHeader))
    return FALSE;

  memcpy (header, file, sizeof (GumStalkerCacheImageHeader));

  return TRUE;
}
