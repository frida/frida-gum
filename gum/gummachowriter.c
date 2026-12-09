/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#include "gummachomodule-priv.h"
#include "gummemory-priv.h"

#include <CommonCrypto/CommonDigest.h>
#include <string.h>

#define GUM_MACHO_SEGMENT_ALIGNMENT (16 * 1024)
#define GUM_MACHO_NAME_SIZE 16
#define GUM_MACHO_CODE_ALIGNMENT_SHIFT 14
#define GUM_MACHO_TABLE_ALIGNMENT_SHIFT 3
#define GUM_MACHO_DATA_IN_CODE_MAX_LENGTH 0xfffc
#define GUM_MACHO_ULEB128_MAX_SIZE 10
#define GUM_MACHO_CACHE_HEADER_SECTION "__gum_cache"
#define GUM_MACHO_TEXT_SEGMENT "__TEXT"
#define GUM_MACHO_TABLES_SEGMENT "__GUM_TABLES"
#define GUM_MACHO_LINKEDIT_SEGMENT "__LINKEDIT"
#define GUM_MACHO_LIBSYSTEM "/usr/lib/libSystem.B.dylib"
#define GUM_MACHO_CODE_SIGNATURE_ALIGNMENT 16
#define GUM_MACHO_CODE_SIGNATURE_PAGE_SHIFT 14
#define GUM_MACHO_CODE_SIGNATURE_PAGE_SIZE \
    (1 << GUM_MACHO_CODE_SIGNATURE_PAGE_SHIFT)
#define GUM_MACHO_CODE_SIGNATURE_IDENTIFIER "re.frida.gum.stalker-cache"
#define GUM_MACHO_CODE_SIGNATURE_FLAGS GUM_CS_ADHOC

typedef struct _GumMachoLinkedit GumMachoLinkedit;
typedef struct _GumMachoFilePiece GumMachoFilePiece;
typedef gboolean (* GumMachoFoundCommandFunc) (const GumLoadCommand * command,
    gconstpointer file, gsize size, gpointer user_data);

struct _GumMachoLinkedit
{
  guint64 offset;
  guint32 function_starts_offset;
  guint32 function_starts_size;
  guint32 data_in_code_offset;
  guint32 data_in_code_size;
  guint32 code_signature_offset;
  guint32 code_signature_size;
};

struct _GumMachoFilePiece
{
  const guint8 * data;
  guint64 offset;
  guint64 size;
};

static void gum_macho_wrap_cache_image (const GumStalkerCacheImage * image,
    const GumStalkerCacheImageHeader * header,
    const GumStalkerCacheTarget * target, const guint8 * id,
    GumMetalArray * prefix, GumMetalArray * suffix, guint64 * suffix_offset);
static gsize gum_macho_measure_linkedit_capacity (
    const GumStalkerCacheImage * image);
static void gum_macho_put_function_starts (const GumStalkerCacheImage * image,
    guint64 payload_offset, GumMetalArray * linkedit);
static void gum_macho_put_data_in_code (const GumStalkerCacheImage * image,
    guint64 payload_offset, GumMetalArray * linkedit);
static void gum_macho_put_bytes (GumMetalArray * array, gconstpointer data,
    gsize size);
static void gum_macho_put_padding (GumMetalArray * array, gsize alignment);
static gsize gum_macho_measure_code_signature (guint64 code_limit);
static gsize gum_macho_measure_code_directory (guint64 code_limit);
static guint64 gum_macho_count_code_pages (guint64 code_limit);
static void gum_macho_put_code_signature (const GumMetalArray * prefix,
    const GumStalkerCacheImage * image,
    const GumStalkerCacheImageHeader * header,
    const GumMachoLinkedit * linkedit, GumMetalArray * suffix);
static void gum_macho_hash_pages (const GumMachoFilePiece * pieces,
    guint n_pieces, guint64 code_limit, guint8 * hashes);
static void gum_macho_assemble_page (const GumMachoFilePiece * pieces,
    guint n_pieces, guint64 start, guint64 size, guint8 * page);
static void gum_macho_put_u64_be (guint8 * location, guint64 value);
static void gum_macho_add_text_segment (GumMachHeader64 * mh,
    const GumStalkerCacheImage * image,
    const GumStalkerCacheImageHeader * header);
static void gum_macho_add_tables_segment (GumMachHeader64 * mh,
    const GumStalkerCacheImage * image,
    const GumStalkerCacheImageHeader * header);
static guint gum_macho_count_tables_before_code (
    const GumStalkerCacheImage * image);
static void gum_macho_add_linkedit_segment (GumMachHeader64 * mh,
    const GumMachoLinkedit * linkedit);
static void gum_macho_add_uuid (GumMachHeader64 * mh, const guint8 * id);
static void gum_macho_add_build_version (GumMachHeader64 * mh,
    const GumStalkerCacheTarget * target);
static void gum_macho_add_libsystem (GumMachHeader64 * mh);
static void gum_macho_add_symbol_table (GumMachHeader64 * mh,
    const GumMachoLinkedit * linkedit);
static void gum_macho_add_linkedit_data (GumMachHeader64 * mh, guint32 cmd,
    guint64 linkedit_offset, guint32 offset, guint32 size);
static GumSection64 * gum_macho_add_segment (GumMachHeader64 * mh,
    const gchar * name, guint64 offset, guint64 file_size,
    GumDarwinPageProtection protection, guint32 n_sections);
static gpointer gum_macho_add_command (GumMachHeader64 * mh, guint32 cmd,
    guint32 size);
static void gum_macho_section_init (GumSection64 * section,
    const gchar * segment_name, guint64 offset, guint64 size,
    guint32 alignment_shift, guint32 flags);
static void gum_macho_section_init_table (GumSection64 * section,
    const gchar * segment_name, const GumStalkerCacheImageTable * table,
    guint64 payload_offset);
static void gum_macho_copy_name (gchar * destination, const gchar * prefix,
    const gchar * name);
static GumMachoCpuType gum_macho_cpu_type_from_gum (GumCpuType cpu_type);
static guint32 gum_macho_platform_from_os (GumOS os);

static gboolean gum_macho_find_cache_header (gconstpointer file, gsize size,
    GumStalkerCacheImageHeader * header);
static gboolean gum_macho_segment_find_cache_header (
    const GumLoadCommand * command, gconstpointer file, gsize size,
    gpointer user_data);
static gboolean gum_macho_prepare_mapping (GumStalkerCacheFsHandle handle,
    gconstpointer file, gsize size);
static gboolean gum_macho_command_find_code_signature (
    const GumLoadCommand * command, gconstpointer file, gsize size,
    gpointer user_data);
static gboolean gum_macho_find_command (gconstpointer file, gsize size,
    GumMachoFoundCommandFunc func, gpointer user_data);

const GumStalkerCacheContainer _gum_stalker_cache_macho_container =
{
  gum_macho_wrap_cache_image,
  gum_macho_find_cache_header,
  gum_macho_prepare_mapping,
};

static void
gum_macho_wrap_cache_image (const GumStalkerCacheImage * image,
                            const GumStalkerCacheImageHeader * header,
                            const GumStalkerCacheTarget * target,
                            const guint8 * id,
                            GumMetalArray * prefix,
                            GumMetalArray * suffix,
                            guint64 * suffix_offset)
{
  GumMachoLinkedit linkedit;
  GumMachHeader64 * mh;

  linkedit.offset = GUM_ALIGN_SIZE (header->payload_offset +
      header->payload_size, GUM_MACHO_SEGMENT_ALIGNMENT);

  gum_metal_array_ensure_capacity (suffix,
      gum_macho_measure_linkedit_capacity (image));

  linkedit.function_starts_offset = suffix->length;
  gum_macho_put_function_starts (image, header->payload_offset, suffix);
  linkedit.function_starts_size =
      suffix->length - linkedit.function_starts_offset;

  linkedit.data_in_code_offset = suffix->length;
  gum_macho_put_data_in_code (image, header->payload_offset, suffix);
  linkedit.data_in_code_size = suffix->length - linkedit.data_in_code_offset;

  gum_macho_put_padding (suffix, GUM_MACHO_CODE_SIGNATURE_ALIGNMENT);
  linkedit.code_signature_offset = suffix->length;
  linkedit.code_signature_size = gum_macho_measure_code_signature (
      linkedit.offset + linkedit.code_signature_offset);
  gum_metal_array_ensure_capacity (suffix,
      suffix->length + linkedit.code_signature_size);
  suffix->length += linkedit.code_signature_size;

  *suffix_offset = linkedit.offset;

  gum_metal_array_ensure_capacity (prefix, header->payload_offset);
  prefix->length = header->payload_offset;
  memset (prefix->data, 0, prefix->length);

  mh = prefix->data;
  mh->magic = GUM_MH_MAGIC_64;
  mh->cputype = gum_macho_cpu_type_from_gum (image->cpu_type);
  mh->filetype = GUM_MH_BUNDLE;
  mh->flags = GUM_MH_NOUNDEFS | GUM_MH_DYLDLINK | GUM_MH_TWOLEVEL;

  gum_macho_add_text_segment (mh, image, header);
  gum_macho_add_tables_segment (mh, image, header);
  gum_macho_add_linkedit_segment (mh, &linkedit);
  gum_macho_add_uuid (mh, id);
  gum_macho_add_build_version (mh, target);
  gum_macho_add_libsystem (mh);
  gum_macho_add_symbol_table (mh, &linkedit);
  gum_macho_add_linkedit_data (mh, GUM_LC_FUNCTION_STARTS, linkedit.offset,
      linkedit.function_starts_offset, linkedit.function_starts_size);
  gum_macho_add_linkedit_data (mh, GUM_LC_DATA_IN_CODE, linkedit.offset,
      linkedit.data_in_code_offset, linkedit.data_in_code_size);
  gum_macho_add_linkedit_data (mh, GUM_LC_CODE_SIGNATURE, linkedit.offset,
      linkedit.code_signature_offset, linkedit.code_signature_size);

  memcpy ((guint8 *) prefix->data + header->payload_offset - sizeof (*header),
      header, sizeof (*header));

  gum_macho_put_code_signature (prefix, image, header, &linkedit, suffix);
}

static gsize
gum_macho_measure_linkedit_capacity (const GumStalkerCacheImage * image)
{
  const GumStalkerCacheImageData * data = image->data_in_code.data;
  gsize n_entries;
  guint i;

  n_entries = 0;
  for (i = 0; i != image->data_in_code.length; i++)
  {
    n_entries += (data[i].range.size + GUM_MACHO_DATA_IN_CODE_MAX_LENGTH - 1) /
        GUM_MACHO_DATA_IN_CODE_MAX_LENGTH;
  }

  return (image->function_starts.length * GUM_MACHO_ULEB128_MAX_SIZE) + 8 +
      (n_entries * sizeof (GumDataInCodeEntry));
}

static void
gum_macho_put_function_starts (const GumStalkerCacheImage * image,
                               guint64 payload_offset,
                               GumMetalArray * linkedit)
{
  const guint32 * starts = image->function_starts.data;
  guint64 previous;
  guint i;

  previous = 0;
  for (i = 0; i != image->function_starts.length; i++)
  {
    guint64 start = payload_offset + starts[i];
    guint64 delta = start - previous;
    guint8 encoded[GUM_MACHO_ULEB128_MAX_SIZE];
    guint n;

    n = 0;
    do
    {
      encoded[n] = delta & 0x7f;
      delta >>= 7;
      if (delta != 0)
        encoded[n] |= 0x80;
      n++;
    }
    while (delta != 0);

    gum_macho_put_bytes (linkedit, encoded, n);

    previous = start;
  }

  gum_macho_put_bytes (linkedit, "", 1);
  gum_macho_put_padding (linkedit, 8);
}

static void
gum_macho_put_data_in_code (const GumStalkerCacheImage * image,
                            guint64 payload_offset,
                            GumMetalArray * linkedit)
{
  const GumStalkerCacheImageData * data = image->data_in_code.data;
  guint i;

  for (i = 0; i != image->data_in_code.length; i++)
  {
    guint64 offset = payload_offset + data[i].range.offset;
    guint32 remaining = data[i].range.size;

    while (remaining != 0)
    {
      GumDataInCodeEntry entry;

      entry.offset = offset;
      entry.length = MIN (remaining, GUM_MACHO_DATA_IN_CODE_MAX_LENGTH);
      entry.kind = GUM_DICE_KIND_DATA;
      gum_macho_put_bytes (linkedit, &entry, sizeof (entry));

      offset += entry.length;
      remaining -= entry.length;
    }
  }
}

static void
gum_macho_put_bytes (GumMetalArray * array,
                     gconstpointer data,
                     gsize size)
{
  gum_metal_array_ensure_capacity (array, array->length + size);
  memcpy ((guint8 *) array->data + array->length, data, size);
  array->length += size;
}

static void
gum_macho_put_padding (GumMetalArray * array,
                       gsize alignment)
{
  gsize padding = GUM_ALIGN_SIZE (array->length, alignment) - array->length;

  gum_metal_array_ensure_capacity (array, array->length + padding);
  memset ((guint8 *) array->data + array->length, 0, padding);
  array->length += padding;
}

static gsize
gum_macho_measure_code_signature (guint64 code_limit)
{
  return sizeof (GumCsSuperBlob) + sizeof (GumCsBlobIndex) +
      gum_macho_measure_code_directory (code_limit);
}

static gsize
gum_macho_measure_code_directory (guint64 code_limit)
{
  return GUM_CS_CD_HEADER_SIZE_EXECSEG +
      sizeof (GUM_MACHO_CODE_SIGNATURE_IDENTIFIER) +
      (gum_macho_count_code_pages (code_limit) * GUM_CS_HASH_SHA256_SIZE);
}

static guint64
gum_macho_count_code_pages (guint64 code_limit)
{
  return (code_limit + GUM_MACHO_CODE_SIGNATURE_PAGE_SIZE - 1) /
      GUM_MACHO_CODE_SIGNATURE_PAGE_SIZE;
}

static void
gum_macho_put_code_signature (const GumMetalArray * prefix,
                              const GumStalkerCacheImage * image,
                              const GumStalkerCacheImageHeader * header,
                              const GumMachoLinkedit * linkedit,
                              GumMetalArray * suffix)
{
  guint64 code_limit;
  gsize directory_size;
  guint8 * signature, * directory, * hashes;
  GumCsSuperBlob * sb;
  GumCsDirectory * cd;
  const GumMachoFilePiece pieces[] = {
    { prefix->data, 0, prefix->length },
    { image->payload.data, header->payload_offset, image->payload.length },
    { suffix->data, linkedit->offset, linkedit->code_signature_offset },
  };

  code_limit = linkedit->offset + linkedit->code_signature_offset;
  directory_size = gum_macho_measure_code_directory (code_limit);

  signature = (guint8 *) suffix->data + linkedit->code_signature_offset;
  memset (signature, 0, linkedit->code_signature_size);

  sb = (GumCsSuperBlob *) signature;
  sb->magic = GUINT32_TO_BE (GUM_CS_MAGIC_EMBEDDED_SIGNATURE);
  sb->length = GUINT32_TO_BE (linkedit->code_signature_size);
  sb->count = GUINT32_TO_BE (1);

  directory = (guint8 *) &sb->index[1];
  sb->index[0].type = GUINT32_TO_BE (GUM_CS_SLOT_CODE_DIRECTORY);
  sb->index[0].offset = GUINT32_TO_BE (directory - signature);

  hashes = directory + GUM_CS_CD_HEADER_SIZE_EXECSEG +
      sizeof (GUM_MACHO_CODE_SIGNATURE_IDENTIFIER);

  cd = (GumCsDirectory *) directory;
  cd->magic = GUINT32_TO_BE (GUM_CS_MAGIC_CODE_DIRECTORY);
  cd->length = GUINT32_TO_BE (directory_size);
  cd->version = GUINT32_TO_BE (GUM_CS_CD_VERSION_EXECSEG);
  cd->flags = GUINT32_TO_BE (GUM_MACHO_CODE_SIGNATURE_FLAGS);
  cd->hash_offset = GUINT32_TO_BE (hashes - directory);
  cd->ident_offset = GUINT32_TO_BE (GUM_CS_CD_HEADER_SIZE_EXECSEG);
  cd->num_code_slots = GUINT32_TO_BE (gum_macho_count_code_pages (code_limit));
  cd->code_limit = GUINT32_TO_BE (code_limit);
  cd->hash_size = GUM_CS_HASH_SHA256_SIZE;
  cd->hash_type = GUM_CS_HASH_SHA256;
  cd->page_size = GUM_MACHO_CODE_SIGNATURE_PAGE_SHIFT;
  gum_macho_put_u64_be (directory + GUM_CS_CD_EXEC_SEG_LIMIT_OFFSET,
      header->payload_offset + image->code.offset + image->code.size);

  memcpy (directory + GUM_CS_CD_HEADER_SIZE_EXECSEG,
      GUM_MACHO_CODE_SIGNATURE_IDENTIFIER,
      sizeof (GUM_MACHO_CODE_SIGNATURE_IDENTIFIER));

  gum_macho_hash_pages (pieces, G_N_ELEMENTS (pieces), code_limit, hashes);
}

static void
gum_macho_hash_pages (const GumMachoFilePiece * pieces,
                      guint n_pieces,
                      guint64 code_limit,
                      guint8 * hashes)
{
  guint8 * scratch;
  guint64 start;
  guint i;

  scratch = gum_internal_malloc (GUM_MACHO_CODE_SIGNATURE_PAGE_SIZE);

  for (start = 0, i = 0;
      start < code_limit;
      start += GUM_MACHO_CODE_SIGNATURE_PAGE_SIZE,
        hashes += GUM_CS_HASH_SHA256_SIZE)
  {
    guint64 size = MIN (GUM_MACHO_CODE_SIGNATURE_PAGE_SIZE, code_limit - start);
    const GumMachoFilePiece * piece;

    while (pieces[i].offset + pieces[i].size <= start)
      i++;
    piece = &pieces[i];

    if (piece->offset <= start && start + size <= piece->offset + piece->size)
    {
      CC_SHA256 (piece->data + (start - piece->offset), size, hashes);
      continue;
    }

    gum_macho_assemble_page (pieces, n_pieces, start, size, scratch);
    CC_SHA256 (scratch, size, hashes);
  }

  gum_internal_free (scratch);
}

static void
gum_macho_assemble_page (const GumMachoFilePiece * pieces,
                         guint n_pieces,
                         guint64 start,
                         guint64 size,
                         guint8 * page)
{
  guint i;

  memset (page, 0, size);

  for (i = 0; i != n_pieces; i++)
  {
    const GumMachoFilePiece * piece = &pieces[i];
    guint64 from = MAX (start, piece->offset);
    guint64 to = MIN (start + size, piece->offset + piece->size);

    if (from < to)
      memcpy (page + (from - start), piece->data + (from - piece->offset),
          to - from);
  }
}

static void
gum_macho_put_u64_be (guint8 * location,
                      guint64 value)
{
  value = GUINT64_TO_BE (value);
  memcpy (location, &value, sizeof (value));
}

static void
gum_macho_add_text_segment (GumMachHeader64 * mh,
                            const GumStalkerCacheImage * image,
                            const GumStalkerCacheImageHeader * header)
{
  const GumStalkerCacheImageTable * tables = image->tables.data;
  guint64 end;
  guint n_tables, i;
  GumSection64 * section;

  end = header->payload_offset + image->code.offset + image->code.size;
  n_tables = gum_macho_count_tables_before_code (image);

  section = gum_macho_add_segment (mh, GUM_MACHO_TEXT_SEGMENT, 0, end,
      GUM_VM_PROT_READ | GUM_VM_PROT_EXECUTE, 1 + n_tables + 1);

  gum_macho_copy_name (section->sectname, "", GUM_MACHO_CACHE_HEADER_SECTION);
  gum_macho_section_init (section++, GUM_MACHO_TEXT_SEGMENT,
      header->payload_offset - sizeof (*header), sizeof (*header),
      GUM_MACHO_TABLE_ALIGNMENT_SHIFT, 0);

  for (i = 0; i != n_tables; i++)
  {
    gum_macho_section_init_table (section++, GUM_MACHO_TEXT_SEGMENT,
        &tables[i], header->payload_offset);
  }

  gum_macho_copy_name (section->sectname, "", "__text");
  gum_macho_section_init (section, GUM_MACHO_TEXT_SEGMENT,
      header->payload_offset + image->code.offset, image->code.size,
      GUM_MACHO_CODE_ALIGNMENT_SHIFT,
      GUM_S_ATTR_PURE_INSTRUCTIONS | GUM_S_ATTR_SOME_INSTRUCTIONS);
}

static void
gum_macho_add_tables_segment (GumMachHeader64 * mh,
                              const GumStalkerCacheImage * image,
                              const GumStalkerCacheImageHeader * header)
{
  const GumStalkerCacheImageTable * tables = image->tables.data;
  guint64 start;
  guint first, i;
  GumSection64 * section;

  start = header->payload_offset + image->code.offset + image->code.size;
  first = gum_macho_count_tables_before_code (image);

  section = gum_macho_add_segment (mh, GUM_MACHO_TABLES_SEGMENT, start,
      header->payload_offset + header->payload_size - start, GUM_VM_PROT_READ,
      image->tables.length - first);

  for (i = first; i != image->tables.length; i++)
  {
    gum_macho_section_init_table (section++, GUM_MACHO_TABLES_SEGMENT,
        &tables[i], header->payload_offset);
  }
}

static guint
gum_macho_count_tables_before_code (const GumStalkerCacheImage * image)
{
  const GumStalkerCacheImageTable * tables = image->tables.data;
  guint n;

  n = 0;
  while (n != image->tables.length &&
      tables[n].range.offset < image->code.offset)
  {
    n++;
  }

  return n;
}

static void
gum_macho_add_linkedit_segment (GumMachHeader64 * mh,
                                const GumMachoLinkedit * linkedit)
{
  gum_macho_add_segment (mh, GUM_MACHO_LINKEDIT_SEGMENT, linkedit->offset,
      linkedit->code_signature_offset + linkedit->code_signature_size,
      GUM_VM_PROT_READ, 0);
}

static void
gum_macho_add_uuid (GumMachHeader64 * mh,
                    const guint8 * id)
{
  GumUUIDCommand * command;

  command = gum_macho_add_command (mh, GUM_LC_UUID, sizeof (GumUUIDCommand));
  memcpy (command->uuid, id, sizeof (command->uuid));
}

static void
gum_macho_add_build_version (GumMachHeader64 * mh,
                             const GumStalkerCacheTarget * target)
{
  GumBuildVersionCommand * command;

  command = gum_macho_add_command (mh, GUM_LC_BUILD_VERSION,
      sizeof (GumBuildVersionCommand));
  command->platform = gum_macho_platform_from_os (target->os);
  command->minos = target->os_version;
  command->sdk = target->os_version;
}

static void
gum_macho_add_libsystem (GumMachHeader64 * mh)
{
  GumDylibCommand * command;

  command = gum_macho_add_command (mh, GUM_LC_LOAD_DYLIB,
      GUM_ALIGN_SIZE (sizeof (GumDylibCommand) + sizeof (GUM_MACHO_LIBSYSTEM),
        8));
  command->dylib.name.offset = sizeof (GumDylibCommand);
  command->dylib.current_version = 0x10000;
  command->dylib.compatibility_version = 0x10000;
  memcpy (command + 1, GUM_MACHO_LIBSYSTEM, sizeof (GUM_MACHO_LIBSYSTEM));
}

static void
gum_macho_add_symbol_table (GumMachHeader64 * mh,
                            const GumMachoLinkedit * linkedit)
{
  GumSymtabCommand * command;

  command = gum_macho_add_command (mh, GUM_LC_SYMTAB,
      sizeof (GumSymtabCommand));
  command->symoff = linkedit->offset;
  command->stroff = linkedit->offset;
}

static void
gum_macho_add_linkedit_data (GumMachHeader64 * mh,
                             guint32 cmd,
                             guint64 linkedit_offset,
                             guint32 offset,
                             guint32 size)
{
  GumLinkeditDataCommand * command;

  command = gum_macho_add_command (mh, cmd, sizeof (GumLinkeditDataCommand));
  command->dataoff = linkedit_offset + offset;
  command->datasize = size;
}

static GumSection64 *
gum_macho_add_segment (GumMachHeader64 * mh,
                       const gchar * name,
                       guint64 offset,
                       guint64 file_size,
                       GumDarwinPageProtection protection,
                       guint32 n_sections)
{
  GumSegmentCommand64 * command;

  command = gum_macho_add_command (mh, GUM_LC_SEGMENT_64,
      sizeof (GumSegmentCommand64) + (n_sections * sizeof (GumSection64)));
  gum_macho_copy_name (command->segname, "", name);
  command->vmaddr = offset;
  command->vmsize = GUM_ALIGN_SIZE (file_size, GUM_MACHO_SEGMENT_ALIGNMENT);
  command->fileoff = offset;
  command->filesize = file_size;
  command->maxprot = protection;
  command->initprot = protection;
  command->nsects = n_sections;

  return (GumSection64 *) (command + 1);
}

static gpointer
gum_macho_add_command (GumMachHeader64 * mh,
                       guint32 cmd,
                       guint32 size)
{
  GumLoadCommand * command;

  command = (GumLoadCommand *) ((guint8 *) (mh + 1) + mh->sizeofcmds);
  command->cmd = cmd;
  command->cmdsize = size;

  mh->ncmds++;
  mh->sizeofcmds += size;

  return command;
}

static void
gum_macho_section_init (GumSection64 * section,
                        const gchar * segment_name,
                        guint64 offset,
                        guint64 size,
                        guint32 alignment_shift,
                        guint32 flags)
{
  gum_macho_copy_name (section->segname, "", segment_name);
  section->addr = offset;
  section->size = size;
  section->offset = offset;
  section->align = alignment_shift;
  section->flags = flags;
}

static void
gum_macho_section_init_table (GumSection64 * section,
                              const gchar * segment_name,
                              const GumStalkerCacheImageTable * table,
                              guint64 payload_offset)
{
  gum_macho_copy_name (section->sectname, "__", table->name);
  gum_macho_section_init (section, segment_name,
      payload_offset + table->range.offset, table->range.size,
      GUM_MACHO_TABLE_ALIGNMENT_SHIFT, 0);
}

static void
gum_macho_copy_name (gchar * destination,
                     const gchar * prefix,
                     const gchar * name)
{
  gsize prefix_length;

  prefix_length = strlen (prefix);
  memcpy (destination, prefix, prefix_length);
  memcpy (destination + prefix_length, name,
      strnlen (name, GUM_MACHO_NAME_SIZE - prefix_length));
}

static GumMachoCpuType
gum_macho_cpu_type_from_gum (GumCpuType cpu_type)
{
  switch (cpu_type)
  {
    case GUM_CPU_IA32:
      return GUM_MACHO_CPU_X86;
    case GUM_CPU_AMD64:
      return GUM_MACHO_CPU_X86_64;
    case GUM_CPU_ARM:
      return GUM_MACHO_CPU_ARM;
    case GUM_CPU_ARM64:
      return GUM_MACHO_CPU_ARM64;
    default:
      return 0;
  }
}

static guint32
gum_macho_platform_from_os (GumOS os)
{
  switch (os)
  {
    case GUM_OS_MACOS:
      return GUM_PLATFORM_MACOS;
    case GUM_OS_IOS:
      return GUM_PLATFORM_IOS;
    case GUM_OS_WATCHOS:
      return GUM_PLATFORM_WATCHOS;
    case GUM_OS_TVOS:
      return GUM_PLATFORM_TVOS;
    case GUM_OS_XROS:
      return GUM_PLATFORM_XROS;
    default:
      return 0;
  }
}

static gboolean
gum_macho_find_cache_header (gconstpointer file,
                             gsize size,
                             GumStalkerCacheImageHeader * header)
{
  return gum_macho_find_command (file, size,
      gum_macho_segment_find_cache_header, header);
}

static gboolean
gum_macho_segment_find_cache_header (const GumLoadCommand * command,
                                     gconstpointer file,
                                     gsize size,
                                     gpointer user_data)
{
  GumStalkerCacheImageHeader * header = user_data;
  const GumSegmentCommand64 * segment = (const GumSegmentCommand64 *) command;
  const GumSection64 * sections = (const GumSection64 *) (segment + 1);
  guint32 i;

  if (command->cmd != GUM_LC_SEGMENT_64 ||
      command->cmdsize < sizeof (GumSegmentCommand64) ||
      segment->nsects > (command->cmdsize - sizeof (GumSegmentCommand64)) /
          sizeof (GumSection64))
  {
    return FALSE;
  }

  for (i = 0; i != segment->nsects; i++)
  {
    const GumSection64 * section = &sections[i];

    if (strncmp (section->sectname, GUM_MACHO_CACHE_HEADER_SECTION,
          sizeof (section->sectname)) == 0 &&
        section->size == sizeof (GumStalkerCacheImageHeader) &&
        section->offset <= size &&
        size - section->offset >= sizeof (GumStalkerCacheImageHeader))
    {
      memcpy (header, (const guint8 *) file + section->offset,
          sizeof (GumStalkerCacheImageHeader));
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_macho_prepare_mapping (GumStalkerCacheFsHandle handle,
                           gconstpointer file,
                           gsize size)
{
  const GumLinkeditDataCommand * signature;

  return gum_macho_find_command (file, size,
        gum_macho_command_find_code_signature, &signature) &&
      _gum_stalker_cache_fs_attach_signature (handle, signature->dataoff,
        signature->datasize);
}

static gboolean
gum_macho_command_find_code_signature (const GumLoadCommand * command,
                                       gconstpointer file,
                                       gsize size,
                                       gpointer user_data)
{
  const GumLinkeditDataCommand ** signature = user_data;
  const GumLinkeditDataCommand * candidate =
      (const GumLinkeditDataCommand *) command;

  if (command->cmd != GUM_LC_CODE_SIGNATURE ||
      command->cmdsize < sizeof (GumLinkeditDataCommand) ||
      candidate->dataoff > size ||
      size - candidate->dataoff < candidate->datasize)
  {
    return FALSE;
  }

  *signature = candidate;

  return TRUE;
}

static gboolean
gum_macho_find_command (gconstpointer file,
                        gsize size,
                        GumMachoFoundCommandFunc func,
                        gpointer user_data)
{
  const GumMachHeader64 * mh = file;
  const guint8 * command, * end;
  guint32 i;

  if (size < sizeof (GumMachHeader64) ||
      mh->magic != GUM_MH_MAGIC_64 ||
      mh->sizeofcmds > size - sizeof (GumMachHeader64))
  {
    return FALSE;
  }

  command = (const guint8 *) (mh + 1);
  end = command + mh->sizeofcmds;

  for (i = 0; i != mh->ncmds; i++)
  {
    const GumLoadCommand * lc = (const GumLoadCommand *) command;

    if ((gsize) (end - command) < sizeof (GumLoadCommand) ||
        lc->cmdsize < sizeof (GumLoadCommand) ||
        lc->cmdsize > (gsize) (end - command))
    {
      return FALSE;
    }

    if (func (lc, file, size, user_data))
      return TRUE;

    command += lc->cmdsize;
  }

  return FALSE;
}
