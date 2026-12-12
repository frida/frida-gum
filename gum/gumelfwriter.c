/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#include "gumelfmodule-priv.h"

#include <string.h>

#define GUM_ELF_SEGMENT_ALIGNMENT (16 * 1024)
#define GUM_ELF_N_SEGMENTS 3
#define GUM_ELF_CODE_ALIGNMENT (16 * 1024)
#define GUM_ELF_TABLE_ALIGNMENT 8
#define GUM_ELF_NOTE_ALIGNMENT 4
#define GUM_ELF_NOTE_OWNER_GUM "Gum"
#define GUM_ELF_NOTE_GUM_STALKER_CACHE 0x67616d69
#define GUM_ELF_TABLE_SECTION_PREFIX ".gum."
#define GUM_ELF_ARM64_MAPPING_SYMBOL_NAMES "\0$x\0$d"
#define GUM_ELF_ARM_MAPPING_SYMBOL_NAMES "\0$a\0$d\0$t"
#define GUM_ELF_MAPPING_SYMBOL_CODE 1
#define GUM_ELF_MAPPING_SYMBOL_DATA 4
#define GUM_ELF_MAPPING_SYMBOL_THUMB 7

typedef struct _GumElfSectionTable GumElfSectionTable;
typedef struct _GumElfModeChange GumElfModeChange;

struct _GumElfSectionTable
{
  GumMetalArray headers;
  GumMetalArray names;
};

struct _GumElfModeChange
{
  guint64 offset;
  gint data_delta;
  gint thumb_delta;
};

static void gum_elf_wrap_cache_image (const GumStalkerCacheImage * image,
    const GumStalkerCacheImageHeader * header,
    const GumStalkerCacheTarget * target, const guint8 * id,
    GumMetalArray * prefix, GumMetalArray * suffix, guint64 * suffix_offset);
static void gum_elf_add_notes (GumElfSectionTable * sections,
    const GumStalkerCacheImageHeader * header, const guint8 * id,
    GumMetalArray * prefix, GumElfPhdr * segment);
static void gum_elf_add_note (GumElfSectionTable * sections,
    const gchar * section_name, const gchar * owner, guint32 type,
    gconstpointer description, gsize description_size,
    GumMetalArray * prefix);
static guint gum_elf_add_payload_sections (GumElfSectionTable * sections,
    const GumStalkerCacheImage * image,
    const GumStalkerCacheImageHeader * header);
static void gum_elf_add_table_section (GumElfSectionTable * sections,
    const GumStalkerCacheImageTable * table, guint64 payload_offset);
static void gum_elf_add_mapping_symbols (GumElfSectionTable * sections,
    const GumStalkerCacheImage * image, GumElfClass klass,
    guint64 payload_offset, guint code_section, GumMetalArray * suffix,
    guint64 suffix_offset);
static void gum_elf_put_arm64_mapping_symbols (
    const GumStalkerCacheImage * image, GumElfClass klass,
    guint64 payload_offset, guint code_section, GumMetalArray * suffix);
static void gum_elf_put_arm_mapping_symbols (const GumStalkerCacheImage * image,
    GumElfClass klass, guint64 payload_offset, guint code_section,
    GumMetalArray * suffix);
static void gum_elf_add_mode_change (GumMetalArray * changes, guint64 offset,
    gint data_delta, gint thumb_delta);
static gint gum_elf_compare_mode_changes (gconstpointer a, gconstpointer b);
static void gum_elf_put_symbol (GumMetalArray * array, GumElfClass klass,
    guint32 name, guint16 section, guint64 value);
static gsize gum_elf_measure_symbol (GumElfClass klass);
static void gum_elf_put_section_headers (GumElfSectionTable * sections,
    GumElfClass klass, GumMetalArray * prefix, GumElfEhdr * ehdr);
static void gum_elf_put_section_header (GumMetalArray * array,
    GumElfClass klass, const GumElfShdr * shdr);
static void gum_elf_section_table_init (GumElfSectionTable * self);
static void gum_elf_section_table_free (GumElfSectionTable * self);
static GumElfShdr * gum_elf_section_table_add (GumElfSectionTable * self,
    const gchar * prefix, const gchar * name, GumElfSectionType type,
    guint64 flags, guint64 offset, guint64 size, guint64 alignment);
static void gum_elf_put_bytes (GumMetalArray * array, gconstpointer data,
    gsize size);
static void gum_elf_put_padding (GumMetalArray * array, gsize alignment);
static gsize gum_elf_measure_headers (GumElfClass klass);
static void gum_elf_header_init (GumElfEhdr * ehdr, GumElfClass klass,
    GumCpuType cpu_type);
static void gum_elf_segment_init (GumElfPhdr * segment, GumElfPhdrType type,
    guint64 offset, guint64 size, GumElfPhdrFlags flags, guint64 alignment);
static void gum_elf_put_headers (const GumElfEhdr * ehdr,
    const GumElfPhdr * segments, GumElfClass klass, guint8 * data);
static GumElfClass gum_elf_class_from_cpu_type (GumCpuType cpu_type);
static GumElfMachine gum_elf_machine_from_cpu_type (GumCpuType cpu_type);

static gboolean gum_elf_find_cache_header (gconstpointer file, gsize size,
    GumStalkerCacheImageHeader * header);
static void gum_elf_read_segment (const guint8 * data, GumElfClass klass,
    GumElfPhdr * segment);
static gboolean gum_elf_notes_find_cache_header (const guint8 * notes,
    gsize size, GumStalkerCacheImageHeader * header);
static gboolean gum_elf_prepare_mapping (GumStalkerCacheFsHandle handle,
    gconstpointer file, gsize size);

const GumStalkerCacheContainer _gum_stalker_cache_elf_container =
{
  gum_elf_wrap_cache_image,
  gum_elf_find_cache_header,
  gum_elf_prepare_mapping,
};

static void
gum_elf_wrap_cache_image (const GumStalkerCacheImage * image,
                          const GumStalkerCacheImageHeader * header,
                          const GumStalkerCacheTarget * target,
                          const guint8 * id,
                          GumMetalArray * prefix,
                          GumMetalArray * suffix,
                          guint64 * suffix_offset)
{
  const GumElfClass klass = gum_elf_class_from_cpu_type (image->cpu_type);
  GumElfEhdr ehdr;
  GumElfPhdr segments[GUM_ELF_N_SEGMENTS];
  GumElfSectionTable sections;
  guint code_section;
  guint64 code_end, payload_end;

  gum_metal_array_ensure_capacity (prefix, header->payload_offset);
  memset (prefix->data, 0, header->payload_offset);
  prefix->length = gum_elf_measure_headers (klass);

  memset (&ehdr, 0, sizeof (ehdr));

  gum_elf_section_table_init (&sections);
  gum_elf_add_notes (&sections, header, id, prefix, &segments[2]);
  code_section = gum_elf_add_payload_sections (&sections, image, header);

  code_end = header->payload_offset + image->code.offset + image->code.size;
  payload_end = header->payload_offset + header->payload_size;
  *suffix_offset = GUM_ALIGN_SIZE (payload_end, sizeof (guint64));

  gum_elf_add_mapping_symbols (&sections, image, klass, header->payload_offset,
      code_section, suffix, *suffix_offset);
  gum_elf_put_section_headers (&sections, klass, prefix, &ehdr);
  gum_elf_section_table_free (&sections);

  prefix->length = header->payload_offset;

  gum_elf_header_init (&ehdr, klass, image->cpu_type);
  gum_elf_segment_init (&segments[0], GUM_ELF_PHDR_LOAD, 0, code_end,
      GUM_ELF_PHDR_R | GUM_ELF_PHDR_X, GUM_ELF_SEGMENT_ALIGNMENT);
  gum_elf_segment_init (&segments[1], GUM_ELF_PHDR_LOAD, code_end,
      payload_end - code_end, GUM_ELF_PHDR_R, GUM_ELF_SEGMENT_ALIGNMENT);
  gum_elf_put_headers (&ehdr, segments, klass, prefix->data);
}

static void
gum_elf_add_notes (GumElfSectionTable * sections,
                   const GumStalkerCacheImageHeader * header,
                   const guint8 * id,
                   GumMetalArray * prefix,
                   GumElfPhdr * segment)
{
  guint64 start = prefix->length;

  gum_elf_add_note (sections, ".note.gnu.build-id", GUM_ELF_NOTE_OWNER_GNU,
      GUM_ELF_NOTE_GNU_BUILD_ID, id, GUM_STALKER_CACHE_IMAGE_ID_SIZE, prefix);
  gum_elf_add_note (sections, ".note.gum.stalker-cache",
      GUM_ELF_NOTE_OWNER_GUM, GUM_ELF_NOTE_GUM_STALKER_CACHE, header,
      sizeof (GumStalkerCacheImageHeader), prefix);

  gum_elf_segment_init (segment, GUM_ELF_PHDR_NOTE, start,
      prefix->length - start, GUM_ELF_PHDR_R, GUM_ELF_NOTE_ALIGNMENT);
}

static void
gum_elf_add_note (GumElfSectionTable * sections,
                  const gchar * section_name,
                  const gchar * owner,
                  guint32 type,
                  gconstpointer description,
                  gsize description_size,
                  GumMetalArray * prefix)
{
  guint64 offset = prefix->length;
  GumElfNoteHeader note;

  note.name_size = strlen (owner) + 1;
  note.desc_size = description_size;
  note.type = type;

  gum_elf_put_bytes (prefix, &note, sizeof (note));
  gum_elf_put_bytes (prefix, owner, note.name_size);
  gum_elf_put_padding (prefix, GUM_ELF_NOTE_ALIGNMENT);
  gum_elf_put_bytes (prefix, description, description_size);
  gum_elf_put_padding (prefix, GUM_ELF_NOTE_ALIGNMENT);

  gum_elf_section_table_add (sections, "", section_name, GUM_ELF_SECTION_NOTE,
      GUM_ELF_SECTION_FLAG_ALLOC, offset, prefix->length - offset,
      GUM_ELF_NOTE_ALIGNMENT);
}

static guint
gum_elf_add_payload_sections (GumElfSectionTable * sections,
                              const GumStalkerCacheImage * image,
                              const GumStalkerCacheImageHeader * header)
{
  const GumStalkerCacheImageTable * tables = image->tables.data;
  guint i, code_section;

  for (i = 0; i != image->tables.length &&
      tables[i].range.offset < image->code.offset; i++)
  {
    gum_elf_add_table_section (sections, &tables[i], header->payload_offset);
  }

  gum_elf_section_table_add (sections, "", ".text",
      GUM_ELF_SECTION_PROGBITS,
      GUM_ELF_SECTION_FLAG_ALLOC | GUM_ELF_SECTION_FLAG_EXECINSTR,
      header->payload_offset + image->code.offset, image->code.size,
      GUM_ELF_CODE_ALIGNMENT);
  code_section = sections->headers.length - 1;

  for (; i != image->tables.length; i++)
    gum_elf_add_table_section (sections, &tables[i], header->payload_offset);

  return code_section;
}

static void
gum_elf_add_table_section (GumElfSectionTable * sections,
                           const GumStalkerCacheImageTable * table,
                           guint64 payload_offset)
{
  gum_elf_section_table_add (sections, GUM_ELF_TABLE_SECTION_PREFIX,
      table->name, GUM_ELF_SECTION_PROGBITS, GUM_ELF_SECTION_FLAG_ALLOC,
      payload_offset + table->range.offset, table->range.size,
      GUM_ELF_TABLE_ALIGNMENT);
}

static void
gum_elf_add_mapping_symbols (GumElfSectionTable * sections,
                             const GumStalkerCacheImage * image,
                             GumElfClass klass,
                             guint64 payload_offset,
                             guint code_section,
                             GumMetalArray * suffix,
                             guint64 suffix_offset)
{
  const gchar * names;
  gsize names_size;
  guint64 symbols_offset;
  GumElfShdr * symbols;

  switch (image->cpu_type)
  {
    case GUM_CPU_ARM:
      names = GUM_ELF_ARM_MAPPING_SYMBOL_NAMES;
      names_size = sizeof (GUM_ELF_ARM_MAPPING_SYMBOL_NAMES);
      break;
    case GUM_CPU_ARM64:
      names = GUM_ELF_ARM64_MAPPING_SYMBOL_NAMES;
      names_size = sizeof (GUM_ELF_ARM64_MAPPING_SYMBOL_NAMES);
      break;
    default:
      return;
  }

  symbols_offset = suffix_offset + suffix->length;

  gum_elf_put_symbol (suffix, klass, 0, GUM_ELF_SHDR_INDEX_UNDEF, 0);
  if (image->cpu_type == GUM_CPU_ARM)
  {
    gum_elf_put_arm_mapping_symbols (image, klass, payload_offset,
        code_section, suffix);
  }
  else
  {
    gum_elf_put_arm64_mapping_symbols (image, klass, payload_offset,
        code_section, suffix);
  }

  symbols = gum_elf_section_table_add (sections, "", ".symtab",
      GUM_ELF_SECTION_SYMTAB, 0, symbols_offset,
      suffix_offset + suffix->length - symbols_offset,
      (klass == GUM_ELF_CLASS_32) ? sizeof (guint32) : sizeof (guint64));
  symbols->link = sections->headers.length;
  symbols->info = symbols->size / gum_elf_measure_symbol (klass);
  symbols->entsize = gum_elf_measure_symbol (klass);

  gum_elf_section_table_add (sections, "", ".strtab", GUM_ELF_SECTION_STRTAB,
      0, suffix_offset + suffix->length, names_size, 1);
  gum_elf_put_bytes (suffix, names, names_size);
}

static void
gum_elf_put_arm64_mapping_symbols (const GumStalkerCacheImage * image,
                                   GumElfClass klass,
                                   guint64 payload_offset,
                                   guint code_section,
                                   GumMetalArray * suffix)
{
  const GumStalkerCacheImageData * data = image->data_in_code.data;
  guint64 code_start, code_end;
  guint i;

  code_start = payload_offset + image->code.offset;
  code_end = code_start + image->code.size;

  gum_elf_put_symbol (suffix, klass, GUM_ELF_MAPPING_SYMBOL_CODE, code_section,
      code_start);

  for (i = 0; i != image->data_in_code.length; i++)
  {
    const GumStalkerCacheImageData * entry = &data[i];
    guint64 start, end;

    if (entry->kind != GUM_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL)
      continue;

    start = payload_offset + entry->range.offset;
    end = start + entry->range.size;

    gum_elf_put_symbol (suffix, klass, GUM_ELF_MAPPING_SYMBOL_DATA,
        code_section, start);
    if (end != code_end)
    {
      gum_elf_put_symbol (suffix, klass, GUM_ELF_MAPPING_SYMBOL_CODE,
          code_section, end);
    }
  }
}

static void
gum_elf_put_arm_mapping_symbols (const GumStalkerCacheImage * image,
                                 GumElfClass klass,
                                 guint64 payload_offset,
                                 guint code_section,
                                 GumMetalArray * suffix)
{
  const GumStalkerCacheImageData * data = image->data_in_code.data;
  const GumStalkerCacheImageRange * thumb = image->thumb_code.data;
  const GumElfModeChange * changes;
  GumMetalArray array;
  guint64 code_start, code_end, offset;
  gint in_data, in_thumb;
  guint32 mode, i, n;

  gum_metal_array_init (&array, sizeof (GumElfModeChange));

  for (i = 0; i != image->data_in_code.length; i++)
  {
    const GumStalkerCacheImageData * entry = &data[i];
    guint64 start;

    if (entry->kind != GUM_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL)
      continue;

    start = payload_offset + entry->range.offset;
    gum_elf_add_mode_change (&array, start, 1, 0);
    gum_elf_add_mode_change (&array, start + entry->range.size, -1, 0);
  }

  for (i = 0; i != image->thumb_code.length; i++)
  {
    guint64 start = payload_offset + thumb[i].offset;

    gum_elf_add_mode_change (&array, start, 0, 1);
    gum_elf_add_mode_change (&array, start + thumb[i].size, 0, -1);
  }

  qsort (array.data, array.length, sizeof (GumElfModeChange),
      gum_elf_compare_mode_changes);

  code_start = payload_offset + image->code.offset;
  code_end = code_start + image->code.size;

  changes = array.data;
  n = array.length;
  in_data = 0;
  in_thumb = 0;
  mode = 0;
  offset = code_start;
  i = 0;

  while (TRUE)
  {
    guint32 current;

    for (; i != n && changes[i].offset == offset; i++)
    {
      in_data += changes[i].data_delta;
      in_thumb += changes[i].thumb_delta;
    }

    if (in_data != 0)
      current = GUM_ELF_MAPPING_SYMBOL_DATA;
    else if (in_thumb != 0)
      current = GUM_ELF_MAPPING_SYMBOL_THUMB;
    else
      current = GUM_ELF_MAPPING_SYMBOL_CODE;

    if (current != mode && offset != code_end)
    {
      gum_elf_put_symbol (suffix, klass, current, code_section, offset);
      mode = current;
    }

    if (i == n)
      break;

    offset = changes[i].offset;
  }

  gum_metal_array_free (&array);
}

static void
gum_elf_add_mode_change (GumMetalArray * changes,
                         guint64 offset,
                         gint data_delta,
                         gint thumb_delta)
{
  GumElfModeChange * change = gum_metal_array_append (changes);

  change->offset = offset;
  change->data_delta = data_delta;
  change->thumb_delta = thumb_delta;
}

static gint
gum_elf_compare_mode_changes (gconstpointer a,
                              gconstpointer b)
{
  const GumElfModeChange * change_a = a;
  const GumElfModeChange * change_b = b;

  if (change_a->offset < change_b->offset)
    return -1;
  if (change_a->offset > change_b->offset)
    return 1;
  return 0;
}

static void
gum_elf_put_symbol (GumMetalArray * array,
                    GumElfClass klass,
                    guint32 name,
                    guint16 section,
                    guint64 value)
{
  const guint8 info =
      GUM_ELF_ST_INFO (GUM_ELF_BIND_LOCAL, GUM_ELF_SYMBOL_NOTYPE);

  if (klass == GUM_ELF_CLASS_32)
  {
    GumElfSym32 symbol;

    symbol.name = name;
    symbol.value = value;
    symbol.size = 0;
    symbol.info = info;
    symbol.other = 0;
    symbol.shndx = section;

    gum_elf_put_bytes (array, &symbol, sizeof (symbol));
  }
  else
  {
    GumElfSym symbol;

    symbol.name = name;
    symbol.info = info;
    symbol.other = 0;
    symbol.shndx = section;
    symbol.value = value;
    symbol.size = 0;

    gum_elf_put_bytes (array, &symbol, sizeof (symbol));
  }
}

static gsize
gum_elf_measure_symbol (GumElfClass klass)
{
  return (klass == GUM_ELF_CLASS_32)
      ? sizeof (GumElfSym32)
      : sizeof (GumElfSym);
}

static void
gum_elf_put_section_headers (GumElfSectionTable * sections,
                             GumElfClass klass,
                             GumMetalArray * prefix,
                             GumElfEhdr * ehdr)
{
  GumElfShdr * names_section;
  guint i;

  names_section = gum_elf_section_table_add (sections, "", ".shstrtab",
      GUM_ELF_SECTION_STRTAB, 0, prefix->length, 0, 1);
  names_section->size = sections->names.length;
  gum_elf_put_bytes (prefix, sections->names.data, sections->names.length);

  gum_elf_put_padding (prefix, sizeof (guint64));
  ehdr->shoff = prefix->length;
  ehdr->shnum = sections->headers.length;
  ehdr->shstrndx = sections->headers.length - 1;
  for (i = 0; i != sections->headers.length; i++)
  {
    gum_elf_put_section_header (prefix, klass,
        gum_metal_array_element_at (&sections->headers, i));
  }
}

static void
gum_elf_put_section_header (GumMetalArray * array,
                            GumElfClass klass,
                            const GumElfShdr * shdr)
{
  GumElfShdr32 shdr32;

  if (klass == GUM_ELF_CLASS_64)
  {
    gum_elf_put_bytes (array, shdr, sizeof (GumElfShdr));
    return;
  }

  shdr32.name = shdr->name;
  shdr32.type = shdr->type;
  shdr32.flags = shdr->flags;
  shdr32.addr = shdr->addr;
  shdr32.offset = shdr->offset;
  shdr32.size = shdr->size;
  shdr32.link = shdr->link;
  shdr32.info = shdr->info;
  shdr32.addralign = shdr->addralign;
  shdr32.entsize = shdr->entsize;

  gum_elf_put_bytes (array, &shdr32, sizeof (shdr32));
}

static void
gum_elf_section_table_init (GumElfSectionTable * self)
{
  gum_metal_array_init (&self->headers, sizeof (GumElfShdr));
  gum_metal_array_init (&self->names, sizeof (gchar));

  gum_elf_section_table_add (self, "", "", GUM_ELF_SECTION_NULL, 0, 0, 0, 0);
}

static void
gum_elf_section_table_free (GumElfSectionTable * self)
{
  gum_metal_array_free (&self->names);
  gum_metal_array_free (&self->headers);
}

static GumElfShdr *
gum_elf_section_table_add (GumElfSectionTable * self,
                           const gchar * prefix,
                           const gchar * name,
                           GumElfSectionType type,
                           guint64 flags,
                           guint64 offset,
                           guint64 size,
                           guint64 alignment)
{
  GumElfShdr * section;

  section = gum_metal_array_append (&self->headers);
  memset (section, 0, sizeof (GumElfShdr));
  section->name = self->names.length;
  section->type = type;
  section->flags = flags;
  section->addr = ((flags & GUM_ELF_SECTION_FLAG_ALLOC) != 0) ? offset : 0;
  section->offset = offset;
  section->size = size;
  section->addralign = alignment;

  gum_elf_put_bytes (&self->names, prefix, strlen (prefix));
  gum_elf_put_bytes (&self->names, name, strlen (name) + 1);

  return section;
}

static void
gum_elf_put_bytes (GumMetalArray * array,
                   gconstpointer data,
                   gsize size)
{
  gum_metal_array_ensure_capacity (array, array->length + size);
  memcpy ((guint8 *) array->data + array->length, data, size);
  array->length += size;
}

static void
gum_elf_put_padding (GumMetalArray * array,
                     gsize alignment)
{
  gsize padding = GUM_ALIGN_SIZE (array->length, alignment) - array->length;

  gum_metal_array_ensure_capacity (array, array->length + padding);
  memset ((guint8 *) array->data + array->length, 0, padding);
  array->length += padding;
}

static gsize
gum_elf_measure_headers (GumElfClass klass)
{
  return (klass == GUM_ELF_CLASS_32)
      ? sizeof (GumElfEhdr32) + (GUM_ELF_N_SEGMENTS * sizeof (GumElfPhdr32))
      : sizeof (GumElfEhdr) + (GUM_ELF_N_SEGMENTS * sizeof (GumElfPhdr));
}

static void
gum_elf_header_init (GumElfEhdr * ehdr,
                     GumElfClass klass,
                     GumCpuType cpu_type)
{
  const gboolean is_32 = klass == GUM_ELF_CLASS_32;

  memcpy (&ehdr->identity.magic, GUM_ELF_MAGIC, sizeof (ehdr->identity.magic));
  ehdr->identity.klass = klass;
  ehdr->identity.data_encoding = (G_BYTE_ORDER == G_LITTLE_ENDIAN)
      ? GUM_ELF_DATA_ENCODING_LSB
      : GUM_ELF_DATA_ENCODING_MSB;
  ehdr->identity.version = GUM_ELF_VERSION_CURRENT;
  ehdr->type = GUM_ELF_DYN;
  ehdr->machine = gum_elf_machine_from_cpu_type (cpu_type);
  ehdr->version = GUM_ELF_VERSION_CURRENT;
  ehdr->phoff = is_32 ? sizeof (GumElfEhdr32) : sizeof (GumElfEhdr);
  ehdr->ehsize = ehdr->phoff;
  ehdr->phentsize = is_32 ? sizeof (GumElfPhdr32) : sizeof (GumElfPhdr);
  ehdr->phnum = GUM_ELF_N_SEGMENTS;
  ehdr->shentsize = is_32 ? sizeof (GumElfShdr32) : sizeof (GumElfShdr);
}

static void
gum_elf_segment_init (GumElfPhdr * segment,
                      GumElfPhdrType type,
                      guint64 offset,
                      guint64 size,
                      GumElfPhdrFlags flags,
                      guint64 alignment)
{
  segment->type = type;
  segment->flags = flags;
  segment->offset = offset;
  segment->vaddr = offset;
  segment->paddr = offset;
  segment->filesz = size;
  segment->memsz = size;
  segment->align = alignment;
}

static void
gum_elf_put_headers (const GumElfEhdr * ehdr,
                     const GumElfPhdr * segments,
                     GumElfClass klass,
                     guint8 * data)
{
  GumElfEhdr32 ehdr32;
  guint i;

  if (klass == GUM_ELF_CLASS_64)
  {
    memcpy (data, ehdr, sizeof (GumElfEhdr));
    memcpy (data + sizeof (GumElfEhdr), segments,
        GUM_ELF_N_SEGMENTS * sizeof (GumElfPhdr));
    return;
  }

  ehdr32.identity = ehdr->identity;
  ehdr32.type = ehdr->type;
  ehdr32.machine = ehdr->machine;
  ehdr32.version = ehdr->version;
  ehdr32.entry = ehdr->entry;
  ehdr32.phoff = ehdr->phoff;
  ehdr32.shoff = ehdr->shoff;
  ehdr32.flags = ehdr->flags;
  ehdr32.ehsize = ehdr->ehsize;
  ehdr32.phentsize = ehdr->phentsize;
  ehdr32.phnum = ehdr->phnum;
  ehdr32.shentsize = ehdr->shentsize;
  ehdr32.shnum = ehdr->shnum;
  ehdr32.shstrndx = ehdr->shstrndx;
  memcpy (data, &ehdr32, sizeof (ehdr32));

  for (i = 0; i != GUM_ELF_N_SEGMENTS; i++)
  {
    const GumElfPhdr * segment = &segments[i];
    GumElfPhdr32 segment32;

    segment32.type = segment->type;
    segment32.offset = segment->offset;
    segment32.vaddr = segment->vaddr;
    segment32.paddr = segment->paddr;
    segment32.filesz = segment->filesz;
    segment32.memsz = segment->memsz;
    segment32.flags = segment->flags;
    segment32.align = segment->align;
    memcpy (data + sizeof (ehdr32) + (i * sizeof (segment32)), &segment32,
        sizeof (segment32));
  }
}

static GumElfClass
gum_elf_class_from_cpu_type (GumCpuType cpu_type)
{
  switch (cpu_type)
  {
    case GUM_CPU_IA32:
    case GUM_CPU_ARM:
    case GUM_CPU_MIPS:
      return GUM_ELF_CLASS_32;
    default:
      return GUM_ELF_CLASS_64;
  }
}

static GumElfMachine
gum_elf_machine_from_cpu_type (GumCpuType cpu_type)
{
  switch (cpu_type)
  {
    case GUM_CPU_IA32:
      return GUM_ELF_MACHINE_386;
    case GUM_CPU_AMD64:
      return GUM_ELF_MACHINE_X86_64;
    case GUM_CPU_ARM:
      return GUM_ELF_MACHINE_ARM;
    case GUM_CPU_ARM64:
      return GUM_ELF_MACHINE_AARCH64;
    case GUM_CPU_MIPS:
      return GUM_ELF_MACHINE_MIPS;
    default:
      return GUM_ELF_MACHINE_NONE;
  }
}

static gboolean
gum_elf_find_cache_header (gconstpointer file,
                           gsize size,
                           GumStalkerCacheImageHeader * header)
{
  const GumElfIdentity * identity = file;
  GumElfClass klass;
  guint64 phoff;
  guint phnum, i;
  gsize phentsize;

  if (size < sizeof (GumElfEhdr32) ||
      memcmp (&identity->magic, GUM_ELF_MAGIC, sizeof (identity->magic)) != 0)
  {
    return FALSE;
  }

  klass = identity->klass;
  switch (klass)
  {
    case GUM_ELF_CLASS_32:
    {
      const GumElfEhdr32 * ehdr = file;

      phoff = ehdr->phoff;
      phnum = ehdr->phnum;
      phentsize = sizeof (GumElfPhdr32);
      if (ehdr->phentsize != phentsize)
        return FALSE;

      break;
    }
    case GUM_ELF_CLASS_64:
    {
      const GumElfEhdr * ehdr = file;

      if (size < sizeof (GumElfEhdr))
        return FALSE;

      phoff = ehdr->phoff;
      phnum = ehdr->phnum;
      phentsize = sizeof (GumElfPhdr);
      if (ehdr->phentsize != phentsize)
        return FALSE;

      break;
    }
    default:
      return FALSE;
  }

  if (phoff > size || phnum > (size - phoff) / phentsize)
    return FALSE;

  for (i = 0; i != phnum; i++)
  {
    GumElfPhdr segment;

    gum_elf_read_segment ((const guint8 *) file + phoff + (i * phentsize),
        klass, &segment);

    if (segment.type == GUM_ELF_PHDR_NOTE &&
        segment.offset <= size &&
        segment.filesz <= size - segment.offset &&
        gum_elf_notes_find_cache_header (
          (const guint8 *) file + segment.offset, segment.filesz, header))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static void
gum_elf_read_segment (const guint8 * data,
                      GumElfClass klass,
                      GumElfPhdr * segment)
{
  GumElfPhdr32 segment32;

  if (klass == GUM_ELF_CLASS_64)
  {
    memcpy (segment, data, sizeof (GumElfPhdr));
    return;
  }

  memcpy (&segment32, data, sizeof (segment32));
  segment->type = segment32.type;
  segment->flags = segment32.flags;
  segment->offset = segment32.offset;
  segment->vaddr = segment32.vaddr;
  segment->paddr = segment32.paddr;
  segment->filesz = segment32.filesz;
  segment->memsz = segment32.memsz;
  segment->align = segment32.align;
}

static gboolean
gum_elf_notes_find_cache_header (const guint8 * notes,
                                 gsize size,
                                 GumStalkerCacheImageHeader * header)
{
  gsize offset = 0;

  while (offset + sizeof (GumElfNoteHeader) <= size)
  {
    GumElfNoteHeader note;
    guint64 name_offset, description_offset, description_end;

    memcpy (&note, notes + offset, sizeof (note));

    name_offset = offset + sizeof (GumElfNoteHeader);
    description_offset = name_offset +
        GUM_ALIGN_UINT64 (note.name_size, GUM_ELF_NOTE_ALIGNMENT);
    description_end = description_offset + note.desc_size;
    if (description_end > size)
      return FALSE;

    if (note.type == GUM_ELF_NOTE_GUM_STALKER_CACHE &&
        note.name_size == sizeof (GUM_ELF_NOTE_OWNER_GUM) &&
        memcmp (notes + name_offset, GUM_ELF_NOTE_OWNER_GUM,
          sizeof (GUM_ELF_NOTE_OWNER_GUM)) == 0 &&
        note.desc_size == sizeof (GumStalkerCacheImageHeader))
    {
      memcpy (header, notes + description_offset,
          sizeof (GumStalkerCacheImageHeader));
      return TRUE;
    }

    offset = GUM_ALIGN_SIZE (description_end, GUM_ELF_NOTE_ALIGNMENT);
  }

  return FALSE;
}

static gboolean
gum_elf_prepare_mapping (GumStalkerCacheFsHandle handle,
                         gconstpointer file,
                         gsize size)
{
  return TRUE;
}
