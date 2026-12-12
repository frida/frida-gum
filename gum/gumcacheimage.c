/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumcodestore-priv.h"

#ifdef GUM_HAVE_STALKER_CACHE

#ifdef GUM_HAVE_SLOTS_IN_CODE
# define GUM_DATA_RUN_ALIGNMENT GUM_STALKER_SLOT_ALIGNMENT
#else
# define GUM_DATA_RUN_ALIGNMENT GUM_CACHE_IMAGE_PAGE_SIZE
#endif

static gboolean gum_cache_image_invalidators_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_data_runs_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_spans_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_data_groups_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_lookup_is_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_regions_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_slot_groups_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_links_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_late_links_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_link_stubs_are_valid (
    const GumCacheImageHeader * header);

gboolean
_gum_cache_image_header_is_valid (const GumCacheImageHeader * header,
                                  gsize size)
{
  const GumCacheImageSection * sections = header->sections;
  guint i;

  if (size < sizeof (GumCacheImageHeader) ||
      header->magic != GUM_CACHE_IMAGE_MAGIC ||
      header->format_version != GUM_CACHE_IMAGE_FORMAT_VERSION ||
      header->code_version != GUM_STALKER_CODE_VERSION ||
      header->page_size != GUM_CACHE_IMAGE_PAGE_SIZE)
  {
    return FALSE;
  }

  for (i = 0; i != GUM_CACHE_IMAGE_N_SECTIONS; i++)
  {
    const GumCacheImageSection * section = &sections[i];

    if (section->offset % 8 != 0 ||
        section->offset > size ||
        size - section->offset < section->size)
    {
      return FALSE;
    }
  }

  return sections[GUM_CACHE_IMAGE_SECTION_BLOCKS].size %
          sizeof (GumCacheImageBlock) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_LOOKUP].size %
          sizeof (GumCacheImageLookupEntry) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_SPANS].size %
          sizeof (GumCacheImageSpan) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_DATA_GROUPS].size %
          sizeof (GumCacheImageDataGroup) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_UNITS].size %
          GUM_STALKER_CACHE_UNIT_ID_SIZE == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_UNITS].size <=
          GUM_CACHE_IMAGE_MAX_UNITS * GUM_STALKER_CACHE_UNIT_ID_SIZE &&
      sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size %
          sizeof (GumCachedExcludedCall) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_LINKS].size %
          sizeof (GumCacheImageLink) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_LATE_LINKS].size %
          sizeof (GumCacheImageLateLink) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_LINK_STUBS].size %
          sizeof (GumCacheImageLinkStub) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_DATA_RUNS].size %
          sizeof (GumCacheImageDataRun) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS].size %
          sizeof (GumCacheImageSlotGroup) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_SLOTS].size % sizeof (guint32) == 0 &&
      header->far_link_stub_size % GUM_CACHE_SLOT_SIZE == 0 &&
      gum_cache_image_invalidators_are_valid (header) &&
      gum_cache_image_data_runs_are_valid (header) &&
      gum_cache_image_spans_are_valid (header) &&
      gum_cache_image_data_groups_are_valid (header) &&
      gum_cache_image_lookup_is_valid (header) &&
      gum_cache_image_regions_are_valid (header) &&
      gum_cache_image_slot_groups_are_valid (header) &&
      gum_cache_image_links_are_valid (header) &&
      gum_cache_image_late_links_are_valid (header) &&
      gum_cache_image_link_stubs_are_valid (header);
}

static gboolean
gum_cache_image_invalidators_are_valid (const GumCacheImageHeader * header)
{
  guint i;

  for (i = 0; i != GUM_STALKER_N_INVALIDATORS; i++)
  {
    if (header->helpers[GUM_STALKER_FIRST_INVALIDATOR + i] >
        GUM_CACHE_IMAGE_PAGE_SIZE - sizeof (guint32))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_cache_image_data_runs_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageDataRun * runs;
  guint n_runs, i;
  guint64 end;

  runs = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS);
  n_runs = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS, sizeof (GumCacheImageDataRun));

  end = 0;
  for (i = 0; i != n_runs; i++)
  {
    const GumCacheImageDataRun * run = &runs[i];

    if (run->offset < end ||
        run->offset % GUM_DATA_RUN_ALIGNMENT != 0 ||
        run->size == 0 ||
        run->size % GUM_DATA_RUN_ALIGNMENT != 0)
    {
      return FALSE;
    }

    end = (guint64) run->offset + run->size;
  }

  return end <= header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;
}

gconstpointer
_gum_cache_image_section_data (const GumCacheImageHeader * header,
                               GumCacheImageSectionId id)
{
  return (const guint8 *) header + header->sections[id].offset;
}

guint
_gum_cache_image_section_length (const GumCacheImageHeader * header,
                                 GumCacheImageSectionId id,
                                 gsize element_size)
{
  return header->sections[id].size / element_size;
}

static gboolean
gum_cache_image_spans_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageSpan * spans;
  const GumCacheImageDataRun * runs;
  guint n_spans, n_runs, i;
  guint64 code_end;

  spans = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_SPANS);
  n_spans = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SPANS, sizeof (GumCacheImageSpan));
  runs = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS);
  n_runs = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS, sizeof (GumCacheImageDataRun));

  code_end = 0;
  for (i = 0; i != n_spans; i++)
  {
    const GumCacheImageSpan * span = &spans[i];
    const guint64 span_end = (guint64) span->code_offset + span->code_size;

    if (span->code_offset != code_end ||
        span->code_size < GUM_CACHE_IMAGE_PAGE_SIZE ||
        span->code_size % GUM_CACHE_IMAGE_PAGE_SIZE != 0 ||
        span->first_data_run > n_runs ||
        span->n_data_runs > n_runs - span->first_data_run ||
        (span->n_data_runs != 0 &&
          (runs[span->first_data_run].offset < span->code_offset ||
           (guint64) runs[span->first_data_run + span->n_data_runs - 1].offset +
             runs[span->first_data_run + span->n_data_runs - 1].size >
             span_end)))
    {
      return FALSE;
    }

    code_end += span->code_size;
  }

  return n_spans != 0 &&
      code_end == header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;
}

static gboolean
gum_cache_image_data_groups_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageDataGroup * groups;
  guint n_groups, i;
  guint64 n_blocks, n_ic_tables;

  groups = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS);
  n_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (GumCacheImageDataGroup));

  n_blocks = 0;
  n_ic_tables = 0;
  for (i = 0; i != n_groups; i++)
  {
    const GumCacheImageDataGroup * group = &groups[i];

    if (group->first_block != n_blocks ||
        group->first_ic_table != n_ic_tables ||
        group->n_blocks == 0)
    {
      return FALSE;
    }

    n_blocks += group->n_blocks;
    n_ic_tables += group->n_ic_tables;
  }

  return n_groups != 0 &&
      n_blocks == _gum_cache_image_section_length (header,
        GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock)) &&
      n_ic_tables == header->n_ic_tables;
}

static gboolean
gum_cache_image_lookup_is_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageLookupEntry * entries;
  guint n_entries, n_blocks, i;

  entries =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LOOKUP);
  n_entries = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));
  n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));

  for (i = 0; i != n_entries; i++)
  {
    if (entries[i].block >= n_blocks)
      return FALSE;
  }

  return TRUE;
}

static gboolean
gum_cache_image_regions_are_valid (const GumCacheImageHeader * header)
{
  const gchar * names;
  gsize size, i;
  guint n_names;

  names = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_REGION_NAMES);
  size = header->sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].size;

  if (size != 0 && names[size - 1] != '\0')
    return FALSE;

  n_names = 0;
  for (i = 0; i != size; i++)
  {
    if (names[i] == '\0')
      n_names++;
  }

  return n_names <= GUM_CACHE_IMAGE_MAX_REGIONS &&
      _gum_cache_image_section_length (header,
        GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS, sizeof (guint64)) == n_names &&
      header->sections[GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS].size %
        sizeof (guint64) == 0;
}

static gboolean
gum_cache_image_slot_groups_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageSlotGroup * groups;
  guint n_groups, n_spans, n_data_groups, i;
  guint64 n_slots;

  groups = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (GumCacheImageSlotGroup));
  n_spans = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SPANS, sizeof (GumCacheImageSpan));
  n_data_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (GumCacheImageDataGroup));

  n_slots = 0;
  for (i = 0; i != n_groups; i++)
  {
    const GumCacheImageSlotGroup * group = &groups[i];
    const GumCachedFixupTarget target =
        GUM_CACHE_SLOT_KIND_TARGET (group->kind);
    const gboolean refers_to_data =
        target == GUM_CACHED_FIXUP_TARGET_BLOCK ||
        target == GUM_CACHED_FIXUP_TARGET_IC;

    if (target < GUM_CACHED_FIXUP_TARGET_BLOCK ||
        target > GUM_CACHED_FIXUP_TARGET_USER_DATA ||
        (GUM_CACHE_SLOT_KIND_IS_SIGNED (group->kind) &&
         target != GUM_CACHED_FIXUP_TARGET_IMAGE &&
         target != GUM_CACHED_FIXUP_TARGET_REGION) ||
        group->arg >= (refers_to_data
          ? n_data_groups
          : GUM_CACHE_IMAGE_MAX_UNITS) ||
        group->span >= n_spans)
    {
      return FALSE;
    }

    n_slots += group->n_slots;
  }

  return n_slots <= _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SLOTS, sizeof (guint32));
}

static gboolean
gum_cache_image_links_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageLink * links;
  guint n_links, n_blocks, i;
  guint32 code_size;

  links = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LINKS);
  n_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINKS, sizeof (GumCacheImageLink));
  n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));
  code_size = header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;

  for (i = 0; i != n_links; i++)
  {
    const GumCacheImageLink * link = &links[i];

    if (link->field % GUM_STALKER_FIELD_ALIGNMENT != 0 ||
        link->field >= code_size ||
        link->source >= n_blocks || link->target >= n_blocks ||
        (i != 0 && link->source < links[i - 1].source))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_cache_image_late_links_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageLateLink * links;
  guint n_links, n_blocks, i;
  guint32 code_size;

  links = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS);
  n_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (GumCacheImageLateLink));
  n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));
  code_size = header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;

  for (i = 0; i != n_links; i++)
  {
    const GumCacheImageLateLink * link = &links[i];

    if (link->field % GUM_STALKER_FIELD_ALIGNMENT != 0 ||
        link->field >= code_size ||
        link->cell % GUM_STALKER_SLOT_ALIGNMENT != 0 ||
        link->cell >= code_size ||
        link->source >= n_blocks ||
        (link->target != G_MAXUINT32 && link->target >= n_blocks) ||
        (i != 0 &&
         _gum_cache_image_compare_late_links (&links[i - 1], link) > 0))
    {
      return FALSE;
    }
  }

  return TRUE;
}

gint
_gum_cache_image_compare_late_links (gconstpointer a,
                                     gconstpointer b)
{
  const GumCacheImageLateLink * link_a = a;
  const GumCacheImageLateLink * link_b = b;

  if (link_a->source != link_b->source)
    return (link_a->source < link_b->source) ? -1 : 1;
  if (link_a->field != link_b->field)
    return (link_a->field < link_b->field) ? -1 : 1;
  return 0;
}

static gboolean
gum_cache_image_link_stubs_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageLinkStub * stubs;
  guint n_stubs, n_blocks, i;
  guint64 code_end;

  stubs = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LINK_STUBS);
  n_stubs = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINK_STUBS, sizeof (GumCacheImageLinkStub));
  n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));

  code_end = 0;
  for (i = 0; i != n_stubs; i++)
  {
    const GumCacheImageLinkStub * stub = &stubs[i];

    if (stub->offset % 8 != 0 || stub->offset < code_end ||
        stub->target >= n_blocks)
    {
      return FALSE;
    }

    code_end = (guint64) stub->offset + header->far_link_stub_size;
  }

  return code_end <= header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;
}

#endif
