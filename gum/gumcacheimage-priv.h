/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_CACHE_IMAGE_PRIV_H__
#define __GUM_CACHE_IMAGE_PRIV_H__

#include "gumstalkerbackend-priv.h"

#ifdef GUM_HAVE_STALKER_CACHE

# define GUM_CACHED_BLOCK_FORMAT_VERSION 17
# define GUM_CACHED_BLOCK_MAX_UNITS      32
# define GUM_CACHED_BLOCK_MAX_REGIONS    32
# define GUM_CACHED_BLOCK_NO_CALLOUT     G_MAXUINT32
# define GUM_N_CODE_PARTS                3
# define GUM_CACHE_IMAGE_MAGIC           0x6d696773
# define GUM_CACHE_IMAGE_FORMAT_VERSION  15
# define GUM_CACHE_IMAGE_PAGE_SIZE       (16 * 1024)
# define GUM_CACHE_IMAGE_MAX_UNITS       64
# define GUM_CACHE_IMAGE_MAX_REGIONS     64
# define GUM_CACHE_SLOT_SIZE             GLIB_SIZEOF_VOID_P
# define GUM_CACHE_N_SLOT_KINDS          (GUM_CACHED_FIXUP_N_TARGETS * 2)
# define GUM_CACHE_SLOT_KIND(target, form) \
    (((target) << 1) | ((form) == GUM_CACHED_FIXUP_FORM_SIGNED_SLOT))
# define GUM_CACHE_SLOT_KIND_TARGET(kind) ((kind) >> 1)
# define GUM_CACHE_SLOT_KIND_IS_SIGNED(kind) (((kind) & 1) != 0)

G_BEGIN_DECLS

typedef guint GumCodePart;
typedef struct _GumCachedBlockHeader GumCachedBlockHeader;
typedef guint GumCachedBlockFlags;
typedef struct _GumCachedFixup GumCachedFixup;
typedef guint GumCachedFixupTarget;
typedef gsize GumCacheSlot;
typedef struct _GumCachedExcludedCall GumCachedExcludedCall;
typedef struct _GumCachedLink GumCachedLink;
typedef struct _GumCachedDataRange GumCachedDataRange;
typedef struct _GumCacheImageHeader GumCacheImageHeader;
typedef struct _GumCacheImageSection GumCacheImageSection;
typedef guint GumCacheImageSectionId;
typedef struct _GumCacheImageBlock GumCacheImageBlock;
typedef struct _GumCacheImageLookupEntry GumCacheImageLookupEntry;
typedef struct _GumCacheImageSpan GumCacheImageSpan;
typedef struct _GumCacheImageDataRun GumCacheImageDataRun;
typedef struct _GumCacheImageDataGroup GumCacheImageDataGroup;
typedef struct _GumCacheImageChunk GumCacheImageChunk;
typedef struct _GumCacheImageSlotGroup GumCacheImageSlotGroup;
typedef struct _GumCacheImageLink GumCacheImageLink;
typedef struct _GumCacheImageLinkStub GumCacheImageLinkStub;
typedef struct _GumCacheImageLateLink GumCacheImageLateLink;

enum _GumCodePart
{
  GUM_CODE_PART_FAST,
  GUM_CODE_PART_SLOW,
  GUM_CODE_PART_POOL,
};

struct _GumCacheRecipe
{
  guint32 format_version;
  guint32 cpu_type;
  guint32 code_version;
  guint8 libgum_id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  guint32 sink_mask;
  guint32 user_data_use;
  guint32 ic_entries;
  guint32 branch_target_index_bits;
  gint32 trust_class;
  guint32 code_features;
  guint32 n_exec_ctx_cells;
  GumThreadCellLayout exec_ctx_cells[GUM_EXEC_CTX_SLOT_MAX_CELLS];
  guint64 recompile_impl_offset;
  guint32 image_span_size;
  guint32 image_data_group_size;
};

struct _GumCachedBlockHeader
{
  guint32 real_size;
  guint32 code_size;
  guint32 slow_size;
  guint32 pool_size;
  guint32 last_callout_offset;
  guint32 flags;
  guint32 n_ic_tables;
  guint32 n_units;
  guint32 n_regions;
  guint32 region_names_size;
  guint32 n_fixups;
  guint32 n_excluded_calls;
  guint32 n_links;
  guint32 cache_data_size;
  guint32 call_target_unit;
  guint32 n_data_ranges;
  guint64 call_target_offset;
};

enum _GumCachedBlockFlags
{
  GUM_CACHED_BLOCK_CALL_CHECKED  = 1 << 0,
  GUM_CACHED_BLOCK_CALL_EXCLUDED = 1 << 1,
  GUM_CACHED_BLOCK_WITHHELD      = 1 << 2,
  GUM_CACHED_BLOCK_DEAD          = 1 << 3,
  GUM_CACHED_BLOCK_THUMB         = 1 << 4,
};

struct _GumCachedFixup
{
  guint8 target;
  guint8 form;
  guint8 part;
  guint8 arg;
  guint32 offset;
  guint64 value;
};

enum _GumCachedFixupTarget
{
  GUM_CACHED_FIXUP_TARGET_NONE,
  GUM_CACHED_FIXUP_TARGET_BLOCK,
  GUM_CACHED_FIXUP_TARGET_IC,
  GUM_CACHED_FIXUP_TARGET_CODE,
  GUM_CACHED_FIXUP_TARGET_IMAGE,
  GUM_CACHED_FIXUP_TARGET_REGION,
  GUM_CACHED_FIXUP_TARGET_USER_DATA,
  GUM_CACHED_FIXUP_TARGET_HELPER,

  GUM_CACHED_FIXUP_N_TARGETS
};

enum _GumCachedFixupForm
{
  GUM_CACHED_FIXUP_FORM_SLOT,
  GUM_CACHED_FIXUP_FORM_SIGNED_SLOT,
  GUM_CACHED_FIXUP_FORM_BACKEND_FIRST = 16,
};

struct _GumCachedExcludedCall
{
  guint32 code_offset;
  guint32 real_offset;
};

struct _GumCachedLink
{
  guint32 code_offset;
  guint32 target_unit;
  guint64 target_offset;
};

struct _GumCachedDataRange
{
  guint32 offset;
  guint16 size;
  guint8 part;
  guint8 padding;
};

struct _GumCacheImageSection
{
  guint32 offset;
  guint32 size;
};

enum _GumCacheImageSectionId
{
  GUM_CACHE_IMAGE_SECTION_BLOCKS,
  GUM_CACHE_IMAGE_SECTION_LOOKUP,
  GUM_CACHE_IMAGE_SECTION_SPANS,
  GUM_CACHE_IMAGE_SECTION_DATA_GROUPS,
  GUM_CACHE_IMAGE_SECTION_CHUNKS,
  GUM_CACHE_IMAGE_SECTION_UNITS,
  GUM_CACHE_IMAGE_SECTION_REGION_NAMES,
  GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS,
  GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS,
  GUM_CACHE_IMAGE_SECTION_LINKS,
  GUM_CACHE_IMAGE_SECTION_LATE_LINKS,
  GUM_CACHE_IMAGE_SECTION_LINK_STUBS,
  GUM_CACHE_IMAGE_SECTION_DATA_RUNS,
  GUM_CACHE_IMAGE_SECTION_CACHE_DATA,
  GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS,
  GUM_CACHE_IMAGE_SECTION_SLOTS,
  GUM_CACHE_IMAGE_SECTION_CODE,

  GUM_CACHE_IMAGE_N_SECTIONS
};

struct _GumCacheImageHeader
{
  guint32 magic;
  guint32 format_version;
  guint32 code_version;
  guint32 page_size;
  guint32 helpers[GUM_STALKER_N_HELPERS];
  guint32 helpers_size;
  guint32 helpers_literals;
  guint32 invalidator_literal;
  guint32 far_link_stub_size;
  guint32 n_ic_tables;
  GumCacheImageSection sections[GUM_CACHE_IMAGE_N_SECTIONS];
};

struct _GumCacheImageBlock
{
  guint64 real_offset;
  guint64 call_target_offset;
  guint64 unit_mask;
  guint64 region_mask;
  guint32 real_size;
  guint32 code_offset;
  guint32 code_size;
  guint32 slow_offset;
  guint32 slow_size;
  guint32 last_callout_offset;
  guint32 first_ic_table;
  guint32 n_ic_tables;
  guint32 flags;
  guint32 call_target_unit;
  guint32 first_excluded_call;
  guint32 n_excluded_calls;
  guint32 cache_data_offset;
  guint32 cache_data_size;
};

struct _GumCacheImageLookupEntry
{
  guint32 real_offset;
  guint32 block;
};

struct _GumCacheImageSpan
{
  guint32 code_offset;
  guint32 code_size;
  guint32 first_data_run;
  guint32 n_data_runs;
};

struct _GumCacheImageDataRun
{
  guint32 offset;
  guint32 size;
};

struct _GumCacheImageDataGroup
{
  guint32 first_block;
  guint32 n_blocks;
  guint32 first_ic_table;
  guint32 n_ic_tables;
};

struct _GumCacheImageChunk
{
  guint32 sizes[GUM_N_CODE_PARTS];
  guint32 bases[GUM_N_CODE_PARTS];
};

struct _GumCacheImageSlotGroup
{
  guint16 kind;
  guint16 span;
  guint32 arg;
  guint32 n_slots;
};

struct _GumCacheImageLink
{
  guint32 field;
  guint32 original;
  guint32 source;
  guint32 target;
};

struct _GumCacheImageLateLink
{
  guint32 source;
  guint32 field;
  guint32 cell;
  guint32 target_offset;
  guint32 target;
};

struct _GumCacheImageLinkStub
{
  guint32 offset;
  guint32 target;
};

struct _GumCacheImageTemplates
{
  GumMetalArray helpers_code;
  guint32 helpers[GUM_STALKER_N_HELPERS];
  guint32 helpers_literals;
  GumMetalArray helper_references;
  guint32 far_link_stub_size;
  guint32 late_link_stub_size;
  GumCacheImageStubTemplates stubs;
};

G_GNUC_INTERNAL gboolean _gum_cache_image_header_is_valid (
    const GumCacheImageHeader * header, gsize size);
G_GNUC_INTERNAL gconstpointer _gum_cache_image_section_data (
    const GumCacheImageHeader * header, GumCacheImageSectionId id);
G_GNUC_INTERNAL guint _gum_cache_image_section_length (
    const GumCacheImageHeader * header, GumCacheImageSectionId id,
    gsize element_size);
G_GNUC_INTERNAL gint _gum_cache_image_compare_late_links (gconstpointer a,
    gconstpointer b);

G_GNUC_INTERNAL gboolean _gum_cache_image_builder_build_image (
    gconstpointer recipe, gsize recipe_size, const guint8 * unit_id,
    const GumStalkerCacheImageBase * base, GumStalkerCacheEntry * entries,
    guint n_entries, GumStalkerCacheImage * image);

G_END_DECLS

#endif

#endif
