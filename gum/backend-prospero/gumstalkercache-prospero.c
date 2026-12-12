/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#include "gummodule-prospero.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

#define GUM_MODULE_DIGEST_INITIAL G_GUINT64_CONSTANT (0xcbf29ce484222325)
#define GUM_MODULE_DIGEST_PRIME   G_GUINT64_CONSTANT (0x100000001b3)
#define GUM_MODULE_IDENTITY_TAG G_GUINT64_CONSTANT (0x787270732d6d7567)

typedef struct _GumModuleWalk GumModuleWalk;
typedef struct _GumModuleIdentity GumModuleIdentity;

struct _GumStalkerCacheModuleTracker
{
  gsize page_size;

  guint module_count;
  guint64 module_digest;
};

struct _GumModuleWalk
{
  gsize page_size;
  GumFoundStalkerCacheModuleFunc func;
  gpointer user_data;

  guint count;
  guint64 digest;
};

struct _GumModuleIdentity
{
  guint64 tag;
  guint8 fingerprint[24];
  GumStalkerCacheSegment segments[GUM_PROSPERO_MAX_MODULE_SEGMENTS];
};

static void gum_stalker_cache_module_tracker_measure (
    GumStalkerCacheModuleTracker * self, guint * count, guint64 * digest);
static gboolean gum_measure_module (int handle,
    const GumProsperoModuleInfo * info, gpointer user_data);
static gboolean gum_emit_module (int handle,
    const GumProsperoModuleInfo * info, gpointer user_data);
static void gum_module_walk_mix (GumModuleWalk * self, int handle,
    const GumProsperoModuleInfo * info);
static void gum_describe_module (const GumProsperoModuleInfo * info,
    gsize page_size, guint8 * id, GumStalkerCacheSegment * segments,
    GumStalkerCacheModule * module);
static int gum_compare_segments (const void * a, const void * b);
static gboolean gum_fingerprint_is_present (const guint8 * fingerprint,
    gsize size);

G_GNUC_INTERNAL extern const guint8 __image_start[];
G_GNUC_INTERNAL extern const guint8 __eh_frame_hdr_start[];
G_GNUC_INTERNAL extern const guint8 __image_end[];

GumStalkerCacheModuleTracker *
_gum_stalker_cache_module_tracker_new (void)
{
  GumStalkerCacheModuleTracker * self;

  self = g_new0 (GumStalkerCacheModuleTracker, 1);
  self->page_size = gum_query_page_size ();

  return self;
}

void
_gum_stalker_cache_module_tracker_free (GumStalkerCacheModuleTracker * self)
{
  g_free (self);
}

gboolean
_gum_stalker_cache_module_tracker_has_changed (
    GumStalkerCacheModuleTracker * self)
{
  guint count;
  guint64 digest;

  gum_stalker_cache_module_tracker_measure (self, &count, &digest);

  return count != self->module_count || digest != self->module_digest;
}

gboolean
_gum_stalker_cache_module_tracker_enumerate_modules (
    GumStalkerCacheModuleTracker * self,
    GumFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  GumModuleWalk walk;
  guint count_after;
  guint64 digest_after;

  walk.page_size = self->page_size;
  walk.func = func;
  walk.user_data = user_data;
  walk.count = 0;
  walk.digest = GUM_MODULE_DIGEST_INITIAL;

  _gum_prospero_enumerate_modules (gum_emit_module, &walk);

  gum_stalker_cache_module_tracker_measure (self, &count_after, &digest_after);
  if (count_after != walk.count || digest_after != walk.digest)
    return FALSE;

  self->module_count = walk.count;
  self->module_digest = walk.digest;

  return TRUE;
}

static void
gum_stalker_cache_module_tracker_measure (GumStalkerCacheModuleTracker * self,
                                          guint * count,
                                          guint64 * digest)
{
  GumModuleWalk walk;

  walk.count = 0;
  walk.digest = GUM_MODULE_DIGEST_INITIAL;

  _gum_prospero_enumerate_modules (gum_measure_module, &walk);

  *count = walk.count;
  *digest = walk.digest;
}

static gboolean
gum_measure_module (int handle,
                    const GumProsperoModuleInfo * info,
                    gpointer user_data)
{
  gum_module_walk_mix (user_data, handle, info);

  return TRUE;
}

static gboolean
gum_emit_module (int handle,
                 const GumProsperoModuleInfo * info,
                 gpointer user_data)
{
  GumModuleWalk * walk = user_data;
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumStalkerCacheSegment segments[GUM_PROSPERO_MAX_MODULE_SEGMENTS];
  GumStalkerCacheModule module;

  gum_describe_module (info, walk->page_size, id, segments, &module);
  if (module.size != 0)
    walk->func (&module, walk->user_data);

  gum_module_walk_mix (walk, handle, info);

  return TRUE;
}

static void
gum_module_walk_mix (GumModuleWalk * self,
                     int handle,
                     const GumProsperoModuleInfo * info)
{
  guint32 i;

  self->count++;

  self->digest = (self->digest ^ handle) * GUM_MODULE_DIGEST_PRIME;
  for (i = 0; i != info->num_segments; i++)
  {
    const GumProsperoModuleSegment * segment = &info->segments[i];

    self->digest = (self->digest ^ GUM_ADDRESS (segment->base_address)) *
        GUM_MODULE_DIGEST_PRIME;
    self->digest = (self->digest ^ segment->size) * GUM_MODULE_DIGEST_PRIME;
  }
}

static void
gum_describe_module (const GumProsperoModuleInfo * info,
                     gsize page_size,
                     guint8 * id,
                     GumStalkerCacheSegment * segments,
                     GumStalkerCacheModule * module)
{
  GumProsperoModuleSegment sorted[GUM_PROSPERO_MAX_MODULE_SEGMENTS];
  GumAddress lowest, highest, page_mask;
  guint32 i;
  guint n;
  GumStalkerCacheSegment * last;
  GumModuleIdentity identity;

  memcpy (sorted, info->segments, info->num_segments * sizeof (sorted[0]));
  qsort (sorted, info->num_segments, sizeof (sorted[0]), gum_compare_segments);

  page_mask = ~GUM_ADDRESS (page_size - 1);

  lowest = G_MAXUINT64;
  highest = 0;
  for (i = 0; i != info->num_segments; i++)
  {
    GumAddress start = GUM_ADDRESS (sorted[i].base_address);

    lowest = MIN (lowest, start & page_mask);
    highest = MAX (highest, start + sorted[i].size);
  }

  module->base = lowest;
  module->size = (highest != 0)
      ? ((highest + page_size - 1) & page_mask) - lowest
      : 0;

  n = 0;
  last = NULL;
  for (i = 0; i != info->num_segments; i++)
  {
    GumAddress start, end;

    start = (GUM_ADDRESS (sorted[i].base_address) & page_mask) - module->base;
    end = ((GUM_ADDRESS (sorted[i].base_address) + sorted[i].size +
        page_size - 1) & page_mask) - module->base;

    if (last != NULL && start <= last->offset + last->size)
    {
      last->size = MAX (last->size, end - last->offset);
      continue;
    }

    last = &segments[n++];
    last->offset = start;
    last->size = end - start;
  }

  module->segments = segments;
  module->n_segments = n;

  if (!gum_fingerprint_is_present (info->fingerprint,
      sizeof (info->fingerprint)))
  {
    module->id = NULL;
    return;
  }

  memset (&identity, 0, sizeof (identity));
  identity.tag = GUM_MODULE_IDENTITY_TAG;
  memcpy (identity.fingerprint, info->fingerprint, sizeof (info->fingerprint));
  memcpy (identity.segments, segments, n * sizeof (segments[0]));

  _gum_stalker_cache_hash_identity (&identity, sizeof (identity), id);

  module->id = id;
}

static int
gum_compare_segments (const void * a,
                      const void * b)
{
  GumAddress lhs = GUM_ADDRESS (((const GumProsperoModuleSegment *) a)->
      base_address);
  GumAddress rhs = GUM_ADDRESS (((const GumProsperoModuleSegment *) b)->
      base_address);

  return (lhs > rhs) - (lhs < rhs);
}

static gboolean
gum_fingerprint_is_present (const guint8 * fingerprint,
                            gsize size)
{
  gsize i;

  for (i = 0; i != size; i++)
  {
    if (fingerprint[i] != 0)
      return TRUE;
  }

  return FALSE;
}

gboolean
_gum_stalker_cache_module_tracker_identify_module (
    GumStalkerCacheModuleTracker * self,
    GumAddress base,
    guint8 * id)
{
  return FALSE;
}

gboolean
_gum_stalker_cache_describe_own_module (GumFoundStalkerCacheModuleFunc func,
                                        gpointer user_data)
{
  gsize page_size;
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumStalkerCacheSegment whole;
  GumStalkerCacheModule module;

  page_size = gum_query_page_size ();

  _gum_stalker_cache_hash_identity (__image_start,
      __eh_frame_hdr_start - __image_start, id);

  module.id = id;
  module.base = GUM_ADDRESS (__image_start);
  module.size = GUM_ALIGN_SIZE ((gsize) (__image_end - __image_start),
      page_size);
  whole.offset = 0;
  whole.size = module.size;
  module.segments = &whole;
  module.n_segments = 1;

  func (&module, user_data);

  return TRUE;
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
