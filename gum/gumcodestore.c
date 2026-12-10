/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumcodestore-priv.h"

#include "gummemory-priv.h"

#include <stdlib.h>
#include <string.h>

static void gum_store_range_commit (gpointer address, gsize size,
    GumPageProtection prot);
static GumAddressMapEntry * gum_address_map_find (GumAddressMap * self,
    gconstpointer key);
static gsize gum_address_map_hash (GumAddressMap * self, gconstpointer key);
static void gum_address_map_grow (GumAddressMap * self);
static GumAddressMapEntry * gum_address_map_new_entry (GumAddressMap * self);
static void gum_slab_init (GumSlab * slab, gsize slab_size, gsize header_size);
#ifdef GUM_HAVE_STALKER_CACHE
static gint gum_compare_code_patches (gconstpointer a, gconstpointer b);
static gpointer gum_code_write_batch_find_page (GumCodeWriteBatch * self,
    const GumStalkerCacheCodePatch * patch);
#endif

gsize
_gum_code_store_compute_branch_targets_size (guint index_bits)
{
  return GUM_ALIGN_SIZE ((((gsize) 1 << index_bits) + 1) *
      sizeof (GumIcEntry *), gum_query_page_size ());
}

gboolean
_gum_code_store_publish_branch_target (GumCodeStore * store,
                                       GumIcEntry ** targets,
                                       GumIcEntry * entry)
{
  GumIcEntry ** slot;

  slot =
      &targets[_gum_code_store_branch_target_index (store, entry->real_start)];
  if (g_atomic_pointer_get (slot) == entry)
    return FALSE;

  g_atomic_pointer_set (slot, entry);

  return TRUE;
}

gsize
_gum_code_store_branch_target_index (GumCodeStore * store,
                                     gconstpointer real_address)
{
  return (GPOINTER_TO_SIZE (real_address) >>
      GUM_STALKER_BRANCH_TARGET_SHIFT) &
      (((gsize) 1 << store->branch_target_index_bits) - 1);
}

GumStoreRange *
_gum_store_range_new (GumStalker * stalker,
                      gsize code_size)
{
  GumStoreRange * range;
  GumPageProtection code_prot, reservation_prot;
  gsize data_size;
  guint8 * base;

  code_prot = (stalker->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
      ? GUM_PAGE_RWX
      : GUM_PAGE_RW;
  reservation_prot = _gum_memory_is_allocation_hooked (code_prot)
      ? code_prot
      : GUM_PAGE_NO_ACCESS;
  data_size = code_size / 2;

  base = gum_memory_allocate (NULL, code_size + data_size, stalker->page_size,
      reservation_prot);

  range = (GumStoreRange *) (base + code_size);
  gum_store_range_commit (range, stalker->range_header_size, GUM_PAGE_RW);

  range->base = base;
  range->code_size = code_size;
  range->data_size = data_size;
  range->writable_delta = _gum_stalker_alias_code (stalker, base, code_size);
  range->code_prot = code_prot;
  range->code_used = 0;
  range->data_used = stalker->range_header_size;
#ifdef GUM_HAVE_STALKER_CACHE
  range->view.base = NULL;
  range->view.size = 0;
#endif
  range->next = NULL;

  return range;
}

static void
gum_store_range_commit (gpointer address,
                        gsize size,
                        GumPageProtection prot)
{
  gum_memory_recommit (address, size, prot);
  gum_mprotect (address, size, prot);
}

gpointer
_gum_store_range_take_code (GumStoreRange * self,
                            gsize size)
{
  guint8 * code;

  if (self->code_size - self->code_used < size)
    return NULL;

  code = self->base + self->code_used;
  gum_store_range_commit (code, size, self->code_prot);
  self->code_used += size;

  return code;
}

void
gum_store_range_free (GumStoreRange * self)
{
  guint8 * base = self->base;
  gsize code_size = self->code_size;
  gsize data_size = self->data_size;

#ifdef GUM_HAVE_STALKER_CACHE
  if (self->view.base != NULL)
  {
    _gum_stalker_cache_fs_unmap (self->view.base, self->view.size);
    gum_internal_free (self);
    return;
  }
#endif

  _gum_stalker_unalias_code (base, code_size, self->writable_delta);
  gum_memory_free (base, code_size + data_size);
}

gboolean
_gum_store_range_contains_code (GumStoreRange * self,
                                gconstpointer address)
{
  return (const guint8 *) address >= self->base &&
      (const guint8 *) address < self->base + self->code_size;
}

gpointer
_gum_store_range_take_data (GumStoreRange * self,
                            gsize size)
{
  guint8 * data;

  if (self->data_size - self->data_used < size)
    return NULL;

  data = self->base + self->code_size + self->data_used;
  gum_store_range_commit (data, size, GUM_PAGE_RW);
  self->data_used += size;

  return data;
}

void
gum_data_slab_init (GumDataSlab * data_slab,
                    gsize slab_size)
{
  GumSlab * slab = &data_slab->slab;
  const gsize header_size = sizeof (GumDataSlab);

  gum_slab_init (slab, slab_size, header_size);
}

GumDataSlab *
gum_data_slab_new (GumCodeStore * store,
                   gsize slab_size)
{
  GumDataSlab * slab;

  slab = gum_code_store_take_data (store, slab_size);
  gum_data_slab_init (slab, slab_size);

  return slab;
}

void
gum_code_slab_init (GumCodeSlab * code_slab,
                    gsize slab_size,
                    gssize writable_delta,
                    GumDataSlab * pool,
                    GumStalker * stalker)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size =
      GUM_ALIGN_SIZE (sizeof (GumCodeSlab), stalker->page_size);
  GumSlab * slab = &code_slab->slab;

  gum_slab_init (slab, slab_size, header_size);
  slab->writable_delta = writable_delta;
  _gum_stalker_seal_code (stalker, gum_slab_start (slab), slab->size);

  code_slab->pool = pool;
  memset (code_slab->invalidators, 0, sizeof (code_slab->invalidators));
}

void
_gum_code_slab_init_scratch (GumCodeSlab * scratch_slab,
                             gsize slab_size)
{
  const gsize header_size = sizeof (GumCodeSlab);

  gum_slab_init (&scratch_slab->slab, slab_size, header_size);

  scratch_slab->pool = NULL;
  memset (scratch_slab->invalidators, 0, sizeof (scratch_slab->invalidators));
}

GumCodeSlab *
gum_code_slab_new (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  guint8 * base;
  gssize writable_delta;
  GumDataSlab * pool_slab;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;

  base = gum_code_store_take_code (store, stalker->unit_size);
  writable_delta = store->range->writable_delta;

  pool_slab = (GumDataSlab *) (base + stalker->code_slab_size_dynamic);
  gum_data_slab_init (pool_slab, stalker->pool_slab_size_dynamic);

  code_slab = (GumCodeSlab *) base;
  gum_code_slab_init (code_slab, stalker->code_slab_size_dynamic,
      writable_delta, pool_slab, stalker);

  slow_slab = _gum_slab_end (&pool_slab->slab);
  gum_slow_slab_init (slow_slab, stalker->slow_slab_size_dynamic,
      writable_delta, pool_slab, stalker);

  return code_slab;
}

void
gum_slow_slab_init (GumSlowSlab * slow_slab,
                    gsize slab_size,
                    gssize writable_delta,
                    GumDataSlab * pool,
                    GumStalker * stalker)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size =
      GUM_ALIGN_SIZE (sizeof (GumCodeSlab), stalker->page_size);
  GumSlab * slab = &slow_slab->slab;

  gum_slab_init (slab, slab_size, header_size);
  slab->writable_delta = writable_delta;
  _gum_stalker_seal_code (stalker, gum_slab_start (slab), slab->size);

  slow_slab->pool = pool;
  memset (slow_slab->invalidators, 0, sizeof (slow_slab->invalidators));
}

void
gum_address_map_init (GumAddressMap * self,
                      GumCodeStore * store)
{
  self->store = store;
  self->buckets = NULL;
  self->mask = 0;
  self->size = 0;
  self->spare_entries = NULL;
  self->n_spare_entries = 0;
}

gpointer
_gum_address_map_lookup (GumAddressMap * self,
                         gconstpointer key)
{
  GumAddressMapEntry * entry;

  entry = gum_address_map_find (self, key);
  if (entry == NULL)
    return NULL;

  return entry->value;
}

static GumAddressMapEntry *
gum_address_map_find (GumAddressMap * self,
                      gconstpointer key)
{
  GumAddressMapEntry * entry;

  if (self->buckets == NULL)
    return NULL;

  for (entry = self->buckets[gum_address_map_hash (self, key)];
      entry != NULL;
      entry = entry->next)
  {
    if (entry->key == key)
      return entry;
  }

  return NULL;
}

static gsize
gum_address_map_hash (GumAddressMap * self,
                      gconstpointer key)
{
  guint64 hash;

  hash = (GPOINTER_TO_SIZE (key) >> 2) *
      G_GUINT64_CONSTANT (0x9e3779b97f4a7c15);

  return (hash >> 32) & self->mask;
}

void
_gum_address_map_insert (GumAddressMap * self,
                         gconstpointer key,
                         gpointer value)
{
  GumAddressMapEntry * entry;
  GumAddressMapEntry ** bucket;

  entry = gum_address_map_find (self, key);
  if (entry != NULL)
  {
    entry->value = value;
    return;
  }

  if (self->buckets == NULL || self->size > self->mask)
    gum_address_map_grow (self);

  bucket = &self->buckets[gum_address_map_hash (self, key)];

  entry = gum_address_map_new_entry (self);
  entry->key = key;
  entry->value = value;
  entry->next = *bucket;
  *bucket = entry;

  self->size++;
}

static void
gum_address_map_grow (GumAddressMap * self)
{
  GumAddressMapEntry ** old_buckets = self->buckets;
  gsize old_n_buckets = (old_buckets != NULL) ? self->mask + 1 : 0;
  gsize page_size = self->store->stalker->page_size;
  gsize n_buckets, i;

  n_buckets = MAX (old_n_buckets * 2,
      page_size / sizeof (GumAddressMapEntry *));

  self->buckets = gum_code_store_take_data (self->store,
      n_buckets * sizeof (GumAddressMapEntry *));
  self->mask = n_buckets - 1;

  for (i = 0; i != old_n_buckets; i++)
  {
    GumAddressMapEntry * entry = old_buckets[i];

    while (entry != NULL)
    {
      GumAddressMapEntry * next = entry->next;
      GumAddressMapEntry ** bucket =
          &self->buckets[gum_address_map_hash (self, entry->key)];

      entry->next = *bucket;
      *bucket = entry;

      entry = next;
    }
  }
}

static GumAddressMapEntry *
gum_address_map_new_entry (GumAddressMap * self)
{
  if (self->n_spare_entries == 0)
  {
    gsize page_size = self->store->stalker->page_size;

    self->spare_entries = gum_code_store_take_data (self->store, page_size);
    self->n_spare_entries = page_size / sizeof (GumAddressMapEntry);
  }

  self->n_spare_entries--;

  return self->spare_entries++;
}

gpointer
_gum_slab_cursor (GumSlab * self)
{
  return self->data + self->offset;
}

gsize
_gum_slab_available (GumSlab * self)
{
  return self->size - self->offset;
}

gpointer
_gum_slab_reserve (GumSlab * self,
                   gsize size)
{
  gpointer cursor;

  cursor = gum_slab_try_reserve (self, size);
  g_assert (cursor != NULL);

  return cursor;
}

gpointer
gum_slab_try_reserve (GumSlab * self,
                      gsize size)
{
  gpointer cursor;

  if (_gum_slab_available (self) < size)
    return NULL;

  cursor = _gum_slab_cursor (self);
  self->offset += size;

  return cursor;
}

gpointer
gum_slab_start (GumSlab * self)
{
  return self->data;
}

gpointer
_gum_slab_end (GumSlab * self)
{
  return self->data + self->size;
}

gpointer
_gum_slab_writable (GumSlab * self,
                    gconstpointer code)
{
  return (guint8 *) code + self->writable_delta;
}

static void
gum_slab_init (GumSlab * slab,
               gsize slab_size,
               gsize header_size)
{
  slab->data = (guint8 *) slab + header_size;
  slab->writable_delta = 0;
  slab->offset = 0;
  slab->size = slab_size - header_size;
  slab->next = NULL;
#ifdef GUM_HAVE_STALKER_CACHE
  slab->is_mapped = FALSE;
#endif
}

gboolean
_gum_slab_list_enumerate (GumSlab * head,
                          GumFoundRangeFunc func,
                          gpointer user_data)
{
  GumSlab * cur;

  for (cur = head; cur != NULL; cur = cur->next)
  {
    GumMemoryRange range;
    GumRangeDetails details;

    range.base_address = GUM_ADDRESS (gum_slab_start (cur));
    range.size = cur->offset;

    details.range = &range;
    details.protection = GUM_PAGE_RX;
    details.file = NULL;

    if (!func (&details, user_data))
      return FALSE;
  }

  return TRUE;
}

#ifdef GUM_HAVE_STALKER_CACHE
void
_gum_code_write_batch_init (GumCodeWriteBatch * self)
{
  self->page_size = gum_query_page_size ();
  gum_metal_array_init (&self->patches, sizeof (GumStalkerCacheCodePatch));
}

void
_gum_code_write_batch_finish (GumCodeWriteBatch * self)
{
  GumStalkerCacheCodePatch * patches = self->patches.data;
  const guint n_patches = self->patches.length;
  guint first, end;

  qsort (patches, n_patches, sizeof (GumStalkerCacheCodePatch),
      gum_compare_code_patches);

  for (first = 0; first != n_patches; first = end)
  {
    gpointer page = gum_code_write_batch_find_page (self, &patches[first]);

    end = first + 1;
    while (end != n_patches &&
        gum_code_write_batch_find_page (self, &patches[end]) == page)
    {
      end++;
    }

    _gum_stalker_cache_fs_patch_code (page, self->page_size, &patches[first],
        end - first);
  }

  gum_metal_array_free (&self->patches);
}

static gint
gum_compare_code_patches (gconstpointer a,
                          gconstpointer b)
{
  const GumStalkerCacheCodePatch * patch_a = a;
  const GumStalkerCacheCodePatch * patch_b = b;

  if (patch_a->location < patch_b->location)
    return -1;
  if (patch_a->location > patch_b->location)
    return 1;
  return 0;
}

static gpointer
gum_code_write_batch_find_page (GumCodeWriteBatch * self,
                                const GumStalkerCacheCodePatch * patch)
{
  return GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (patch->location) & ~(self->page_size - 1));
}

void
gum_code_write_batch_queue (GumCodeWriteBatch * self,
                            gconstpointer location,
                            guint32 value)
{
  GumStalkerCacheCodePatch * patch;

  if (*((const guint32 *) location) == value)
    return;

  patch = gum_metal_array_append (&self->patches);
  patch->location = (guint32 *) location;
  patch->value = value;
}

void
_gum_code_write_batch_write_code (GumCodeWriteBatch * self,
                                  GumSlab * slab,
                                  gconstpointer location,
                                  guint32 value)
{
  if (slab->is_mapped)
    gum_code_write_batch_queue (self, location, value);
  else
    gum_code_store_write_code (slab, location, value);
}
#endif
