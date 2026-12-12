/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkerbackend-priv.h"

#include "gummemory.h"

#ifdef HAVE_WINDOWS
# include <windows.h>
#endif
#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
# include <pthread.h>
#endif

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (HAVE_FREEBSD)
# define GUM_HAVE_RESERVED_THREAD_CELLS 1
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE)
# define GUM_HAVE_TLS_KEY_CELLS 1
#endif

#ifdef GUM_HAVE_RESERVED_THREAD_CELLS
# include "backend-freebsd/gumfreebsd-priv.h"
#endif

#if defined (HAVE_WINDOWS)
# define GUM_PREFERRED_EXEC_CTX_KEY  63
# define GUM_EXEC_CTX_KEY_LIMIT      TLS_MINIMUM_AVAILABLE
# if GLIB_SIZEOF_VOID_P == 8
#  define GUM_TEB_TLS_SLOTS_OFFSET   0x1480
# else
#  define GUM_TEB_TLS_SLOTS_OFFSET   0xe10
# endif
#elif defined (HAVE_DARWIN)
# define GUM_PREFERRED_EXEC_CTX_KEY  700
# define GUM_EXEC_CTX_KEY_LIMIT      G_MAXUINT
#elif defined (HAVE_GLIBC)
# define GUM_PREFERRED_EXEC_CTX_KEY  31
# define GUM_EXEC_CTX_KEY_LIMIT      32
#elif defined (HAVE_ANDROID)
# define GUM_PREFERRED_EXEC_CTX_KEY  128
# define GUM_EXEC_CTX_KEY_LIMIT      G_MAXUINT
#endif
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_GLIBC) || defined (HAVE_ANDROID))
# define GUM_HAVE_TLS_KEY_SEARCH 1
#endif
#ifdef HAVE_ANDROID
# define GUM_TLS_KEY_INDEX(k)        ((guint) ((k) & 0x7fffffff))
#else
# define GUM_TLS_KEY_INDEX(k)        ((guint) (k))
#endif
#ifdef GUM_HAVE_TLS_KEY_SEARCH
# define GUM_TLS_SEARCH_SIZE         4096
# define GUM_TLS_KEY_SENTINEL \
    ((gsize) G_GUINT64_CONSTANT (0x5e17e1a1c0de0001))
# define GUM_TLS_HELPER_KEY_SENTINEL \
    ((gsize) G_GUINT64_CONSTANT (0x5e17e1a1c0de0002))
#endif

#ifdef GUM_HAVE_TLS_KEY_SEARCH
typedef struct _GumTlsKeyData GumTlsKeyData;

struct _GumTlsKeyData
{
  gsize sequence;
  gpointer value;
};
#endif

static gboolean gum_thread_cell_claim (GumThreadCell * self, guint rank);
#ifdef GUM_HAVE_RESERVED_THREAD_CELLS
static void gum_thread_cell_place (GumThreadCell * self, guint rank);
static gpointer * gum_thread_cell_get_location (const GumThreadCell * self);
#endif
#ifdef GUM_HAVE_TLS_KEY_CELLS
static void gum_thread_cell_claim_key (GumThreadCell * self,
    guint preferred_key);
static gboolean gum_try_create_tls_key (GumTlsKey * key);
static gboolean gum_thread_cell_locate (GumThreadCell * self);
#endif
#ifdef GUM_HAVE_TLS_KEY_SEARCH
static gboolean gum_thread_cell_find_layout (GumThreadCell * self,
    GumTlsKey helper);
static const guint8 * gum_find_tls_key_value (const guint8 * start,
    gsize size, GumTlsKey key, GumTlsKey helper);
static const GumTlsKeyData * gum_thread_cell_get_data (
    const GumThreadCell * self);
#endif
static gpointer gum_exec_ctx_slot_get_masked_value (const GumExecCtxSlot * self,
    const GumThreadCell * cell);

GumExecCtxSlot _gum_stalker_exec_ctx_slot;

#ifdef GUM_HAVE_RESERVED_THREAD_CELLS
static gboolean gum_thread_cells_reserved;
static gssize gum_thread_cells_offset;
#endif

void
_gum_exec_ctx_slot_claim (GumExecCtxSlot * self,
                          guint n_cells)
{
  guint i;

  self->n_cells = n_cells;
  self->has_layout = TRUE;

#ifdef GUM_HAVE_RESERVED_THREAD_CELLS
  gum_thread_cells_reserved = _gum_freebsd_reserve_static_tls (
      _gum_stalker_get_thread_pointer (), n_cells * sizeof (gpointer),
      &gum_thread_cells_offset);
#endif

  for (i = 0; i != n_cells; i++)
  {
    if (!gum_thread_cell_claim (&self->cells[i], n_cells - 1 - i))
      self->has_layout = FALSE;
  }
}

static gboolean
gum_thread_cell_claim (GumThreadCell * self,
                       guint rank)
{
#if defined (GUM_HAVE_RESERVED_THREAD_CELLS)
  self->key = gum_tls_key_new ();

  if (!gum_thread_cells_reserved)
    return FALSE;

  gum_thread_cell_place (self, rank);

  return _gum_stalker_can_use_thread_cell (&self->layout);
#elif defined (GUM_HAVE_TLS_KEY_CELLS)
  gum_thread_cell_claim_key (self, GUM_PREFERRED_EXEC_CTX_KEY - rank);

  return GUM_TLS_KEY_INDEX (self->key) < GUM_EXEC_CTX_KEY_LIMIT &&
      gum_thread_cell_locate (self) &&
      _gum_stalker_can_use_thread_cell (&self->layout);
#else
  self->key = gum_tls_key_new ();

  return FALSE;
#endif
}

#ifdef GUM_HAVE_RESERVED_THREAD_CELLS

static void
gum_thread_cell_place (GumThreadCell * self,
                       guint rank)
{
  gssize offset;

  offset = gum_thread_cells_offset + (gssize) (rank * sizeof (gpointer));

  self->layout.thread_pointer_bias = MIN (offset, 0);
  self->layout.value_offset = MAX (offset, 0);
}

static gpointer *
gum_thread_cell_get_location (const GumThreadCell * self)
{
  return (gpointer *) (_gum_stalker_get_thread_pointer () +
      self->layout.thread_pointer_bias + self->layout.value_offset);
}

#endif

#ifdef GUM_HAVE_TLS_KEY_CELLS

static void
gum_thread_cell_claim_key (GumThreadCell * self,
                           guint preferred_key)
{
  GArray * skipped;
  GumTlsKey candidate;
  gboolean claimed;
  guint i;

  skipped = g_array_new (FALSE, FALSE, sizeof (GumTlsKey));

  while ((claimed = gum_try_create_tls_key (&candidate)) &&
      GUM_TLS_KEY_INDEX (candidate) < preferred_key)
  {
    g_array_append_val (skipped, candidate);
  }

  if (claimed && GUM_TLS_KEY_INDEX (candidate) < GUM_EXEC_CTX_KEY_LIMIT)
  {
    self->key = candidate;
  }
  else if (skipped->len != 0)
  {
    self->key = g_array_index (skipped, GumTlsKey, skipped->len - 1);
    g_array_set_size (skipped, skipped->len - 1);

    if (claimed)
      gum_tls_key_free (candidate);
  }
  else
  {
    self->key = claimed ? candidate : gum_tls_key_new ();
  }

  for (i = 0; i != skipped->len; i++)
    gum_tls_key_free (g_array_index (skipped, GumTlsKey, i));
  g_array_free (skipped, TRUE);
}

static gboolean
gum_try_create_tls_key (GumTlsKey * key)
{
#ifdef HAVE_WINDOWS
  *key = TlsAlloc ();

  return *key != TLS_OUT_OF_INDEXES;
#else
  pthread_key_t candidate;

  if (pthread_key_create (&candidate, NULL) != 0)
    return FALSE;

  *key = candidate;

  return TRUE;
#endif
}

#endif

#if defined (HAVE_WINDOWS)

static gboolean
gum_thread_cell_locate (GumThreadCell * self)
{
  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset =
      GUM_TEB_TLS_SLOTS_OFFSET + (self->key * sizeof (gpointer));

  return TRUE;
}

#elif defined (HAVE_DARWIN)

static gboolean
gum_thread_cell_locate (GumThreadCell * self)
{
  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset = self->key * sizeof (gpointer);

  return TRUE;
}

#elif defined (GUM_HAVE_TLS_KEY_SEARCH)

static gboolean
gum_thread_cell_locate (GumThreadCell * self)
{
  gboolean found;
  GumTlsKey helper;

  if (!gum_try_create_tls_key (&helper))
    return FALSE;

  gum_tls_key_set_value (self->key, GSIZE_TO_POINTER (GUM_TLS_KEY_SENTINEL));
  gum_tls_key_set_value (helper,
      GSIZE_TO_POINTER (GUM_TLS_HELPER_KEY_SENTINEL));

  found = gum_thread_cell_find_layout (self, helper);
  if (found)
    self->key_sequence = gum_thread_cell_get_data (self)->sequence;

  gum_tls_key_set_value (helper, NULL);
  gum_tls_key_set_value (self->key, NULL);
  gum_tls_key_free (helper);

  return found;
}

#endif

#if defined (GUM_HAVE_TLS_KEY_SEARCH) && defined (HAVE_GLIBC)

static gboolean
gum_thread_cell_find_layout (GumThreadCell * self,
                             GumTlsKey helper)
{
  const guint8 * thread_pointer, * descriptor, * value;
  gsize size;

  thread_pointer = _gum_stalker_get_thread_pointer ();
  descriptor = (const guint8 *) pthread_self ();
  size = (thread_pointer > descriptor)
      ? thread_pointer - descriptor
      : GUM_TLS_SEARCH_SIZE;

  value = gum_find_tls_key_value (descriptor, size, self->key, helper);
  if (value == NULL)
    return FALSE;

  self->layout.value_offset =
      GUM_TLS_KEY_INDEX (self->key) * sizeof (GumTlsKeyData);
  self->layout.thread_pointer_bias =
      (value - thread_pointer) - (gssize) self->layout.value_offset;

  return TRUE;
}

#elif defined (GUM_HAVE_TLS_KEY_SEARCH) && defined (HAVE_ANDROID)

static gboolean
gum_thread_cell_find_layout (GumThreadCell * self,
                             GumTlsKey helper)
{
  const guint8 * bionic_tls, * value;

  bionic_tls = *((const guint8 * const *) (_gum_stalker_get_thread_pointer () +
      GUM_STALKER_BIONIC_TLS_SLOT_OFFSET));

  value = gum_find_tls_key_value (bionic_tls, GUM_TLS_SEARCH_SIZE, self->key,
      helper);
  if (value == NULL)
    return FALSE;

  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset = value - bionic_tls;

  return TRUE;
}

#endif

#ifdef GUM_HAVE_TLS_KEY_SEARCH

static const guint8 *
gum_find_tls_key_value (const guint8 * start,
                        gsize size,
                        GumTlsKey key,
                        GumTlsKey helper)
{
  const guint8 * value = NULL;
  gssize helper_delta;
  guint8 * copy;
  gsize n_bytes_read, offset;

  helper_delta = ((gssize) GUM_TLS_KEY_INDEX (helper) -
      (gssize) GUM_TLS_KEY_INDEX (key)) * (gssize) sizeof (GumTlsKeyData);

  copy = gum_memory_read (start, size, &n_bytes_read);
  if (copy == NULL)
    return NULL;

  for (offset = 0;
      value == NULL && offset + sizeof (gsize) <= n_bytes_read;
      offset += sizeof (gsize))
  {
    gssize helper_offset = offset + helper_delta;

    if (*((gsize *) (copy + offset)) == GUM_TLS_KEY_SENTINEL &&
        helper_offset >= 0 &&
        helper_offset + sizeof (gsize) <= n_bytes_read &&
        *((gsize *) (copy + helper_offset)) == GUM_TLS_HELPER_KEY_SENTINEL)
    {
      value = start + offset;
    }
  }

  g_free (copy);

  return value;
}

static const GumTlsKeyData *
gum_thread_cell_get_data (const GumThreadCell * self)
{
  const guint8 * thread_pointer, * value;

  thread_pointer = _gum_stalker_get_thread_pointer ();
#if defined (HAVE_GLIBC)
  value = thread_pointer + self->layout.thread_pointer_bias +
      self->layout.value_offset;
#else
  value = *((const guint8 * const *)
      (thread_pointer + GUM_STALKER_BIONIC_TLS_SLOT_OFFSET)) +
      self->layout.value_offset;
#endif

  return (const GumTlsKeyData *) (value - G_STRUCT_OFFSET (GumTlsKeyData,
      value));
}

#endif

void
_gum_exec_ctx_slot_set_value (const GumExecCtxSlot * self,
                              guint cell,
                              gpointer value)
{
  gpointer masked_value;

  masked_value = (value != NULL)
      ? _gum_stalker_toggle_thread_cell_mask (value)
      : NULL;

#ifdef GUM_HAVE_RESERVED_THREAD_CELLS
  if (self->has_layout)
    *gum_thread_cell_get_location (&self->cells[cell]) = masked_value;
#endif
  gum_tls_key_set_value (self->cells[cell].key, masked_value);
}

gpointer
_gum_exec_ctx_slot_get_value (const GumExecCtxSlot * self,
                              guint cell)
{
  gpointer masked_value;

  masked_value = gum_exec_ctx_slot_get_masked_value (self, &self->cells[cell]);
  if (masked_value == NULL)
    return NULL;

  return _gum_stalker_toggle_thread_cell_mask (masked_value);
}

static gpointer
gum_exec_ctx_slot_get_masked_value (const GumExecCtxSlot * self,
                                    const GumThreadCell * cell)
{
#ifdef GUM_HAVE_TLS_KEY_SEARCH
  if (self->has_layout)
  {
    const GumTlsKeyData * data = gum_thread_cell_get_data (cell);

    return (data->sequence == cell->key_sequence) ? data->value : NULL;
  }
#endif

  return gum_tls_key_get_value (cell->key);
}
