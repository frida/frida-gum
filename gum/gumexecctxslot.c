/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkerbackend-priv.h"

#include "gummemory.h"
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
# include "gumprocess.h"
#endif

#ifdef HAVE_WINDOWS
# include <windows.h>
#endif
#if defined (HAVE_DARWIN) || defined (HAVE_LINUX) || defined (HAVE_QNX)
# include <pthread.h>
#endif
#ifdef HAVE_QNX
# include <limits.h>
# include <sys/syspage.h>
#endif
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
# include <string.h>
# include <machine/sysarch.h>
#endif

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
# define GUM_HAVE_DESCRIBED_THREAD_CELLS 1
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    defined (HAVE_FREEBSD) && !defined (GUM_HAVE_SEGMENT_BASE_CELLS)
# define GUM_HAVE_RESERVED_THREAD_CELLS 1
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    !defined (GUM_HAVE_SEGMENT_BASE_CELLS)
# define GUM_HAVE_TLS_KEY_CELLS 1
#endif

#ifdef GUM_HAVE_RESERVED_THREAD_CELLS
# include "backend-freebsd/gumfreebsd-priv.h"
#endif
#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS
# include "gum/gumbarebone.h"
# ifdef HAVE_ARM
#  include "gumarmwriter.h"
# endif
# ifdef HAVE_ARM64
#  include "gumarm64writer.h"
# endif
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
#elif defined (HAVE_QNX)
# define GUM_PREFERRED_EXEC_CTX_KEY  31
# define GUM_EXEC_CTX_KEY_LIMIT      32
# define GUM_LAST_TLS_KEY            (PTHREAD_KEYS_MAX - 1)
#endif
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_GLIBC) || defined (HAVE_ANDROID))
# define GUM_HAVE_TLS_KEY_SEARCH 1
#endif
#if defined (GUM_HAVE_TLS_KEY_CELLS) && defined (HAVE_QNX)
# define GUM_HAVE_PINNED_TLS_KEY_ARRAYS 1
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

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
typedef struct _GumSegmentChunk GumSegmentChunk;
typedef struct _GumSegmentBlock GumSegmentBlock;

struct _GumSegmentBlock
{
  GumSegmentBlock * self;
  GumThreadId owner;
  gpointer cells[GUM_EXEC_CTX_SLOT_MAX_CELLS];
};

struct _GumSegmentChunk
{
  GumSegmentChunk * next;
  guint n_blocks;
  GumSegmentBlock blocks[1];
};
#endif

#if defined (GUM_HAVE_DESCRIBED_THREAD_CELLS) && \
    (defined (HAVE_ARM) || defined (HAVE_ARM64))
# define GUM_HAVE_THREAD_ANCHOR_READER 1
#endif

#ifdef GUM_HAVE_THREAD_ANCHOR_READER
typedef gsize (* GumReadThreadAnchorFunc) (void);
#endif

#ifdef GUM_HAVE_TLS_KEY_SEARCH
typedef struct _GumTlsKeyData GumTlsKeyData;

struct _GumTlsKeyData
{
  gsize sequence;
  gpointer value;
};
#endif

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
static gboolean gum_probe_segment_base (void);
#endif
#ifndef GUM_HAVE_DESCRIBED_THREAD_CELLS
static gboolean gum_thread_cell_claim (GumThreadCell * self, guint rank);
#endif
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
static GumSegmentBlock * gum_segment_block_obtain (void);
static GumSegmentBlock * gum_segment_block_take (GumThreadId owner);
static GumSegmentBlock * gum_segment_block_find_free (GumThreadId owner);
static GumSegmentChunk * gum_segment_chunk_new (void);
static gboolean gum_segment_block_install (GumSegmentBlock * self);
static gboolean gum_segment_block_is_known (gsize address);
static gboolean gum_get_segment_base (gsize * base);
static gboolean gum_set_segment_base (gsize base);
static gsize gum_read_segment_self (void);
#endif
#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS
static const gchar * gum_thread_cell_describe (GumThreadCell * self,
    guint index);
#endif
#ifdef GUM_HAVE_THREAD_ANCHOR_READER
static GumReadThreadAnchorFunc gum_thread_anchor_reader_new (
    const GumThreadCellLayout * layout);
#endif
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
#ifdef GUM_HAVE_PINNED_TLS_KEY_ARRAYS
static gboolean gum_claim_last_tls_key (void);
#endif
#ifdef GUM_HAVE_TLS_KEY_SEARCH
static gboolean gum_thread_cell_find_layout (GumThreadCell * self,
    GumTlsKey helper);
static const guint8 * gum_find_tls_key_value (const guint8 * start,
    gsize size, GumTlsKey key, GumTlsKey helper);
static const GumTlsKeyData * gum_thread_cell_get_data (
    const GumThreadCell * self);
#endif
#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS
static void gum_thread_cell_store (const GumThreadCell * self,
    gpointer value);
#endif
#ifdef GUM_HAVE_PINNED_TLS_KEY_ARRAYS
static void gum_pin_tls_key_array (void);
#endif
static gpointer gum_exec_ctx_slot_get_masked_value (const GumExecCtxSlot * self,
    const GumThreadCell * cell);

GumExecCtxSlot _gum_stalker_exec_ctx_slot;

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
G_LOCK_DEFINE_STATIC (gum_segment_chunks);
static GumSegmentChunk * gum_segment_chunks;
static GumTlsKey gum_segment_block_key;
static gboolean gum_segment_base_usable;
#endif
#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS
static const GumBareboneThreadWords * gum_thread_words;
#endif
#ifdef GUM_HAVE_THREAD_ANCHOR_READER
static GumReadThreadAnchorFunc gum_read_thread_anchor;
#endif
#ifdef GUM_HAVE_RESERVED_THREAD_CELLS
static gboolean gum_thread_cells_reserved;
static gssize gum_thread_cells_offset;
#endif
#ifdef GUM_HAVE_PINNED_TLS_KEY_ARRAYS
static gboolean gum_last_tls_key_claimed = FALSE;
#endif

void
_gum_exec_ctx_slot_claim (GumExecCtxSlot * self,
                          guint n_cells)
{
  guint i;

  self->n_cells = n_cells;
  self->has_layout = TRUE;

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
  gum_segment_block_key = gum_tls_key_new ();
  gum_segment_base_usable = gum_probe_segment_base ();
#endif
#ifdef GUM_HAVE_RESERVED_THREAD_CELLS
  gum_thread_cells_reserved = _gum_freebsd_reserve_static_tls (
      _gum_stalker_get_thread_pointer (), n_cells * sizeof (gpointer),
      &gum_thread_cells_offset);
#endif
#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS
  gum_thread_words = gum_barebone_query_thread_words (n_cells);
  self->obstacle = NULL;
#endif

  for (i = 0; i != n_cells; i++)
  {
#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS
    const gchar * obstacle;

    self->cells[i].key = gum_tls_key_new ();

    obstacle = gum_thread_cell_describe (&self->cells[i], i);
    if (obstacle != NULL)
    {
      self->has_layout = FALSE;
      if (self->obstacle == NULL)
        self->obstacle = obstacle;
    }
#else
    if (!gum_thread_cell_claim (&self->cells[i], n_cells - 1 - i))
      self->has_layout = FALSE;
#endif
  }

#ifdef GUM_HAVE_THREAD_ANCHOR_READER
  if (self->has_layout)
  {
    gum_read_thread_anchor =
        gum_thread_anchor_reader_new (&self->cells[0].layout);
  }
#endif
}

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS

static gboolean
gum_probe_segment_base (void)
{
  gsize base;
  GumSegmentBlock * block;
  gboolean usable;

  if (!gum_get_segment_base (&base) || base != 0)
    return FALSE;

  block = gum_segment_block_obtain ();
  if (block == NULL)
    return FALSE;

  usable = gum_segment_block_install (block);

  gum_set_segment_base (0);

  return usable;
}

#endif

#ifndef GUM_HAVE_DESCRIBED_THREAD_CELLS

static gboolean
gum_thread_cell_claim (GumThreadCell * self,
                       guint rank)
{
#if defined (GUM_HAVE_SEGMENT_BASE_CELLS)
  self->key = gum_tls_key_new ();

  if (!gum_segment_base_usable)
    return FALSE;

  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset = G_STRUCT_OFFSET (GumSegmentBlock, cells) +
      (rank * sizeof (gpointer));

  return _gum_stalker_can_use_thread_cell (&self->layout);
#elif defined (GUM_HAVE_RESERVED_THREAD_CELLS)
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

#endif

#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS

static const gchar *
gum_thread_cell_describe (GumThreadCell * self,
                          guint index)
{
  const GumBareboneThreadWords * words = gum_thread_words;
  GumThreadCellLayout * layout = &self->layout;
  gint64 offset;
  guint i;

  if (words == NULL)
  {
    return "no thread words were provided through "
        "gum_barebone_query_thread_words()";
  }

  if (words->n_hops > GUM_THREAD_CELL_MAX_HOPS)
    return "the thread words are more than two hops away";

  offset = words->offsets[index];
  if (offset < G_MININT32 || offset > G_MAXINT32)
    return "the offset of a thread word does not fit in 32 bits";

  layout->thread_pointer_bias = MIN (offset, 0);
  layout->value_offset = MAX (offset, 0);
  layout->anchor = words->anchor;
  layout->n_hops = words->n_hops;
  layout->anchor_value = words->anchor_value;
  layout->anchor_clear_bits = words->anchor_clear_bits;
  for (i = 0; i != words->n_hops; i++)
  {
    const gint64 hop = words->hops[i];

    if (hop < G_MININT32 || hop > G_MAXINT32)
      return "a hop to the thread words does not fit in 32 bits";

    layout->hops[i] = hop;
  }

  return _gum_stalker_explain_unusable_thread_cell (layout);
}

#endif

#ifdef GUM_HAVE_THREAD_ANCHOR_READER

static GumReadThreadAnchorFunc
gum_thread_anchor_reader_new (const GumThreadCellLayout * layout)
{
  gsize page_size;
  gpointer code;
#ifdef HAVE_ARM
  const guint32 r = layout->anchor_value;
  GumArmWriter cw;
#else
  GumArm64Writer cw;
#endif

  if (layout->anchor == GUM_BAREBONE_THREAD_ANCHOR_ADDRESS ||
      layout->anchor == GUM_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER)
  {
    return NULL;
  }

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

#ifdef HAVE_ARM
  gum_arm_writer_init (&cw, code);
  gum_arm_writer_put_mrc (&cw, (r >> 16) & 0xf, (r >> 12) & 0x7, ARM_REG_R0,
      (r >> 8) & 0xf, (r >> 4) & 0xf, r & 0x7);
  gum_arm_writer_put_bx_reg (&cw, ARM_REG_LR);
  gum_arm_writer_flush (&cw);
  gum_arm_writer_clear (&cw);
#else
  gum_arm64_writer_init (&cw, code);
  gum_arm64_writer_put_mrs (&cw, ARM64_REG_X0, layout->anchor_value);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_arm64_writer_clear (&cw);
#endif

  gum_mprotect (code, page_size, GUM_PAGE_RX);
  gum_clear_cache (code, page_size);

  return GUM_POINTER_TO_FUNCPTR (GumReadThreadAnchorFunc,
      gum_sign_code_pointer (code));
}

#endif

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS

static GumSegmentBlock *
gum_segment_block_obtain (void)
{
  GumSegmentBlock * block;

  block = gum_tls_key_get_value (gum_segment_block_key);
  if (block != NULL)
    return block;

  block = gum_segment_block_take (gum_process_get_current_thread_id ());
  if (block != NULL)
    gum_tls_key_set_value (gum_segment_block_key, block);

  return block;
}

static GumSegmentBlock *
gum_segment_block_take (GumThreadId owner)
{
  GumSegmentBlock * block;

  G_LOCK (gum_segment_chunks);

  block = gum_segment_block_find_free (owner);
  if (block == NULL)
  {
    GumSegmentChunk * chunk = gum_segment_chunk_new ();

    if (chunk != NULL)
    {
      chunk->next = gum_segment_chunks;
      gum_segment_chunks = chunk;

      block = &chunk->blocks[0];
    }
  }

  if (block != NULL)
  {
    memset (block, 0, sizeof (GumSegmentBlock));
    block->self = block;
    block->owner = owner;
  }

  G_UNLOCK (gum_segment_chunks);

  return block;
}

static GumSegmentBlock *
gum_segment_block_find_free (GumThreadId owner)
{
  GumSegmentChunk * chunk;
  guint i;

  for (chunk = gum_segment_chunks; chunk != NULL; chunk = chunk->next)
  {
    for (i = 0; i != chunk->n_blocks; i++)
    {
      GumSegmentBlock * block = &chunk->blocks[i];

      if (block->owner == 0 || block->owner == owner)
        return block;
    }
  }

  for (chunk = gum_segment_chunks; chunk != NULL; chunk = chunk->next)
  {
    for (i = 0; i != chunk->n_blocks; i++)
    {
      GumSegmentBlock * block = &chunk->blocks[i];

      if (!gum_process_has_thread (block->owner))
        return block;
    }
  }

  return NULL;
}

static GumSegmentChunk *
gum_segment_chunk_new (void)
{
  GumSegmentChunk * chunk;
  gsize size;

  size = gum_query_page_size ();

  chunk = gum_memory_allocate (NULL, size, size, GUM_PAGE_RW);
  if (chunk == NULL)
    return NULL;

  chunk->n_blocks = 1 + ((size - sizeof (GumSegmentChunk)) /
      sizeof (GumSegmentBlock));

  return chunk;
}

static gboolean
gum_segment_block_install (GumSegmentBlock * self)
{
  gsize base;

  if (!gum_set_segment_base (GPOINTER_TO_SIZE (self)))
    return FALSE;

  return gum_read_segment_self () == GPOINTER_TO_SIZE (self) &&
      gum_get_segment_base (&base) &&
      base == GPOINTER_TO_SIZE (self);
}

static gboolean
gum_segment_block_is_known (gsize address)
{
  gboolean known = FALSE;
  GumSegmentChunk * chunk;

  G_LOCK (gum_segment_chunks);

  for (chunk = gum_segment_chunks;
      chunk != NULL && !known;
      chunk = chunk->next)
  {
    const gsize first = GPOINTER_TO_SIZE (&chunk->blocks[0]);

    known = address >= first &&
        address < first + (chunk->n_blocks * sizeof (GumSegmentBlock)) &&
        (address - first) % sizeof (GumSegmentBlock) == 0;
  }

  G_UNLOCK (gum_segment_chunks);

  return known;
}

static gboolean
gum_get_segment_base (gsize * base)
{
  gpointer value;

  if (sysarch (AMD64_GET_GSBASE, &value) != 0)
    return FALSE;

  *base = GPOINTER_TO_SIZE (value);

  return TRUE;
}

static gboolean
gum_set_segment_base (gsize base)
{
  gpointer value = GSIZE_TO_POINTER (base);

  return sysarch (AMD64_SET_GSBASE, &value) == 0;
}

static gsize
gum_read_segment_self (void)
{
  gsize self;

  asm volatile ("movq %%gs:0, %0" : "=r" (self));

  return self;
}

#endif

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

#elif defined (GUM_HAVE_PINNED_TLS_KEY_ARRAYS)

static gboolean
gum_thread_cell_locate (GumThreadCell * self)
{
  if (!gum_claim_last_tls_key ())
    return FALSE;

  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset = self->key * sizeof (gpointer);
  self->layout.cpupage = GPOINTER_TO_SIZE (_cpupage_ptr);

  return TRUE;
}

static gboolean
gum_claim_last_tls_key (void)
{
  GArray * skipped;
  GumTlsKey candidate;
  guint i;

  if (gum_last_tls_key_claimed)
    return TRUE;

  skipped = g_array_new (FALSE, FALSE, sizeof (GumTlsKey));

  while ((gum_last_tls_key_claimed = gum_try_create_tls_key (&candidate)) &&
      candidate != GUM_LAST_TLS_KEY)
  {
    g_array_append_val (skipped, candidate);
  }

  for (i = 0; i != skipped->len; i++)
    gum_tls_key_free (g_array_index (skipped, GumTlsKey, i));
  g_array_free (skipped, TRUE);

  return gum_last_tls_key_claimed;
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

#if defined (GUM_HAVE_SEGMENT_BASE_CELLS)
  if (self->has_layout)
  {
    GumSegmentBlock * block = gum_tls_key_get_value (gum_segment_block_key);

    if (block != NULL)
    {
      *((gpointer *) ((guint8 *) block +
          self->cells[cell].layout.value_offset)) = masked_value;
    }
  }
#elif defined (GUM_HAVE_DESCRIBED_THREAD_CELLS)
  if (self->has_layout)
    gum_thread_cell_store (&self->cells[cell], masked_value);
#elif defined (GUM_HAVE_RESERVED_THREAD_CELLS)
  if (self->has_layout)
    *gum_thread_cell_get_location (&self->cells[cell]) = masked_value;
#elif defined (GUM_HAVE_PINNED_TLS_KEY_ARRAYS)
  if (self->has_layout)
    gum_pin_tls_key_array ();
#endif
  gum_tls_key_set_value (self->cells[cell].key, masked_value);
}

#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS

static void
gum_thread_cell_store (const GumThreadCell * self,
                       gpointer value)
{
  const GumThreadCellLayout * layout = &self->layout;
  const gssize offset =
      layout->thread_pointer_bias + (gssize) layout->value_offset;
#ifdef HAVE_I386
  switch (layout->anchor)
  {
    case GUM_BAREBONE_THREAD_ANCHOR_X86_FS:
      asm volatile ("mov %1, %%fs:(%0)" : : "r" (offset), "r" (value)
          : "memory");
      break;
    case GUM_BAREBONE_THREAD_ANCHOR_X86_GS:
      asm volatile ("mov %1, %%gs:(%0)" : : "r" (offset), "r" (value)
          : "memory");
      break;
    default:
      *((gpointer *) GSIZE_TO_POINTER (
          (layout->anchor_value & ~layout->anchor_clear_bits) + offset)) =
          value;
      break;
  }
#else
  gsize p;
  guint i;

  switch (layout->anchor)
  {
    case GUM_BAREBONE_THREAD_ANCHOR_ADDRESS:
      p = layout->anchor_value;
      break;
# ifdef HAVE_ARM64
    case GUM_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER:
      asm ("mov %0, x18" : "=r" (p));
      break;
# endif
    default:
      p = gum_read_thread_anchor ();
      break;
  }
  p &= ~layout->anchor_clear_bits;
  for (i = 0; i != layout->n_hops; i++)
    p = *((gsize *) GSIZE_TO_POINTER (p + layout->hops[i]));

  *((gpointer *) GSIZE_TO_POINTER (p + offset)) = value;
#endif
}

#endif

#ifdef GUM_HAVE_PINNED_TLS_KEY_ARRAYS

static void
gum_pin_tls_key_array (void)
{
  gum_tls_key_set_value (GUM_LAST_TLS_KEY, NULL);
}

#endif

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

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS

gboolean
_gum_exec_ctx_slot_attach (const GumExecCtxSlot * self)
{
  gsize base;
  GumSegmentBlock * block;

  if (!self->has_layout)
    return TRUE;

  if (!gum_get_segment_base (&base))
    return FALSE;

  block = gum_tls_key_get_value (gum_segment_block_key);
  if (block != NULL && base == GPOINTER_TO_SIZE (block))
    return TRUE;

  if (base != 0 && !gum_segment_block_is_known (base))
    return FALSE;

  block = gum_segment_block_obtain ();
  if (block == NULL)
    return FALSE;

  if (gum_segment_block_install (block))
    return TRUE;

  gum_set_segment_base (base);

  return FALSE;
}

gboolean
_gum_exec_ctx_slot_adopt_segment_base (const GumExecCtxSlot * self,
                                       gsize * base)
{
  if (*base != 0 && !gum_segment_block_is_known (*base))
    return FALSE;

  *base = GPOINTER_TO_SIZE (gum_tls_key_get_value (gum_segment_block_key));

  return TRUE;
}

#endif

#ifdef GUM_HAVE_DESCRIBED_THREAD_CELLS

gboolean
_gum_exec_ctx_slot_check_layout (const GumExecCtxSlot * self,
                                 GError ** error)
{
  if (self->has_layout)
    return TRUE;

  g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is unavailable in this process: %s",
      self->obstacle);
  return FALSE;
}

#endif
