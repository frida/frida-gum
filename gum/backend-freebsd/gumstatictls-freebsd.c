/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumfreebsd-priv.h"

#include "gumdefs.h"
#include "gummemory.h"

#include <capstone.h>
#include <dlfcn.h>
#include <link.h>
#include <string.h>

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
# define GUM_RTLD_TLS_VARIANT_II 1
#elif defined (HAVE_ARM64)
# define GUM_RTLD_TLS_VARIANT_I 1
#endif

#if defined (GUM_RTLD_TLS_VARIANT_I) || defined (GUM_RTLD_TLS_VARIANT_II)

#define GUM_RTLD_STATIC_TLS_EXTRA 128
#define GUM_RTLD_TCB_SIZE 16
#define GUM_RTLD_TCB_LIST_ENTRY_SIZE 16
#define GUM_RTLD_TCB_LIST_ENTRY_ALIGN 8
#define GUM_RTLD_MAX_LOCKS 8
#define GUM_RTLD_SCAN_LIMIT 64
#define GUM_RTLD_TLS_STATE_SIZE (4 * sizeof (gsize))

typedef void (* GumRtldLockFunc) (int * locks);
typedef struct _GumRtldTlsState GumRtldTlsState;
typedef struct _GumStaticTlsSurvey GumStaticTlsSurvey;
typedef struct _GumStaticTlsBlock GumStaticTlsBlock;

struct _GumRtldTlsState
{
  gsize max_align;
  gsize static_space;
  gsize last_offset;
  gsize last_size;
};

struct _GumStaticTlsSurvey
{
  const guint8 * thread_pointer;
  gconstpointer allocate_tls_impl;
  GArray * rtld_ranges;
  GArray * blocks;
  gboolean has_libthr;
  gboolean has_tcb_list;
  gsize extra;
};

struct _GumStaticTlsBlock
{
  const guint8 * data;
  gsize size;
  gsize align;
  gsize image_offset;
  gsize offset;
};

static gsize gum_query_rtld_static_tls_extra (void);
static int gum_survey_static_tls_of_module (struct dl_phdr_info * info,
    size_t size, void * user_data);
static gpointer gum_resolve_rtld_function (const gchar * name,
    const GumStaticTlsSurvey * survey);
static volatile gsize * gum_find_rtld_tls_state (
    const GumStaticTlsSurvey * survey, GumRtldTlsState * state);
static void gum_collect_rtld_calls (csh capstone, gconstpointer code,
    GArray * targets);
static void gum_collect_rtld_global_loads (csh capstone, gconstpointer code,
    GArray * addresses);
static gboolean gum_rtld_range_contains (const GumStaticTlsSurvey * survey,
    GumAddress address, gsize size);
static gboolean gum_rtld_tls_state_is_consistent (
    const GumRtldTlsState * state, const GumStaticTlsSurvey * survey);
static gboolean gum_rtld_tls_state_matches_startup (
    const GumRtldTlsState * state, const GumStaticTlsSurvey * survey,
    GArray * blocks, guint n_initial);
static gboolean gum_rtld_tls_state_finish_startup (GumRtldTlsState * expected,
    const GumRtldTlsState * state, const GumStaticTlsSurvey * survey);
static gint gum_compare_static_tls_blocks (gconstpointer a, gconstpointer b);
static gboolean gum_rtld_allocate_tls_offset (GumRtldTlsState * state,
    gsize size, gsize align, gsize image_offset, gsize * offset);

gboolean
_gum_freebsd_reserve_static_tls (const guint8 * thread_pointer,
                                 gsize size,
                                 gssize * offset)
{
  gboolean reserved = FALSE;
  GumStaticTlsSurvey survey;
  GumRtldLockFunc lock, unlock;
  volatile gsize * words;
  GumRtldTlsState state, updated;
  gsize tls_offset;
  int locks[GUM_RTLD_MAX_LOCKS] = { 0, };

  survey.thread_pointer = thread_pointer;
  survey.allocate_tls_impl = dlsym (RTLD_DEFAULT, "_rtld_allocate_tls");
  if (survey.allocate_tls_impl == NULL)
    return FALSE;
  survey.rtld_ranges = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  survey.blocks = g_array_new (FALSE, FALSE, sizeof (GumStaticTlsBlock));
  survey.has_libthr = FALSE;
  survey.has_tcb_list =
      dlsym (RTLD_DEFAULT, "__pthread_distribute_static_tls") == NULL;
  survey.extra = gum_query_rtld_static_tls_extra ();
  dl_iterate_phdr (gum_survey_static_tls_of_module, &survey);

  lock = GUM_POINTER_TO_FUNCPTR (GumRtldLockFunc,
      gum_resolve_rtld_function ("_rtld_atfork_pre", &survey));
  unlock = GUM_POINTER_TO_FUNCPTR (GumRtldLockFunc,
      gum_resolve_rtld_function ("_rtld_atfork_post", &survey));
  if (!survey.has_libthr || lock == NULL || unlock == NULL)
    goto beach;

  words = gum_find_rtld_tls_state (&survey, &state);
  if (words == NULL)
    goto beach;

  updated = state;
  if (!gum_rtld_allocate_tls_offset (&updated, size, sizeof (gpointer), 0,
      &tls_offset))
  {
    goto beach;
  }

  lock (locks);
  if (words[0] == state.max_align &&
      words[1] == state.static_space &&
      words[2] == state.last_offset &&
      words[3] == state.last_size)
  {
    words[2] = updated.last_offset;
    words[3] = updated.last_size;
    reserved = TRUE;
  }
  unlock (locks);

#ifdef GUM_RTLD_TLS_VARIANT_II
  *offset = -(gssize) tls_offset;
#else
  *offset = tls_offset;
#endif

beach:
  g_array_free (survey.blocks, TRUE);
  g_array_free (survey.rtld_ranges, TRUE);

  return reserved;
}

static gsize
gum_query_rtld_static_tls_extra (void)
{
  const gchar * str, * cursor;
  gint n = 0;

  str = g_getenv ("LD_STATIC_TLS_EXTRA");
  if (str == NULL || str[0] == '\0')
    return GUM_RTLD_STATIC_TLS_EXTRA;

  for (cursor = str; *cursor != '\0'; cursor++)
  {
    gint digit = *cursor - '0';

    if (digit < 0 || digit > 9 || n > (G_MAXINT - digit) / 10)
      return GUM_RTLD_STATIC_TLS_EXTRA;
    n = n * 10 + digit;
  }

  return (n >= GUM_RTLD_STATIC_TLS_EXTRA) ? n : GUM_RTLD_STATIC_TLS_EXTRA;
}

static int
gum_survey_static_tls_of_module (struct dl_phdr_info * info,
                                 size_t size,
                                 void * user_data)
{
  GumStaticTlsSurvey * survey = user_data;
  gboolean is_rtld = FALSE;
  Elf_Half i;

  if (info->dlpi_name != NULL &&
      (strcmp (info->dlpi_name, "libthr.so.3") == 0 ||
       g_str_has_suffix (info->dlpi_name, "/libthr.so.3")))
  {
    survey->has_libthr = TRUE;
  }

  for (i = 0; i != info->dlpi_phnum && !is_rtld; i++)
  {
    const Elf_Phdr * phdr = &info->dlpi_phdr[i];
    GumAddress start = info->dlpi_addr + phdr->p_vaddr;

    is_rtld = phdr->p_type == PT_LOAD &&
        GUM_ADDRESS (survey->allocate_tls_impl) >= start &&
        GUM_ADDRESS (survey->allocate_tls_impl) < start + phdr->p_memsz;
  }

  for (i = 0; i != info->dlpi_phnum; i++)
  {
    const Elf_Phdr * phdr = &info->dlpi_phdr[i];

    if (is_rtld && phdr->p_type == PT_LOAD)
    {
      GumMemoryRange range;

      range.base_address = info->dlpi_addr + phdr->p_vaddr;
      range.size = phdr->p_memsz;
      g_array_append_val (survey->rtld_ranges, range);
    }

    if (phdr->p_type == PT_TLS && phdr->p_memsz != 0 &&
        info->dlpi_tls_data != NULL)
    {
      GumStaticTlsBlock block;

      block.data = info->dlpi_tls_data;
      block.size = phdr->p_memsz;
      block.align = phdr->p_align;
      block.image_offset = phdr->p_offset;
      block.offset = 0;
      g_array_append_val (survey->blocks, block);
    }
  }

  return 0;
}

static gpointer
gum_resolve_rtld_function (const gchar * name,
                           const GumStaticTlsSurvey * survey)
{
  gpointer function;

  function = dlsym (RTLD_DEFAULT, name);
  if (function == NULL ||
      !gum_rtld_range_contains (survey, GUM_ADDRESS (function),
          sizeof (guint32)))
  {
    return NULL;
  }

  return function;
}

static volatile gsize *
gum_find_rtld_tls_state (const GumStaticTlsSurvey * survey,
                         GumRtldTlsState * state)
{
  volatile gsize * found = NULL;
  guint n_found = 0;
  csh capstone;
  GArray * targets, * addresses;
  guint i;

#ifdef GUM_RTLD_TLS_VARIANT_II
  cs_arch_register_x86 ();
  cs_open (CS_ARCH_X86, CS_MODE_64, &capstone);
#else
  cs_arch_register_arm64 ();
  cs_open (CS_ARCH_ARM64, GUM_DEFAULT_CS_ENDIAN, &capstone);
#endif
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);

  targets = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  addresses = g_array_new (FALSE, FALSE, sizeof (GumAddress));

  gum_collect_rtld_calls (capstone, survey->allocate_tls_impl, targets);
  for (i = 0; i != targets->len; i++)
  {
    GumAddress target = g_array_index (targets, GumAddress, i);

    if (gum_rtld_range_contains (survey, target, sizeof (guint32)))
      gum_collect_rtld_global_loads (capstone, GSIZE_TO_POINTER (target),
          addresses);
  }

  for (i = 0; i != addresses->len; i++)
  {
    GumAddress address = g_array_index (addresses, GumAddress, i);
    const gsize * words;
    GumRtldTlsState candidate;
    guint j;
    gboolean seen = FALSE;

    for (j = 0; j != i && !seen; j++)
      seen = g_array_index (addresses, GumAddress, j) == address;
    if (seen || (address % sizeof (gsize)) != 0 ||
        !gum_rtld_range_contains (survey, address, GUM_RTLD_TLS_STATE_SIZE))
    {
      continue;
    }

    words = GSIZE_TO_POINTER (address);
    candidate.max_align = words[0];
    candidate.static_space = words[1];
    candidate.last_offset = words[2];
    candidate.last_size = words[3];

    if (gum_rtld_tls_state_is_consistent (&candidate, survey))
    {
      found = (volatile gsize *) words;
      *state = candidate;
      n_found++;
    }
  }

  g_array_free (addresses, TRUE);
  g_array_free (targets, TRUE);

  cs_close (&capstone);

  return (n_found == 1) ? found : NULL;
}

static void
gum_collect_rtld_calls (csh capstone,
                        gconstpointer code,
                        GArray * targets)
{
  cs_insn * insn;
  const uint8_t * cursor = code;
  size_t size = GUM_RTLD_SCAN_LIMIT * 16;
  uint64_t address = GPOINTER_TO_SIZE (code);
  guint n = 0;

  insn = cs_malloc (capstone);

  while (n++ != GUM_RTLD_SCAN_LIMIT &&
      cs_disasm_iter (capstone, &cursor, &size, &address, insn))
  {
#ifdef GUM_RTLD_TLS_VARIANT_II
    const cs_x86 * x86 = &insn->detail->x86;

    if (insn->id == X86_INS_RET)
      break;
    if (insn->id == X86_INS_CALL && x86->op_count == 1 &&
        x86->operands[0].type == X86_OP_IMM)
    {
      GumAddress target = x86->operands[0].imm;

      g_array_append_val (targets, target);
    }
#else
    const cs_arm64 * arm64 = &insn->detail->arm64;

    if (insn->id == ARM64_INS_RET)
      break;
    if (insn->id == ARM64_INS_BL && arm64->op_count == 1 &&
        arm64->operands[0].type == ARM64_OP_IMM)
    {
      GumAddress target = arm64->operands[0].imm;

      g_array_append_val (targets, target);
    }
#endif
  }

  cs_free (insn, 1);
}

static void
gum_collect_rtld_global_loads (csh capstone,
                               gconstpointer code,
                               GArray * addresses)
{
  cs_insn * insn;
  const uint8_t * cursor = code;
  size_t size = GUM_RTLD_SCAN_LIMIT * 16;
  uint64_t address = GPOINTER_TO_SIZE (code);
  guint n = 0;
#ifdef GUM_RTLD_TLS_VARIANT_I
  GumAddress pages[ARM64_REG_ENDING] = { 0, };
#endif

  insn = cs_malloc (capstone);

  while (n++ != GUM_RTLD_SCAN_LIMIT &&
      cs_disasm_iter (capstone, &cursor, &size, &address, insn))
  {
#ifdef GUM_RTLD_TLS_VARIANT_II
    const cs_x86 * x86 = &insn->detail->x86;

    if (insn->id == X86_INS_RET)
      break;
    if (insn->id == X86_INS_MOV && x86->op_count == 2 &&
        x86->operands[1].type == X86_OP_MEM &&
        x86->operands[1].mem.base == X86_REG_RIP &&
        x86->operands[1].mem.index == X86_REG_INVALID)
    {
      GumAddress global = insn->address + insn->size +
          x86->operands[1].mem.disp;

      g_array_append_val (addresses, global);
    }
#else
    const cs_arm64 * arm64 = &insn->detail->arm64;

    if (insn->id == ARM64_INS_RET)
      break;
    if (insn->id == ARM64_INS_ADRP && arm64->op_count == 2)
    {
      pages[arm64->operands[0].reg] = arm64->operands[1].imm;
    }
    else if (insn->id == ARM64_INS_LDR && arm64->op_count == 2 &&
        arm64->operands[1].type == ARM64_OP_MEM &&
        arm64->operands[1].mem.index == ARM64_REG_INVALID &&
        pages[arm64->operands[1].mem.base] != 0)
    {
      GumAddress global = pages[arm64->operands[1].mem.base] +
          arm64->operands[1].mem.disp;

      g_array_append_val (addresses, global);
    }
#endif
  }

  cs_free (insn, 1);
}

static gboolean
gum_rtld_range_contains (const GumStaticTlsSurvey * survey,
                         GumAddress address,
                         gsize size)
{
  guint i;

  for (i = 0; i != survey->rtld_ranges->len; i++)
  {
    const GumMemoryRange * r =
        &g_array_index (survey->rtld_ranges, GumMemoryRange, i);

    if (address >= r->base_address &&
        address + size <= r->base_address + r->size)
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_rtld_tls_state_is_consistent (const GumRtldTlsState * state,
                                  const GumStaticTlsSurvey * survey)
{
  gboolean consistent = FALSE;
  GArray * blocks;
  guint i;

  blocks = g_array_new (FALSE, FALSE, sizeof (GumStaticTlsBlock));

  for (i = 0; i != survey->blocks->len; i++)
  {
    GumStaticTlsBlock block =
        g_array_index (survey->blocks, GumStaticTlsBlock, i);
    const guint8 * tp = survey->thread_pointer;

#ifdef GUM_RTLD_TLS_VARIANT_II
    if (block.data >= tp || (gsize) (tp - block.data) > state->static_space)
      continue;
    block.offset = tp - block.data;
#else
    if (block.data < tp ||
        (gsize) (block.data - tp) + block.size > state->static_space)
    {
      continue;
    }
    block.offset = block.data - tp;
#endif

    g_array_append_val (blocks, block);
  }

  g_array_sort (blocks, gum_compare_static_tls_blocks);

  for (i = 0; i <= blocks->len && !consistent; i++)
  {
    consistent = gum_rtld_tls_state_matches_startup (state, survey, blocks, i);
  }

  g_array_free (blocks, TRUE);

  return consistent;
}

static gboolean
gum_rtld_tls_state_matches_startup (const GumRtldTlsState * state,
                                    const GumStaticTlsSurvey * survey,
                                    GArray * blocks,
                                    guint n_initial)
{
  GumRtldTlsState expected = { 0, };
  gsize offset;
  guint i;

  for (i = 0; i != blocks->len; i++)
  {
    const GumStaticTlsBlock * block =
        &g_array_index (blocks, GumStaticTlsBlock, i);

    if (i == n_initial &&
        !gum_rtld_tls_state_finish_startup (&expected, state, survey))
    {
      return FALSE;
    }

    if (!gum_rtld_allocate_tls_offset (&expected, block->size, block->align,
        block->image_offset, &offset) || offset != block->offset)
    {
      return FALSE;
    }
  }

  if (n_initial == blocks->len &&
      !gum_rtld_tls_state_finish_startup (&expected, state, survey))
  {
    return FALSE;
  }

  return expected.last_offset == state->last_offset &&
      expected.last_size == state->last_size;
}

static gboolean
gum_rtld_tls_state_finish_startup (GumRtldTlsState * expected,
                                   const GumRtldTlsState * state,
                                   const GumStaticTlsSurvey * survey)
{
  gsize offset, extent;

  if (survey->has_tcb_list &&
      !gum_rtld_allocate_tls_offset (expected, GUM_RTLD_TCB_LIST_ENTRY_SIZE,
          GUM_RTLD_TCB_LIST_ENTRY_ALIGN, 0, &offset))
  {
    return FALSE;
  }

#ifdef GUM_RTLD_TLS_VARIANT_II
  extent = expected->last_offset;
#else
  extent = expected->last_offset + expected->last_size;
#endif
  if (extent + survey->extra != state->static_space ||
      expected->max_align != state->max_align)
  {
    return FALSE;
  }

  expected->static_space = state->static_space;

  return TRUE;
}

static gint
gum_compare_static_tls_blocks (gconstpointer a,
                               gconstpointer b)
{
  const GumStaticTlsBlock * block_a = a;
  const GumStaticTlsBlock * block_b = b;

  if (block_a->offset < block_b->offset)
    return -1;
  if (block_a->offset > block_b->offset)
    return 1;
  return 0;
}

static gboolean
gum_rtld_allocate_tls_offset (GumRtldTlsState * state,
                              gsize size,
                              gsize align,
                              gsize image_offset,
                              gsize * offset)
{
  gsize off;

#ifdef GUM_RTLD_TLS_VARIANT_II
  off = state->last_offset + size + align - 1;
  off -= (off + image_offset) & (align - 1);
  *offset = off;
#else
  if (state->last_offset == 0)
    off = (GUM_RTLD_TCB_SIZE + align - 1) & ~(align - 1);
  else
    off = (state->last_offset + state->last_size + align - 1) & ~(align - 1);
  *offset = off;
  off += size;
#endif

  if (state->static_space != 0)
  {
    if (off > state->static_space)
      return FALSE;
  }
  else if (align > state->max_align)
  {
    state->max_align = align;
  }

  state->last_offset = off;
  state->last_size = size;

  return TRUE;
}

#else

gboolean
_gum_freebsd_reserve_static_tls (const guint8 * thread_pointer,
                                 gsize size,
                                 gssize * offset)
{
  return FALSE;
}

#endif
