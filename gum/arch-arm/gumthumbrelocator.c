/*
 * Copyright (C) 2010-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumthumbrelocator.h"

#include "gumarmreg.h"
#include "gummemory.h"

#include <string.h>

#define GUM_MAX_INPUT_INSN_COUNT (100)

typedef struct _GumCodeGenCtx GumCodeGenCtx;

struct _GumCodeGenCtx
{
  const cs_insn * insn;
  cs_arm * detail;
  GumAddress pc;

  GumThumbWriter * output;
};

static void gum_stalker_relocator_advance (GumThumbRelocator * self);
static void gum_thumb_relocator_write_instruction (GumThumbRelocator * self,
    const cs_insn * insn);
static gboolean gum_thumb_insn_requires_thumb2 (const cs_insn * insn);
static void gum_stalker_relocator_write_it_branches (GumThumbRelocator * self);

static gboolean gum_arm_branch_is_unconditional (const cs_insn * insn);
static gboolean gum_reg_dest_is_pc (const cs_insn * insn);
static gboolean gum_reg_list_contains_pc (const cs_insn * insn,
    guint8 start_index);

static arm_reg gum_thumb_relocator_borrow_scratch_reg (
    GumThumbRelocator * self, GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_borrow_scratch_regs (
    GumThumbRelocator * self, GumCodeGenCtx * ctx, arm_reg * regs,
    guint n_regs);
static gboolean gum_thumb_insn_references_reg (GumThumbRelocator * self,
    const cs_insn * insn, arm_reg reg);

static gboolean gum_thumb_relocator_rewrite_ldr (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_ldrd (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_vldr (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_ldc (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_pld (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_adr (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_mov (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_add (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_add_pc (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_sub (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_pc_offset (
    GumThumbRelocator * self, GumCodeGenCtx * ctx, gint sign);
static gboolean gum_thumb_relocator_rewrite_b (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_b_cond (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_bx (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_bl (GumThumbRelocator * self,
    cs_mode target_mode, GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_cbz (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_tbb (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static void gum_thumb_relocator_put_original_value (GumCodeGenCtx * ctx,
    arm_reg dst_reg, arm_reg src_reg, guint32 pushed_size);
static gboolean gum_thumb_relocator_rewrite_it_child (GumThumbRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_thumb_relocator_rewrite_it_block_start (
    GumThumbRelocator * self, GumCodeGenCtx * ctx);
static void gum_thumb_relocator_rewrite_it_block_else (GumThumbRelocator * self,
    GumITBlock * block);
static void gum_thumb_relocator_rewrite_it_block_end (GumThumbRelocator * self,
    GumITBlock * block);
static void gum_thumb_relocator_put_it_child_test (GumThumbRelocator * self,
    GumITBlock * block);
static void gum_thumb_relocator_parse_it_block (GumThumbRelocator * self,
    GumITBlock * block, guint16 it_insn);
static gboolean gum_thumb_relocator_writes_flags (const cs_insn * insn);

static void gum_commit_it_branch (GumThumbWriter * writer, gpointer * id);

static guint8 gum_parse_it_instruction_block_size (guint16 insn);

GumThumbRelocator *
gum_thumb_relocator_new (gconstpointer input_code,
                         GumThumbWriter * output)
{
  GumThumbRelocator * relocator;

  relocator = g_slice_new (GumThumbRelocator);

  gum_thumb_relocator_init (relocator, input_code, output);

  return relocator;
}

GumThumbRelocator *
gum_thumb_relocator_ref (GumThumbRelocator * relocator)
{
  g_atomic_int_inc (&relocator->ref_count);

  return relocator;
}

void
gum_thumb_relocator_unref (GumThumbRelocator * relocator)
{
  if (g_atomic_int_dec_and_test (&relocator->ref_count))
  {
    gum_thumb_relocator_clear (relocator);

    g_slice_free (GumThumbRelocator, relocator);
  }
}

void
gum_thumb_relocator_init (GumThumbRelocator * relocator,
                          gconstpointer input_code,
                          GumThumbWriter * output)
{
  relocator->ref_count = 1;

  cs_arch_register_arm ();
  cs_open (CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8, &relocator->capstone);
  cs_option (relocator->capstone, CS_OPT_DETAIL, CS_OPT_ON);
  relocator->input_insns = g_new0 (cs_insn *, GUM_MAX_INPUT_INSN_COUNT);

  relocator->output = NULL;
  relocator->n_scratch_regs = 0;

  gum_thumb_relocator_reset (relocator, input_code, output);
  relocator->it_branch_type = GUM_IT_BRANCH_SHORT;
}

void
gum_thumb_relocator_clear (GumThumbRelocator * relocator)
{
  guint i;

  gum_thumb_relocator_reset (relocator, NULL, NULL);

  for (i = 0; i != GUM_MAX_INPUT_INSN_COUNT; i++)
  {
    cs_insn * insn = relocator->input_insns[i];
    if (insn != NULL)
    {
      cs_free (insn, 1);
      relocator->input_insns[i] = NULL;
    }
  }
  g_free (relocator->input_insns);

  cs_close (&relocator->capstone);
}

void
gum_thumb_relocator_reset (GumThumbRelocator * relocator,
                           gconstpointer input_code,
                           GumThumbWriter * output)
{
  relocator->input_start = input_code;
  relocator->input_cur = input_code;
  relocator->input_pc = GUM_ADDRESS (input_code);

  if (output != NULL)
    gum_thumb_writer_ref (output);
  if (relocator->output != NULL)
    gum_thumb_writer_unref (relocator->output);
  relocator->output = output;

  relocator->inpos = 0;
  relocator->outpos = 0;

  relocator->eob = FALSE;
  relocator->eoi = FALSE;
  relocator->clobbered_regs = 0;

  relocator->it_block.active = FALSE;
}

void
gum_thumb_relocator_set_it_branch_type (GumThumbRelocator * self,
                                        GumITBranchType type)
{
  self->it_branch_type = type;
}

void
gum_thumb_relocator_set_scratch_regs (GumThumbRelocator * self,
                                      const arm_reg * regs,
                                      guint n_regs)
{
  guint i;

  for (i = 0; i != n_regs; i++)
    self->scratch_regs[i] = regs[i];
  self->n_scratch_regs = n_regs;
  self->clobbered_regs = 0;
}

guint16
gum_thumb_relocator_get_clobbered_regs (GumThumbRelocator * self)
{
  return self->clobbered_regs;
}

static guint
gum_thumb_relocator_inpos (GumThumbRelocator * self)
{
  return self->inpos % GUM_MAX_INPUT_INSN_COUNT;
}

static guint
gum_thumb_relocator_outpos (GumThumbRelocator * self)
{
  return self->outpos % GUM_MAX_INPUT_INSN_COUNT;
}

static void
gum_thumb_relocator_increment_inpos (GumThumbRelocator * self)
{
  self->inpos++;
  g_assert (self->inpos > self->outpos);
}

static void
gum_thumb_relocator_increment_outpos (GumThumbRelocator * self)
{
  self->outpos++;
  g_assert (self->outpos <= self->inpos);
}

guint
gum_thumb_relocator_read_one (GumThumbRelocator * self,
                              const cs_insn ** instruction)
{
  const guint8 * input_start = self->input_start;
  cs_insn ** insn_ptr, * insn;
  const uint8_t * code;
  size_t size;
  uint64_t address;
  gint it_block_size = 0;

  if (self->eoi)
    return 0;

  insn_ptr = &self->input_insns[gum_thumb_relocator_inpos (self)];

  if (*insn_ptr == NULL)
    *insn_ptr = cs_malloc (self->capstone);

  code = self->input_cur;
  size = 4;
  address = self->input_pc;
  insn = *insn_ptr;

  if (!cs_disasm_iter (self->capstone, &code, &size, &address, insn))
    return 0;

  if (!self->it_block.active)
  {
    switch (insn->id)
    {
      case ARM_INS_B:
      case ARM_INS_BX:
        self->eob = TRUE;
        self->eoi = gum_arm_branch_is_unconditional (insn);
        break;
      case ARM_INS_CBZ:
      case ARM_INS_CBNZ:
      case ARM_INS_BL:
      case ARM_INS_BLX:
        self->eob = TRUE;
        self->eoi = FALSE;
        break;
      case ARM_INS_MOV:
      case ARM_INS_ADD:
      case ARM_INS_LDR:
        self->eob = self->eoi = gum_reg_dest_is_pc (insn);
        break;
      case ARM_INS_POP:
        self->eob = self->eoi = gum_reg_list_contains_pc (insn, 0);
        break;
      case ARM_INS_LDM:
      case ARM_INS_LDMDB:
        self->eob = self->eoi = gum_reg_list_contains_pc (insn, 1);
        break;
      case ARM_INS_IT:
      {
        it_block_size = gum_parse_it_instruction_block_size (
            GUINT16_FROM_LE (*((guint16 *) self->input_cur)));
        self->eob = TRUE;
        break;
      }
      case ARM_INS_TBB:
      case ARM_INS_TBH:
        self->eob = self->eoi = TRUE;
        break;
      default:
        self->eob = FALSE;
        break;
    }
  }

  gum_thumb_relocator_increment_inpos (self);

  if (instruction != NULL)
    *instruction = insn;

  self->input_cur = code;
  self->input_pc = address;

  if (it_block_size > 0)
  {
    self->it_block.active = TRUE;

    while (it_block_size--)
      gum_thumb_relocator_read_one (self, NULL);

    self->it_block.active = FALSE;
  }

  return self->input_cur - input_start;
}

gboolean
gum_thumb_relocator_is_eob_instruction (const cs_insn * instruction)
{
  switch (instruction->id)
  {
    case ARM_INS_B:
    case ARM_INS_BX:
    case ARM_INS_CBZ:
    case ARM_INS_CBNZ:
    case ARM_INS_BL:
    case ARM_INS_BLX:
    case ARM_INS_TBB:
    case ARM_INS_TBH:
      return TRUE;
    case ARM_INS_MOV:
    case ARM_INS_ADD:
    case ARM_INS_LDR:
      return gum_reg_dest_is_pc (instruction);
    case ARM_INS_POP:
      return gum_reg_list_contains_pc (instruction, 0);
    case ARM_INS_LDM:
    case ARM_INS_LDMDB:
      return gum_reg_list_contains_pc (instruction, 1);
    default:
      return FALSE;
  }
}

cs_insn *
gum_thumb_relocator_peek_next_write_insn (GumThumbRelocator * self)
{
  GumITBlock * block = &self->it_block;

  if (block->active)
  {
    if (block->offset != block->size)
      return (cs_insn *) block->insns[block->offset];
  }

  if (self->outpos == self->inpos)
    return NULL;

  return self->input_insns[gum_thumb_relocator_outpos (self)];
}

gpointer
gum_thumb_relocator_peek_next_write_source (GumThumbRelocator * self)
{
  cs_insn * next;

  next = gum_thumb_relocator_peek_next_write_insn (self);
  if (next == NULL)
    return NULL;

  return GSIZE_TO_POINTER (next->address);
}

void
gum_thumb_relocator_skip_one (GumThumbRelocator * self)
{
  gum_stalker_relocator_advance (self);
  gum_stalker_relocator_write_it_branches (self);
}

gboolean
gum_thumb_relocator_write_one (GumThumbRelocator * self)
{
  const cs_insn * insn;

  insn = gum_thumb_relocator_peek_next_write_insn (self);
  if (insn == NULL)
    return FALSE;

  gum_stalker_relocator_advance (self);
  gum_thumb_relocator_write_instruction (self, insn);
  gum_stalker_relocator_write_it_branches (self);

  return TRUE;
}

gboolean
gum_thumb_relocator_copy_one (GumThumbRelocator * self)
{
  const cs_insn * insn;

  insn = gum_thumb_relocator_peek_next_write_insn (self);
  if (insn == NULL)
    return FALSE;

  gum_thumb_relocator_write_instruction (self, insn);

  return TRUE;
}

static void
gum_stalker_relocator_advance (GumThumbRelocator * self)
{
  GumITBlock * block = &self->it_block;

  if (block->active)
    block->offset++;
  else
    gum_thumb_relocator_increment_outpos (self);
}

static void
gum_thumb_relocator_write_instruction (GumThumbRelocator * self,
                                       const cs_insn * insn)
{
  GumCodeGenCtx ctx;
  GumCpuFeatures output_features;
  gboolean rewritten = FALSE;

  ctx.insn = insn;
  ctx.detail = &insn->detail->arm;
  ctx.pc = insn->address + 4;
  ctx.output = self->output;

  output_features = ctx.output->cpu_features;
  if (self->it_block.active || gum_thumb_insn_requires_thumb2 (insn))
    ctx.output->cpu_features |= GUM_CPU_THUMB2;

  switch (insn->id)
  {
    case ARM_INS_LDR:
    case ARM_INS_LDRB:
    case ARM_INS_LDRH:
    case ARM_INS_LDRSB:
    case ARM_INS_LDRSH:
      rewritten = gum_thumb_relocator_rewrite_ldr (self, &ctx);
      break;
    case ARM_INS_LDRD:
      rewritten = gum_thumb_relocator_rewrite_ldrd (self, &ctx);
      break;
    case ARM_INS_VLDR:
      rewritten = gum_thumb_relocator_rewrite_vldr (self, &ctx);
      break;
    case ARM_INS_LDC:
    case ARM_INS_LDC2:
    case ARM_INS_LDCL:
    case ARM_INS_LDC2L:
      rewritten = gum_thumb_relocator_rewrite_ldc (self, &ctx);
      break;
    case ARM_INS_PLD:
    case ARM_INS_PLDW:
    case ARM_INS_PLI:
      rewritten = gum_thumb_relocator_rewrite_pld (self, &ctx);
      break;
    case ARM_INS_ADR:
      rewritten = gum_thumb_relocator_rewrite_adr (self, &ctx);
      break;
    case ARM_INS_MOV:
      rewritten = gum_thumb_relocator_rewrite_mov (self, &ctx);
      break;
    case ARM_INS_ADD:
      rewritten = gum_thumb_relocator_rewrite_add (self, &ctx);
      break;
    case ARM_INS_SUB:
      rewritten = gum_thumb_relocator_rewrite_sub (self, &ctx);
      break;
    case ARM_INS_B:
      if (self->it_block.active || gum_arm_branch_is_unconditional (ctx.insn))
        rewritten = gum_thumb_relocator_rewrite_b (self, &ctx);
      else
        rewritten = gum_thumb_relocator_rewrite_b_cond (self, &ctx);
      break;
    case ARM_INS_BX:
      rewritten = gum_thumb_relocator_rewrite_bx (self, &ctx);
      break;
    case ARM_INS_BL:
      rewritten = gum_thumb_relocator_rewrite_bl (self, CS_MODE_THUMB, &ctx);
      break;
    case ARM_INS_BLX:
      rewritten = gum_thumb_relocator_rewrite_bl (self, CS_MODE_ARM, &ctx);
      break;
    case ARM_INS_CBZ:
    case ARM_INS_CBNZ:
      rewritten = gum_thumb_relocator_rewrite_cbz (self, &ctx);
      break;
    case ARM_INS_TBB:
    case ARM_INS_TBH:
      rewritten = gum_thumb_relocator_rewrite_tbb (self, &ctx);
      break;
    case ARM_INS_IT:
      rewritten = gum_thumb_relocator_rewrite_it_block_start (self, &ctx);
      break;
  }

  if (!rewritten && self->it_block.active)
    rewritten = gum_thumb_relocator_rewrite_it_child (self, &ctx);

  if (!rewritten)
    gum_thumb_writer_put_bytes (ctx.output, insn->bytes, insn->size);

  ctx.output->cpu_features = output_features;
}

static gboolean
gum_thumb_insn_requires_thumb2 (const cs_insn * insn)
{
  switch (insn->id)
  {
    case ARM_INS_BL:
    case ARM_INS_BLX:
      return FALSE;
    case ARM_INS_CBZ:
    case ARM_INS_CBNZ:
    case ARM_INS_IT:
      return TRUE;
    default:
      return insn->size == 4;
  }
}

static void
gum_stalker_relocator_write_it_branches (GumThumbRelocator * self)
{
  GumITBlock * block = &self->it_block;

  if (!block->active)
    return;

  if (block->tests_each_child)
  {
    gum_commit_it_branch (self->output, &block->skip_label);

    if (block->offset == block->size)
      block->active = FALSE;
    else
      gum_thumb_relocator_put_it_child_test (self, block);

    return;
  }

  if (block->offset == block->size)
  {
    gum_thumb_relocator_rewrite_it_block_end (self, block);
    block->active = FALSE;
  }
  else if (block->offset == block->else_region_size)
  {
    gum_thumb_relocator_rewrite_it_block_else (self, block);
  }
}

void
gum_thumb_relocator_write_all (GumThumbRelocator * self)
{
  G_GNUC_UNUSED guint count = 0;

  while (gum_thumb_relocator_write_one (self))
    count++;

  g_assert (count > 0);
}

gboolean
gum_thumb_relocator_eob (GumThumbRelocator * self)
{
  return self->eob;
}

gboolean
gum_thumb_relocator_eoi (GumThumbRelocator * self)
{
  return self->eoi;
}

gboolean
gum_thumb_relocator_can_relocate (gpointer address,
                                  guint min_bytes,
                                  GumRelocationScenario scenario,
                                  guint * maximum)
{
  guint n = 0;
  guint8 * buf;
  GumThumbWriter cw;
  GumThumbRelocator rl;
  const cs_insn * last_insn = NULL;
  guint reloc_bytes;

  buf = g_alloca (3 * min_bytes);
  gum_thumb_writer_init (&cw, buf);

  gum_thumb_relocator_init (&rl, address, &cw);

  do
  {
    const cs_insn * insn;
    gboolean safe_to_relocate_further;

    reloc_bytes = gum_thumb_relocator_read_one (&rl, &insn);
    if (reloc_bytes == 0)
      break;
    last_insn = insn;

    n = reloc_bytes;

    if (scenario == GUM_SCENARIO_ONLINE)
    {
      switch (insn->id)
      {
        case ARM_INS_BL:
        case ARM_INS_BLX:
        case ARM_INS_SVC:
          safe_to_relocate_further = FALSE;
          break;
        default:
          safe_to_relocate_further = TRUE;
          break;
      }
    }
    else
    {
      safe_to_relocate_further = TRUE;
    }

    if (!safe_to_relocate_further)
      break;
  }
  while (reloc_bytes < min_bytes);

  if (rl.eoi)
  {
    if (n < min_bytes)
    {
      gboolean followed_by_padding =
          (last_insn->address % 4) == 0 && last_insn->size == 2 &&
          ((rl.input_cur[0] == 0x00 && rl.input_cur[1] == 0xbf) ||
           (rl.input_cur[0] == 0xd4 && rl.input_cur[1] == 0xd4));
      if (followed_by_padding)
        n += 2;
    }
  }
  else
  {
    csh capstone;
    const gsize max_code_size = 1024;
    cs_insn * insn;
    size_t count, i;
    gboolean eoi;

    cs_open (CS_ARCH_ARM, CS_MODE_THUMB, &capstone);
    cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);

    gum_ensure_code_readable (rl.input_cur, max_code_size);

    count = cs_disasm (capstone, rl.input_cur, max_code_size, rl.input_pc, 0,
        &insn);
    g_assert (insn != NULL);

    eoi = FALSE;
    for (i = 0; i != count && !eoi; i++)
    {
      guint id = insn[i].id;
      cs_arm * d = &insn[i].detail->arm;

      switch (id)
      {
        case ARM_INS_B:
        case ARM_INS_BX:
        case ARM_INS_BL:
        case ARM_INS_BLX:
        {
          cs_arm_op * op = &d->operands[0];
          if (op->type == ARM_OP_IMM)
          {
            gssize offset =
                (gssize) op->imm - (gssize) GPOINTER_TO_SIZE (address);
            if (offset > 0 && offset < (gssize) n)
              n = offset;
          }
          if (id == ARM_INS_B || id == ARM_INS_BX)
            eoi = d->cc == ARM_CC_INVALID || d->cc == ARM_CC_AL;
          break;
        }
        case ARM_INS_POP:
          eoi = cs_reg_read (capstone, insn, ARM_REG_PC);
          break;
        default:
          break;
      }
    }

    cs_free (insn, count);

    cs_close (&capstone);
  }

  gum_thumb_relocator_clear (&rl);

  gum_thumb_writer_clear (&cw);

  if (maximum != NULL)
    *maximum = n;

  return n >= min_bytes;
}

guint
gum_thumb_relocator_relocate (gpointer from,
                              guint min_bytes,
                              gpointer to)
{
  GumThumbWriter cw;
  GumThumbRelocator rl;
  guint reloc_bytes;

  gum_thumb_writer_init (&cw, to);

  gum_thumb_relocator_init (&rl, from, &cw);

  do
  {
    reloc_bytes = gum_thumb_relocator_read_one (&rl, NULL);
    g_assert (reloc_bytes != 0);
  }
  while (reloc_bytes < min_bytes);

  gum_thumb_relocator_write_all (&rl);

  gum_thumb_relocator_clear (&rl);
  gum_thumb_writer_clear (&cw);

  return reloc_bytes;
}

static gboolean
gum_arm_branch_is_unconditional (const cs_insn * insn)
{
  switch (insn->detail->arm.cc)
  {
    case ARM_CC_INVALID:
    case ARM_CC_AL:
      return TRUE;
    default:
      return FALSE;
  }
}

static gboolean
gum_reg_dest_is_pc (const cs_insn * insn)
{
  return insn->detail->arm.operands[0].reg == ARM_REG_PC;
}

static gboolean
gum_reg_list_contains_pc (const cs_insn * insn,
                          guint8 start_index)
{
  guint8 i;

  for (i = start_index; i < insn->detail->arm.op_count; i++)
  {
    if (insn->detail->arm.operands[i].reg == ARM_REG_PC)
      return TRUE;
  }

  return FALSE;
}

static arm_reg
gum_thumb_relocator_borrow_scratch_reg (GumThumbRelocator * self,
                                        GumCodeGenCtx * ctx)
{
  arm_reg reg;

  if (!gum_thumb_relocator_borrow_scratch_regs (self, ctx, &reg, 1))
    return ARM_REG_INVALID;

  return reg;
}

static gboolean
gum_thumb_relocator_borrow_scratch_regs (GumThumbRelocator * self,
                                         GumCodeGenCtx * ctx,
                                         arm_reg * regs,
                                         guint n_regs)
{
  gboolean needs_low_reg;
  guint n_found = 0;
  guint i;

  needs_low_reg = (ctx->output->cpu_features & GUM_CPU_THUMB2) == 0;

  for (i = 0; i != self->n_scratch_regs && n_found != n_regs; i++)
  {
    arm_reg reg = self->scratch_regs[i];

    if (needs_low_reg && reg > ARM_REG_R7)
      continue;

    if (gum_thumb_insn_references_reg (self, ctx->insn, reg))
      continue;

    regs[n_found++] = reg;
  }

  if (n_found != n_regs)
    return FALSE;

  for (i = 0; i != n_regs; i++)
    self->clobbered_regs |= 1 << (regs[i] - ARM_REG_R0);

  return TRUE;
}

static gboolean
gum_thumb_insn_references_reg (GumThumbRelocator * self,
                               const cs_insn * insn,
                               arm_reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  cs_regs_access (self->capstone, insn, regs_read, &num_regs_read,
      regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (regs_read[i] == reg)
      return TRUE;
  }

  for (i = 0; i != num_regs_written; i++)
  {
    if (regs_written[i] == reg)
      return TRUE;
  }

  return FALSE;
}

static gboolean
gum_thumb_relocator_rewrite_ldr (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];
  GumAddress absolute_pc;
  arm_reg target;

  if (src->type != ARM_OP_MEM || src->mem.base != ARM_REG_PC)
    return FALSE;

  absolute_pc = ctx->pc & ~((GumAddress) (4 - 1));
  absolute_pc += src->mem.disp;

  if (src->mem.index != ARM_REG_INVALID)
  {
    /* FIXME: LDR with index register not yet supported. */
    g_assert_not_reached ();
    return FALSE;
  }

  if ((dst->reg == ARM_REG_PC || dst->reg == ARM_REG_SP) &&
      (target = gum_thumb_relocator_borrow_scratch_reg (self, ctx)) !=
      ARM_REG_INVALID)
  {
    gum_thumb_writer_put_ldr_reg_address (ctx->output, target, absolute_pc);
    gum_thumb_writer_put_ldr_reg_reg (ctx->output, target, target);
    if (dst->reg == ARM_REG_PC)
      gum_thumb_writer_put_bx_reg (ctx->output, target);
    else
      gum_thumb_writer_put_mov_reg_reg (ctx->output, ARM_REG_SP, target);
    return TRUE;
  }

  if (dst->reg == ARM_REG_PC || dst->reg == ARM_REG_SP)
  {
    target = ARM_REG_R0;

    /*
     * Push R1 onto the stack to make space. This will be overwritten with the
     * correct address before it is popped.
     */
    gum_thumb_writer_put_push_regs (ctx->output, 2, target, ARM_REG_R1);
  }
  else
  {
    target = dst->reg;
  }

  gum_thumb_writer_put_ldr_reg_address (ctx->output, target, absolute_pc);
  switch (ctx->insn->id)
  {
    case ARM_INS_LDRB:
      gum_thumb_writer_put_ldrb_reg_reg (ctx->output, target, target);
      break;
    case ARM_INS_LDRH:
      gum_thumb_writer_put_ldrh_reg_reg (ctx->output, target, target);
      break;
    case ARM_INS_LDRSB:
      gum_thumb_writer_put_ldrsb_reg_reg (ctx->output, target, target);
      break;
    case ARM_INS_LDRSH:
      gum_thumb_writer_put_ldrsh_reg_reg (ctx->output, target, target);
      break;
    default:
      gum_thumb_writer_put_ldr_reg_reg (ctx->output, target, target);
      break;
  }

  if (dst->reg == ARM_REG_PC)
  {
    gum_thumb_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP,
        4);

    gum_thumb_writer_put_pop_regs (ctx->output, 2, target, ARM_REG_PC);
  }
  else if (dst->reg == ARM_REG_SP)
  {
    gum_thumb_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP,
        4);
    gum_thumb_writer_put_pop_regs (ctx->output, 1, target);
    gum_thumb_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP,
        ARM_REG_SP, 0);
  }

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_ldrd (GumThumbRelocator * self,
                                  GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * dst2 = &ctx->detail->operands[1];
  const cs_arm_op * src = &ctx->detail->operands[2];
  GumAddress absolute_pc;

  if (src->type != ARM_OP_MEM || src->mem.base != ARM_REG_PC)
    return FALSE;

  absolute_pc = ctx->pc & ~((GumAddress) (4 - 1));
  absolute_pc += src->mem.disp;

  gum_thumb_writer_put_ldr_reg_address (ctx->output, dst->reg, absolute_pc);
  gum_thumb_writer_put_ldrd_reg_reg_reg (ctx->output, dst->reg, dst2->reg,
      dst->reg);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_vldr (GumThumbRelocator * self,
                                  GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];
  GumAddress absolute_pc;
  arm_reg address_reg;

  if (src->type != ARM_OP_MEM || src->mem.base != ARM_REG_PC)
    return FALSE;

  absolute_pc = ctx->pc & ~((GumAddress) (4 - 1));
  absolute_pc += src->mem.disp;

  address_reg = gum_thumb_relocator_borrow_scratch_reg (self, ctx);
  if (address_reg != ARM_REG_INVALID)
  {
    gum_thumb_writer_put_ldr_reg_address (ctx->output, address_reg,
        absolute_pc);
    gum_thumb_writer_put_vldr_reg_reg_offset (ctx->output, dst->reg,
        address_reg, 0);
    return TRUE;
  }

  gum_thumb_writer_put_push_regs (ctx->output, 1, ARM_REG_R0);

  gum_thumb_writer_put_ldr_reg_address (ctx->output, ARM_REG_R0, absolute_pc);
  gum_thumb_writer_put_vldr_reg_reg_offset (ctx->output, dst->reg, ARM_REG_R0,
      0);

  gum_thumb_writer_put_pop_regs (ctx->output, 1, ARM_REG_R0);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_ldc (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  const cs_arm_op * src = &ctx->detail->operands[ctx->detail->op_count - 1];
  guint16 first_half, second_half;
  arm_reg address_reg;
  GumArmRegInfo ri;
  gboolean borrowed;

  if (src->type != ARM_OP_MEM || src->mem.base != ARM_REG_PC)
    return FALSE;

  address_reg = gum_thumb_relocator_borrow_scratch_reg (self, ctx);
  borrowed = address_reg != ARM_REG_INVALID;
  if (!borrowed)
  {
    address_reg = ARM_REG_R0;
    gum_thumb_writer_put_push_regs (ctx->output, 1, address_reg);
  }

  gum_thumb_writer_put_ldr_reg_address (ctx->output, address_reg,
      ctx->pc & ~((GumAddress) (4 - 1)));

  gum_arm_reg_describe (address_reg, &ri);
  memcpy (&first_half, ctx->insn->bytes, sizeof (first_half));
  memcpy (&second_half, ctx->insn->bytes + 2, sizeof (second_half));
  gum_thumb_writer_put_instruction_wide (ctx->output,
      (GUINT16_FROM_LE (first_half) & ~0xf) | ri.index,
      GUINT16_FROM_LE (second_half));

  if (!borrowed)
    gum_thumb_writer_put_pop_regs (ctx->output, 1, address_reg);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_pld (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  const cs_arm_op * src = &ctx->detail->operands[0];

  return src->type == ARM_OP_MEM && src->mem.base == ARM_REG_PC &&
      !self->it_block.active;
}

static gboolean
gum_thumb_relocator_rewrite_adr (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * offset = &ctx->detail->operands[1];
  GumAddress absolute_pc;

  absolute_pc = ctx->pc & ~((GumAddress) (4 - 1));

  gum_thumb_writer_put_ldr_reg_address (ctx->output, dst->reg,
      absolute_pc + offset->imm);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_mov (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];

  if (ctx->detail->op_count != 2 || src->type != ARM_OP_REG ||
      src->reg != ARM_REG_PC)
  {
    return FALSE;
  }

  if (dst->reg == ARM_REG_PC)
    gum_thumb_writer_put_branch_address (ctx->output, ctx->pc | 1);
  else
    gum_thumb_writer_put_ldr_reg_address (ctx->output, dst->reg, ctx->pc);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_add (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];
  arm_reg temp_reg;

  if (dst->reg == ARM_REG_PC)
    return gum_thumb_relocator_rewrite_add_pc (self, ctx);

  if (ctx->detail->op_count == 3)
    return gum_thumb_relocator_rewrite_pc_offset (self, ctx, 1);

  if (ctx->detail->op_count != 2)
    return FALSE;
  else if (src->type != ARM_OP_REG || src->reg != ARM_REG_PC)
    return FALSE;

  temp_reg = gum_thumb_relocator_borrow_scratch_reg (self, ctx);
  if (temp_reg != ARM_REG_INVALID)
  {
    gum_thumb_writer_put_ldr_reg_address (ctx->output, temp_reg, ctx->pc);
    if (dst->reg == ARM_REG_SP)
    {
      gum_thumb_writer_put_add_reg_reg (ctx->output, temp_reg, ARM_REG_SP);
      gum_thumb_writer_put_mov_reg_reg (ctx->output, ARM_REG_SP, temp_reg);
    }
    else
    {
      gum_thumb_writer_put_add_reg_reg (ctx->output, dst->reg, temp_reg);
    }
    return TRUE;
  }

  if (dst->reg == ARM_REG_SP)
  {
    gum_thumb_writer_put_push_regs (ctx->output, 2, ARM_REG_R0, ARM_REG_R1);
    gum_thumb_writer_put_ldr_reg_address (ctx->output, ARM_REG_R0,
        ctx->pc + (2 * sizeof (guint32)));
    gum_thumb_writer_put_add_reg_reg (ctx->output, ARM_REG_R0, ARM_REG_SP);
    gum_thumb_writer_put_str_reg_reg_offset (ctx->output, ARM_REG_R0,
        ARM_REG_SP, 4);
    gum_thumb_writer_put_pop_regs (ctx->output, 1, ARM_REG_R0);
    gum_thumb_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP,
        ARM_REG_SP, 0);
    return TRUE;
  }

  temp_reg = (dst->reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;

  gum_thumb_writer_put_push_regs (ctx->output, 1, temp_reg);
  gum_thumb_writer_put_ldr_reg_address (ctx->output, temp_reg, ctx->pc);
  gum_thumb_writer_put_add_reg_reg (ctx->output, dst->reg, temp_reg);
  gum_thumb_writer_put_pop_regs (ctx->output, 1, temp_reg);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_add_pc (GumThumbRelocator * self,
                                    GumCodeGenCtx * ctx)
{
  const cs_arm * arm = ctx->detail;
  arm_reg sources[2], scratch_reg, placeholder_reg;
  guint n_sources, i, n_pc_sources;
  guint32 pushed_size;
  GumAddress constant;

  if (arm->op_count == 2)
  {
    sources[0] = ARM_REG_PC;
    sources[1] = arm->operands[1].reg;
  }
  else
  {
    sources[0] = arm->operands[1].reg;
    sources[1] = arm->operands[2].reg;
  }
  n_sources = G_N_ELEMENTS (sources);

  n_pc_sources = 0;
  for (i = 0; i != n_sources; i++)
  {
    if (sources[i] == ARM_REG_PC)
      n_pc_sources++;
  }

  if (n_pc_sources != 1)
    return FALSE;

  scratch_reg = gum_thumb_relocator_borrow_scratch_reg (self, ctx);
  if (scratch_reg != ARM_REG_INVALID)
  {
    pushed_size = 0;
  }
  else
  {
    scratch_reg = (sources[0] != ARM_REG_R0 && sources[1] != ARM_REG_R0)
        ? ARM_REG_R0
        : ARM_REG_R1;
    placeholder_reg = (scratch_reg == ARM_REG_R0) ? ARM_REG_R1 : ARM_REG_R2;

    gum_thumb_writer_put_push_regs (ctx->output, 2, scratch_reg,
        placeholder_reg);
    pushed_size = 2 * sizeof (guint32);
  }

  constant = ctx->pc;
  for (i = 0; i != n_sources; i++)
  {
    if (sources[i] == ARM_REG_SP)
      constant += pushed_size;
  }

  gum_thumb_writer_put_ldr_reg_address (ctx->output, scratch_reg, constant);
  for (i = 0; i != n_sources; i++)
  {
    if (sources[i] != ARM_REG_PC)
      gum_thumb_writer_put_add_reg_reg (ctx->output, scratch_reg, sources[i]);
  }

  if (pushed_size == 0)
  {
    gum_thumb_writer_put_mov_reg_reg (ctx->output, ARM_REG_PC, scratch_reg);
  }
  else
  {
    gum_thumb_writer_put_or_reg_reg_imm (ctx->output, scratch_reg,
        scratch_reg, 1);
    gum_thumb_writer_put_str_reg_reg_offset (ctx->output, scratch_reg,
        ARM_REG_SP, 4);
    gum_thumb_writer_put_pop_regs (ctx->output, 2, scratch_reg, ARM_REG_PC);
  }

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_sub (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  if (ctx->detail->op_count != 3)
    return FALSE;

  return gum_thumb_relocator_rewrite_pc_offset (self, ctx, -1);
}

static gboolean
gum_thumb_relocator_rewrite_pc_offset (GumThumbRelocator * self,
                                       GumCodeGenCtx * ctx,
                                       gint sign)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];
  const cs_arm_op * offset = &ctx->detail->operands[2];
  GumAddress absolute_pc;

  if (src->type != ARM_OP_REG || src->reg != ARM_REG_PC ||
      offset->type != ARM_OP_IMM)
  {
    return FALSE;
  }

  absolute_pc = ctx->pc & ~((GumAddress) (4 - 1));

  gum_thumb_writer_put_ldr_reg_address (ctx->output, dst->reg,
      absolute_pc + (sign * offset->imm));

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_b (GumThumbRelocator * self,
                               GumCodeGenCtx * ctx)
{
  const cs_arm_op * target = &ctx->detail->operands[0];

  if (target->type != ARM_OP_IMM)
    return FALSE;

  gum_thumb_writer_put_branch_address (ctx->output, target->imm | 1);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_b_cond (GumThumbRelocator * self,
                                    GumCodeGenCtx * ctx)
{
  const cs_arm_op * target = &ctx->detail->operands[0];
  gsize unique_id = GPOINTER_TO_SIZE (ctx->output->code) << 1;
  gconstpointer is_true = GSIZE_TO_POINTER (unique_id | 1);
  gconstpointer is_false = GSIZE_TO_POINTER (unique_id | 0);

  if (target->type != ARM_OP_IMM)
    return FALSE;

  gum_thumb_writer_put_b_cond_label (ctx->output, ctx->detail->cc, is_true);
  gum_thumb_writer_put_b_label (ctx->output, is_false);

  gum_thumb_writer_put_label (ctx->output, is_true);
  gum_thumb_writer_put_branch_address (ctx->output, target->imm | 1);

  gum_thumb_writer_put_label (ctx->output, is_false);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_bx (GumThumbRelocator * self,
                                GumCodeGenCtx * ctx)
{
  const cs_arm_op * target = &ctx->detail->operands[0];

  if (target->reg != ARM_REG_PC)
    return FALSE;

  gum_thumb_writer_put_ldr_reg_address (ctx->output, ARM_REG_PC,
      ctx->pc & ~((GumAddress) (4 - 1)));

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_bl (GumThumbRelocator * self,
                                cs_mode target_mode,
                                GumCodeGenCtx * ctx)
{
  const cs_arm_op * target = &ctx->detail->operands[0];

  if (target->type != ARM_OP_IMM)
    return FALSE;

  gum_thumb_writer_put_branch_link_address (ctx->output,
      (target_mode == CS_MODE_THUMB) ? target->imm | 1 : target->imm);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_cbz (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  const cs_arm_op * source = &ctx->detail->operands[0];
  const cs_arm_op * target = &ctx->detail->operands[1];
  gsize unique_id = GPOINTER_TO_SIZE (ctx->output->code) << 1;
  gconstpointer is_true = GSIZE_TO_POINTER (unique_id | 1);
  gconstpointer is_false = GSIZE_TO_POINTER (unique_id | 0);

  if (ctx->insn->id == ARM_INS_CBZ)
    gum_thumb_writer_put_cbz_reg_label (ctx->output, source->reg, is_true);
  else
    gum_thumb_writer_put_cbnz_reg_label (ctx->output, source->reg, is_true);
  gum_thumb_writer_put_b_label (ctx->output, is_false);

  gum_thumb_writer_put_label (ctx->output, is_true);
  gum_thumb_writer_put_branch_address (ctx->output, target->imm | 1);

  gum_thumb_writer_put_label (ctx->output, is_false);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_tbb (GumThumbRelocator * self,
                                 GumCodeGenCtx * ctx)
{
  const cs_arm_op * table = &ctx->detail->operands[0];
  arm_reg base_reg, index_reg, regs[3];
  guint32 pushed_size;

  base_reg = table->mem.base;
  index_reg = table->mem.index;

  if (gum_thumb_relocator_borrow_scratch_regs (self, ctx, regs, 2))
  {
    pushed_size = 0;
  }
  else
  {
    guint n, r;

    n = 0;
    for (r = ARM_REG_R0; n != G_N_ELEMENTS (regs); r++)
    {
      if (r != base_reg && r != index_reg)
        regs[n++] = r;
    }

    gum_thumb_writer_put_push_regs (ctx->output, 3, regs[0], regs[1],
        regs[2]);
    pushed_size = G_N_ELEMENTS (regs) * sizeof (guint32);
  }

  gum_thumb_relocator_put_original_value (ctx, regs[0], base_reg,
      pushed_size);
  gum_thumb_relocator_put_original_value (ctx, regs[1], index_reg,
      pushed_size);
  gum_thumb_writer_put_add_reg_reg (ctx->output, regs[0], regs[1]);
  if (ctx->insn->id == ARM_INS_TBB)
  {
    gum_thumb_writer_put_ldrb_reg_reg (ctx->output, regs[0], regs[0]);
  }
  else
  {
    gum_thumb_writer_put_add_reg_reg (ctx->output, regs[0], regs[1]);
    gum_thumb_writer_put_ldrh_reg_reg (ctx->output, regs[0], regs[0]);
  }

  gum_thumb_writer_put_add_reg_reg (ctx->output, regs[0], regs[0]);
  gum_thumb_writer_put_ldr_reg_address (ctx->output, regs[1], ctx->pc | 1);
  gum_thumb_writer_put_add_reg_reg (ctx->output, regs[0], regs[1]);

  if (pushed_size == 0)
  {
    gum_thumb_writer_put_mov_reg_reg (ctx->output, ARM_REG_PC, regs[0]);
  }
  else
  {
    gum_thumb_writer_put_str_reg_reg_offset (ctx->output, regs[0],
        ARM_REG_SP, 2 * sizeof (guint32));
    gum_thumb_writer_put_pop_regs (ctx->output, 3, regs[0], regs[1],
        ARM_REG_PC);
  }

  return TRUE;
}

static void
gum_thumb_relocator_put_original_value (GumCodeGenCtx * ctx,
                                        arm_reg dst_reg,
                                        arm_reg src_reg,
                                        guint32 pushed_size)
{
  if (src_reg == ARM_REG_PC)
  {
    gum_thumb_writer_put_ldr_reg_address (ctx->output, dst_reg, ctx->pc);
  }
  else if (src_reg == ARM_REG_SP)
  {
    gum_thumb_writer_put_add_reg_reg_imm (ctx->output, dst_reg, ARM_REG_SP,
        pushed_size);
  }
  else
  {
    gum_thumb_writer_put_mov_reg_reg (ctx->output, dst_reg, src_reg);
  }
}

static gboolean
gum_thumb_relocator_rewrite_it_child (GumThumbRelocator * self,
                                      GumCodeGenCtx * ctx)
{
  guint16 insn, rd, rn, rm, imm, first, second;

  if (ctx->insn->size != 2)
    return FALSE;

  memcpy (&insn, ctx->insn->bytes, sizeof (insn));
  insn = GUINT16_FROM_LE (insn);

  rd = insn & 7;
  rn = (insn >> 3) & 7;
  rm = rn;

  switch (insn >> 11)
  {
    case 0x00:
    case 0x01:
    case 0x02:
      imm = (insn >> 6) & 0x1f;
      first = 0xea4f;
      second = ((imm >> 2) << 12) | (rd << 8) | ((imm & 3) << 6) |
          ((insn >> 11) << 4) | rm;
      break;
    case 0x03:
    {
      const guint16 add_sub_ops[] = { 0xeb00, 0xeba0, 0xf100, 0xf1a0 };

      first = add_sub_ops[(insn >> 9) & 3] | rn;
      second = (rd << 8) | ((insn >> 6) & 7);
      break;
    }
    case 0x04:
      rd = (insn >> 8) & 7;
      first = 0xf04f;
      second = (rd << 8) | (insn & 0xff);
      break;
    case 0x06:
    case 0x07:
      rd = (insn >> 8) & 7;
      first = (((insn >> 11) == 0x06) ? 0xf100 : 0xf1a0) | rd;
      second = (rd << 8) | (insn & 0xff);
      break;
    case 0x08:
      if ((insn & 0x0400) != 0)
        return FALSE;

      switch ((insn >> 6) & 0xf)
      {
        case 0x0:
          first = 0xea00 | rd;
          second = (rd << 8) | rm;
          break;
        case 0x1:
          first = 0xea80 | rd;
          second = (rd << 8) | rm;
          break;
        case 0x2:
          first = 0xfa00 | rd;
          second = 0xf000 | (rd << 8) | rm;
          break;
        case 0x3:
          first = 0xfa20 | rd;
          second = 0xf000 | (rd << 8) | rm;
          break;
        case 0x4:
          first = 0xfa40 | rd;
          second = 0xf000 | (rd << 8) | rm;
          break;
        case 0x5:
          first = 0xeb40 | rd;
          second = (rd << 8) | rm;
          break;
        case 0x6:
          first = 0xeb60 | rd;
          second = (rd << 8) | rm;
          break;
        case 0x7:
          first = 0xfa60 | rd;
          second = 0xf000 | (rd << 8) | rm;
          break;
        case 0x9:
          first = 0xf1c0 | rn;
          second = rd << 8;
          break;
        case 0xc:
          first = 0xea40 | rd;
          second = (rd << 8) | rm;
          break;
        case 0xd:
          first = 0xfb00 | rn;
          second = 0xf000 | (rd << 8) | rd;
          break;
        case 0xe:
          first = 0xea20 | rd;
          second = (rd << 8) | rm;
          break;
        case 0xf:
          first = 0xea6f;
          second = (rd << 8) | rm;
          break;
        default:
          return FALSE;
      }
      break;
    default:
      return FALSE;
  }

  gum_thumb_writer_put_instruction_wide (ctx->output, first, second);

  return TRUE;
}

static gboolean
gum_thumb_relocator_rewrite_it_block_start (GumThumbRelocator * self,
                                            GumCodeGenCtx * ctx)
{
  GumITBlock * block = &self->it_block;
  const cs_insn * insn = ctx->insn;
  arm_cc cc = insn->detail->arm.cc;
  guint16 it_insn;

  memcpy (&it_insn, ctx->insn->bytes, sizeof (guint16));
  it_insn = GUINT16_FROM_LE (it_insn);

  gum_thumb_relocator_parse_it_block (self, block, it_insn);

  block->active = TRUE;
  block->cc = cc;
  block->then_label = self->output->code + 1;
  block->end_label = NULL;
  block->skip_label = NULL;

  if (block->tests_each_child || block->cc == ARM_CC_AL)
    return TRUE;

  switch (self->it_branch_type)
  {
    case GUM_IT_BRANCH_SHORT:
      gum_thumb_writer_put_b_cond_label (self->output, cc, block->then_label);
      break;
    case GUM_IT_BRANCH_LONG:
      gum_thumb_writer_put_b_cond_label_wide (self->output, cc,
          block->then_label);
      break;
    default:
      g_assert_not_reached ();
  }

  return TRUE;
}

static void
gum_thumb_relocator_rewrite_it_block_else (GumThumbRelocator * self,
                                           GumITBlock * block)
{
  block->end_label = self->output->code + 1;

  if (block->cc == ARM_CC_AL)
    return;

  switch (self->it_branch_type)
  {
    case GUM_IT_BRANCH_SHORT:
      gum_thumb_writer_put_b_label (self->output, block->end_label);
      break;
    case GUM_IT_BRANCH_LONG:
      gum_thumb_writer_put_b_label_wide (self->output, block->end_label);
      break;
    default:
      g_assert_not_reached ();
  }

  gum_commit_it_branch (self->output, &block->then_label);
}

static void
gum_thumb_relocator_rewrite_it_block_end (GumThumbRelocator * self,
                                          GumITBlock * block)
{
  if (block->cc == ARM_CC_AL)
    return;

  gum_commit_it_branch (self->output, &block->then_label);

  gum_commit_it_branch (self->output, &block->end_label);
}

static void
gum_thumb_relocator_put_it_child_test (GumThumbRelocator * self,
                                       GumITBlock * block)
{
  arm_cc cc, inverted_cc;

  cc = block->insns[block->offset]->detail->arm.cc;
  if (cc == ARM_CC_AL)
    return;

  inverted_cc = (((cc - 1) ^ 1) + 1);
  block->skip_label = self->output->code + 1;

  switch (self->it_branch_type)
  {
    case GUM_IT_BRANCH_SHORT:
      gum_thumb_writer_put_b_cond_label (self->output, inverted_cc,
          block->skip_label);
      break;
    case GUM_IT_BRANCH_LONG:
      gum_thumb_writer_put_b_cond_label_wide (self->output, inverted_cc,
          block->skip_label);
      break;
    default:
      g_assert_not_reached ();
  }
}

static void
gum_thumb_relocator_parse_it_block (GumThumbRelocator * self,
                                    GumITBlock * block,
                                    guint16 it_insn)
{
  guint8 then_bit, then_insn_count, i;
  const cs_insn * children[4];
  const cs_insn * then_insn[4];

  block->offset = 0;
  block->size = gum_parse_it_instruction_block_size (it_insn);
  block->else_region_size = 0;
  block->tests_each_child = FALSE;

  for (i = 0; i != block->size; i++)
  {
    children[i] = gum_thumb_relocator_peek_next_write_insn (self);
    g_assert (children[i] != NULL);
    gum_thumb_relocator_increment_outpos (self);

    if (i != block->size - 1 && gum_thumb_relocator_writes_flags (children[i]))
      block->tests_each_child = TRUE;
  }

  if (block->tests_each_child)
  {
    for (i = 0; i != block->size; i++)
      block->insns[i] = children[i];
    return;
  }

  then_bit = (it_insn >> 4) & 1;
  then_insn_count = 0;

  for (i = 0; i != block->size; i++)
  {
    guint8 cond_bit = (it_insn >> (4 - i)) & 1;

    if (cond_bit != then_bit)
      block->insns[block->else_region_size++] = children[i];
    else
      then_insn[then_insn_count++] = children[i];
  }

  for (i = block->else_region_size; i != block->size; i++)
    block->insns[i] = then_insn[i - block->else_region_size];
}

static gboolean
gum_thumb_relocator_writes_flags (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;

  if (arm->update_flags)
    return TRUE;

  switch (insn->id)
  {
    case ARM_INS_CMP:
    case ARM_INS_CMN:
    case ARM_INS_TST:
    case ARM_INS_TEQ:
    case ARM_INS_MSR:
      return TRUE;
    case ARM_INS_VMRS:
      return arm->operands[0].reg == ARM_REG_APSR_NZCV;
    default:
      return FALSE;
  }
}

static void
gum_commit_it_branch (GumThumbWriter * writer,
                      gpointer * id)
{
  if (*id == NULL)
    return;

  gum_thumb_writer_put_label (writer, *id);
  gum_thumb_writer_commit_label (writer, *id);
  *id = NULL;
}

static guint8
gum_parse_it_instruction_block_size (guint16 insn)
{
  if ((insn & 0x1) != 0)
    return 4;

  if ((insn & 0x2) != 0)
    return 3;

  if ((insn & 0x4) != 0)
    return 2;

  return 1;
}

