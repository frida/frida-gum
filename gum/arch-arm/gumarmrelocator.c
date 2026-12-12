/*
 * Copyright (C) 2010-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumarmrelocator.h"

#include "gumarmreg.h"
#include "gummemory.h"

#define GUM_MAX_INPUT_INSN_COUNT (100)

typedef struct _GumCodeGenCtx GumCodeGenCtx;

struct _GumCodeGenCtx
{
  const cs_insn * insn;
  cs_arm * detail;
  GumAddress pc;

  GumArmWriter * output;
};

static gboolean gum_arm_branch_is_unconditional (const cs_insn * insn);
static gboolean gum_arm_insn_is_conditional_and_pc_relative (
    const cs_insn * insn);
static gboolean gum_arm_insn_reads_pc (const cs_insn * insn);
static gboolean gum_reg_dest_is_pc (const cs_insn * insn);
static gboolean gum_reg_list_contains_pc (const cs_insn * insn,
    guint8 start_index);

static gboolean gum_arm_relocator_borrow_scratch_regs (GumArmRelocator * self,
    GumCodeGenCtx * ctx, arm_reg * regs, guint n_regs);
static gboolean gum_arm_insn_references_reg (GumArmRelocator * self,
    const cs_insn * insn, arm_reg reg);
static void gum_arm_relocator_put_scratch_into_dst (GumCodeGenCtx * ctx,
    arm_reg scratch_reg);
static void gum_arm_relocator_put_add_original_pc (GumArmRelocator * self,
    GumCodeGenCtx * ctx, arm_reg target, guint16 busy_regs);
static void gum_arm_relocator_put_sub_original_pc (GumArmRelocator * self,
    GumCodeGenCtx * ctx, arm_reg target);
static gboolean gum_arm_relocator_put_original_pc_into_scratch (
    GumArmRelocator * self, GumCodeGenCtx * ctx, guint16 busy_regs,
    arm_reg * pc_reg);
static gconstpointer gum_arm_relocator_put_skip_unless_condition (
    GumArmRelocator * self, GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_rewrite_ldr (GumArmRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_rewrite_vldr (GumArmRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_rewrite_str (GumArmRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_rewrite_stm (GumArmRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_borrow_stored_scratch_reg (
    GumArmRelocator * self, arm_reg base_reg, arm_reg * reg);
static gboolean gum_arm_relocator_rewrite_mov (GumArmRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_rewrite_add (GumArmRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_rewrite_sub (GumArmRelocator * self,
    GumCodeGenCtx * ctx);
static void gum_arm_relocator_put_original_value (GumCodeGenCtx * ctx,
    arm_reg dst_reg, arm_reg src_reg, arm_shifter shift, guint16 shift_value,
    guint32 pushed_size);
static gboolean gum_arm_relocator_rewrite_b (GumArmRelocator * self,
    cs_mode target_mode, GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_rewrite_bl (GumArmRelocator * self,
    cs_mode target_mode, GumCodeGenCtx * ctx);
static gboolean gum_arm_relocator_rewrite_by_substitution (
    GumArmRelocator * self, GumCodeGenCtx * ctx);
static gboolean gum_arm_insn_can_be_substituted (const cs_insn * insn);
static arm_reg gum_arm_relocator_pick_destination (GumArmRelocator * self,
    GumCodeGenCtx * ctx);
static gboolean gum_arm_insn_writes_pc (const cs_insn * insn);
static gboolean gum_arm_relocator_put_substitute_on_stack (
    GumArmRelocator * self, GumCodeGenCtx * ctx);
static gboolean gum_arm_insn_compute_gap_below_sp (const cs_insn * insn,
    guint32 * gap_size);
static gboolean gum_arm_insn_writes_sp (const cs_insn * insn);
static arm_reg gum_arm_relocator_pick_unreferenced (GumArmRelocator * self,
    const cs_insn * insn, arm_reg taken_reg);
static gboolean gum_arm_relocator_substitute (GumArmRelocator * self,
    const cs_insn * insn, arm_reg pc_reg, arm_reg sp_reg, guint32 * word);
static gboolean gum_arm_relocator_decodes_as_substitute (
    GumArmRelocator * self, guint32 candidate, const cs_insn * original,
    arm_reg pc_reg, arm_reg sp_reg, cs_insn * decoded);
static gboolean gum_arm_reg_is_substitute (arm_reg original,
    arm_reg candidate, arm_reg pc_reg, arm_reg sp_reg);
static gboolean gum_arm_insn_references_any (const cs_insn * insn,
    arm_reg reg);
static guint32 gum_arm_insn_read_word (const cs_insn * insn);

GumArmRelocator *
gum_arm_relocator_new (gconstpointer input_code,
                       GumArmWriter * output)
{
  GumArmRelocator * relocator;

  relocator = g_slice_new (GumArmRelocator);

  gum_arm_relocator_init (relocator, input_code, output);

  return relocator;
}

GumArmRelocator *
gum_arm_relocator_ref (GumArmRelocator * relocator)
{
  g_atomic_int_inc (&relocator->ref_count);

  return relocator;
}

void
gum_arm_relocator_unref (GumArmRelocator * relocator)
{
  if (g_atomic_int_dec_and_test (&relocator->ref_count))
  {
    gum_arm_relocator_clear (relocator);

    g_slice_free (GumArmRelocator, relocator);
  }
}

void
gum_arm_relocator_init (GumArmRelocator * relocator,
                        gconstpointer input_code,
                        GumArmWriter * output)
{
  relocator->ref_count = 1;

  cs_arch_register_arm ();
  cs_open (CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_V8, &relocator->capstone);
  cs_option (relocator->capstone, CS_OPT_DETAIL, CS_OPT_ON);
  relocator->input_insns = g_new0 (cs_insn *, GUM_MAX_INPUT_INSN_COUNT);

  relocator->output = NULL;
  relocator->n_scratch_regs = 0;

  gum_arm_relocator_reset (relocator, input_code, output);
}

void
gum_arm_relocator_clear (GumArmRelocator * relocator)
{
  guint i;

  gum_arm_relocator_reset (relocator, NULL, NULL);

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
gum_arm_relocator_reset (GumArmRelocator * relocator,
                         gconstpointer input_code,
                         GumArmWriter * output)
{
  relocator->input_start = input_code;
  relocator->input_cur = input_code;
  relocator->input_pc = GUM_ADDRESS (input_code);

  if (output != NULL)
    gum_arm_writer_ref (output);
  if (relocator->output != NULL)
    gum_arm_writer_unref (relocator->output);
  relocator->output = output;

  relocator->inpos = 0;
  relocator->outpos = 0;

  relocator->eob = FALSE;
  relocator->eoi = FALSE;
  relocator->clobbered_regs = 0;
}

void
gum_arm_relocator_set_scratch_regs (GumArmRelocator * self,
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
gum_arm_relocator_get_clobbered_regs (GumArmRelocator * self)
{
  return self->clobbered_regs;
}

static guint
gum_arm_relocator_inpos (GumArmRelocator * self)
{
  return self->inpos % GUM_MAX_INPUT_INSN_COUNT;
}

static guint
gum_arm_relocator_outpos (GumArmRelocator * self)
{
  return self->outpos % GUM_MAX_INPUT_INSN_COUNT;
}

static void
gum_arm_relocator_increment_inpos (GumArmRelocator * self)
{
  self->inpos++;
  g_assert (self->inpos > self->outpos);
}

static void
gum_arm_relocator_increment_outpos (GumArmRelocator * self)
{
  self->outpos++;
  g_assert (self->outpos <= self->inpos);
}

guint
gum_arm_relocator_read_one (GumArmRelocator * self,
                            const cs_insn ** instruction)
{
  cs_insn ** insn_ptr, * insn;
  const uint8_t * code;
  size_t size;
  uint64_t address;

  if (self->eoi)
    return 0;

  insn_ptr = &self->input_insns[gum_arm_relocator_inpos (self)];

  if (*insn_ptr == NULL)
    *insn_ptr = cs_malloc (self->capstone);

  code = self->input_cur;
  size = 4;
  address = self->input_pc;
  insn = *insn_ptr;

  if (!cs_disasm_iter (self->capstone, &code, &size, &address, insn))
    return 0;

  switch (insn->id)
  {
    case ARM_INS_B:
    case ARM_INS_BX:
      self->eob = TRUE;
      self->eoi = gum_arm_branch_is_unconditional (insn);
      break;
    case ARM_INS_BL:
    case ARM_INS_BLX:
      self->eob = TRUE;
      self->eoi = FALSE;
      break;
    case ARM_INS_LDR:
    case ARM_INS_AND:
    case ARM_INS_EOR:
    case ARM_INS_SUB:
    case ARM_INS_RSB:
    case ARM_INS_ADD:
    case ARM_INS_ADC:
    case ARM_INS_SBC:
    case ARM_INS_RSC:
    case ARM_INS_ORR:
    case ARM_INS_MOV:
    case ARM_INS_BIC:
    case ARM_INS_MVN:
    case ARM_INS_LSL:
    case ARM_INS_LSR:
    case ARM_INS_ASR:
    case ARM_INS_ROR:
    case ARM_INS_RRX:
      self->eob = self->eoi = gum_reg_dest_is_pc (insn);
      break;
    case ARM_INS_POP:
      self->eob = self->eoi = gum_reg_list_contains_pc (insn, 0);
      break;
    case ARM_INS_LDM:
    case ARM_INS_LDMIB:
    case ARM_INS_LDMDA:
    case ARM_INS_LDMDB:
      self->eob = self->eoi = gum_reg_list_contains_pc (insn, 1);
      break;
    default:
      self->eob = FALSE;
      break;
  }

  gum_arm_relocator_increment_inpos (self);

  if (instruction != NULL)
    *instruction = insn;

  self->input_cur = code;
  self->input_pc = address;

  return self->input_cur - self->input_start;
}

cs_insn *
gum_arm_relocator_peek_next_write_insn (GumArmRelocator * self)
{
  if (self->outpos == self->inpos)
    return NULL;

  return self->input_insns[gum_arm_relocator_outpos (self)];
}

gpointer
gum_arm_relocator_peek_next_write_source (GumArmRelocator * self)
{
  cs_insn * next;

  next = gum_arm_relocator_peek_next_write_insn (self);
  if (next == NULL)
    return NULL;

  return GSIZE_TO_POINTER (next->address);
}

void
gum_arm_relocator_skip_one (GumArmRelocator * self)
{
  gum_arm_relocator_increment_outpos (self);
}

gboolean
gum_arm_relocator_write_one (GumArmRelocator * self)
{
  const cs_insn * insn;
  GumCodeGenCtx ctx;
  gconstpointer not_taken = NULL;
  gboolean rewritten;

  if ((insn = gum_arm_relocator_peek_next_write_insn (self)) == NULL)
    return FALSE;
  gum_arm_relocator_increment_outpos (self);
  ctx.insn = insn;
  ctx.detail = &ctx.insn->detail->arm;
  ctx.pc = insn->address + 8;
  ctx.output = self->output;

  if (gum_arm_insn_is_conditional_and_pc_relative (insn))
    not_taken = gum_arm_relocator_put_skip_unless_condition (self, &ctx);

  switch (insn->id)
  {
    case ARM_INS_LDR:
    case ARM_INS_LDRH:
      rewritten = gum_arm_relocator_rewrite_ldr (self, &ctx);
      break;
    case ARM_INS_VLDR:
      rewritten = gum_arm_relocator_rewrite_vldr (self, &ctx);
      break;
    case ARM_INS_STR:
      rewritten = gum_arm_relocator_rewrite_str (self, &ctx);
      break;
    case ARM_INS_PUSH:
    case ARM_INS_STM:
    case ARM_INS_STMDA:
    case ARM_INS_STMDB:
    case ARM_INS_STMIB:
      rewritten = gum_arm_relocator_rewrite_stm (self, &ctx);
      break;
    case ARM_INS_MOV:
      rewritten = gum_arm_relocator_rewrite_mov (self, &ctx);
      break;
    case ARM_INS_ADD:
      rewritten = gum_arm_relocator_rewrite_add (self, &ctx);
      break;
    case ARM_INS_SUB:
      rewritten = gum_arm_relocator_rewrite_sub (self, &ctx);
      break;
    case ARM_INS_B:
      rewritten = gum_arm_relocator_rewrite_b (self, CS_MODE_ARM, &ctx);
      break;
    case ARM_INS_BX:
      rewritten = gum_arm_relocator_rewrite_b (self, CS_MODE_THUMB, &ctx);
      break;
    case ARM_INS_BL:
      rewritten = gum_arm_relocator_rewrite_bl (self, CS_MODE_ARM, &ctx);
      break;
    case ARM_INS_BLX:
      rewritten = gum_arm_relocator_rewrite_bl (self, CS_MODE_THUMB, &ctx);
      break;
    default:
      rewritten = FALSE;
      break;
  }

  if (!rewritten && gum_arm_insn_reads_pc (insn))
    rewritten = gum_arm_relocator_rewrite_by_substitution (self, &ctx);

  if (!rewritten)
    gum_arm_writer_put_bytes (ctx.output, insn->bytes, insn->size);

  if (not_taken != NULL)
    gum_arm_writer_put_label (ctx.output, not_taken);

  return TRUE;
}

void
gum_arm_relocator_write_all (GumArmRelocator * self)
{
  G_GNUC_UNUSED guint count = 0;

  while (gum_arm_relocator_write_one (self))
    count++;

  g_assert (count > 0);
}

gboolean
gum_arm_relocator_eob (GumArmRelocator * self)
{
  return self->eob;
}

gboolean
gum_arm_relocator_eoi (GumArmRelocator * self)
{
  return self->eoi;
}

gboolean
gum_arm_relocator_can_relocate (gpointer address,
                                guint min_bytes,
                                guint * maximum)
{
  guint n = 0;
  guint8 * buf;
  GumArmWriter cw;
  GumArmRelocator rl;
  guint reloc_bytes;

  buf = g_alloca (3 * min_bytes);
  gum_arm_writer_init (&cw, buf);
  cw.cpu_features = gum_query_cpu_features ();

  gum_arm_relocator_init (&rl, address, &cw);

  do
  {
    reloc_bytes = gum_arm_relocator_read_one (&rl, NULL);
    if (reloc_bytes == 0)
      break;

    n = reloc_bytes;
  }
  while (reloc_bytes < min_bytes);

  gum_arm_relocator_clear (&rl);

  gum_arm_writer_clear (&cw);

  if (maximum != NULL)
    *maximum = n;

  return n >= min_bytes;
}

guint
gum_arm_relocator_relocate (gpointer from,
                            guint min_bytes,
                            gpointer to)
{
  GumArmWriter cw;
  GumArmRelocator rl;
  guint reloc_bytes;

  gum_arm_writer_init (&cw, to);
  cw.cpu_features = gum_query_cpu_features ();

  gum_arm_relocator_init (&rl, from, &cw);

  do
  {
    reloc_bytes = gum_arm_relocator_read_one (&rl, NULL);
    g_assert (reloc_bytes != 0);
  }
  while (reloc_bytes < min_bytes);

  gum_arm_relocator_write_all (&rl);

  gum_arm_relocator_clear (&rl);
  gum_arm_writer_clear (&cw);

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
gum_arm_insn_is_conditional_and_pc_relative (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 first_source, i;

  switch (insn->id)
  {
    case ARM_INS_B:
    case ARM_INS_BL:
      return !gum_arm_branch_is_unconditional (insn);
    case ARM_INS_LDR:
    case ARM_INS_LDRH:
    case ARM_INS_VLDR:
    case ARM_INS_STR:
    case ARM_INS_PUSH:
    case ARM_INS_STM:
    case ARM_INS_STMDA:
    case ARM_INS_STMDB:
    case ARM_INS_STMIB:
    case ARM_INS_MOV:
    case ARM_INS_ADD:
    case ARM_INS_SUB:
    case ARM_INS_BX:
      break;
    default:
      return arm->cc != ARM_CC_INVALID && arm->cc != ARM_CC_AL &&
          gum_arm_insn_reads_pc (insn);
  }

  if (arm->cc == ARM_CC_INVALID || arm->cc == ARM_CC_AL)
    return FALSE;

  first_source = (insn->id == ARM_INS_PUSH || insn->id == ARM_INS_BX) ? 0 : 1;

  for (i = first_source; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC)
      return TRUE;

    if (op->type == ARM_OP_MEM &&
        (op->mem.base == ARM_REG_PC || op->mem.index == ARM_REG_PC))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_arm_insn_reads_pc (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  switch (insn->id)
  {
    case ARM_INS_B:
    case ARM_INS_BL:
    case ARM_INS_BLX:
      return FALSE;
    default:
      break;
  }

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC &&
        (op->access & CS_AC_READ) != 0)
    {
      return TRUE;
    }

    if (op->type == ARM_OP_MEM &&
        (op->mem.base == ARM_REG_PC || op->mem.index == ARM_REG_PC))
    {
      return TRUE;
    }
  }

  return FALSE;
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

static gboolean
gum_arm_relocator_borrow_scratch_regs (GumArmRelocator * self,
                                       GumCodeGenCtx * ctx,
                                       arm_reg * regs,
                                       guint n_regs)
{
  guint n_found = 0;
  guint i;

  for (i = 0; i != self->n_scratch_regs && n_found != n_regs; i++)
  {
    arm_reg reg = self->scratch_regs[i];

    if (!gum_arm_insn_references_reg (self, ctx->insn, reg))
      regs[n_found++] = reg;
  }

  if (n_found != n_regs)
    return FALSE;

  for (i = 0; i != n_regs; i++)
    self->clobbered_regs |= 1 << (regs[i] - ARM_REG_R0);

  return TRUE;
}

static gboolean
gum_arm_insn_references_reg (GumArmRelocator * self,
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

static void
gum_arm_relocator_put_scratch_into_dst (GumCodeGenCtx * ctx,
                                        arm_reg scratch_reg)
{
  arm_reg dst_reg = ctx->detail->operands[0].reg;

  if (dst_reg == ARM_REG_PC && ctx->insn->id == ARM_INS_LDR)
    gum_arm_writer_put_bx_reg (ctx->output, scratch_reg);
  else
    gum_arm_writer_put_mov_reg_reg (ctx->output, dst_reg, scratch_reg);
}

static void
gum_arm_relocator_put_add_original_pc (GumArmRelocator * self,
                                       GumCodeGenCtx * ctx,
                                       arm_reg target,
                                       guint16 busy_regs)
{
  arm_reg pc_reg;

  if (gum_arm_relocator_put_original_pc_into_scratch (self, ctx,
      busy_regs | (1 << (target - ARM_REG_R0)), &pc_reg))
  {
    gum_arm_writer_put_add_reg_reg_reg (ctx->output, target, target, pc_reg);
  }
  else
  {
    gum_arm_writer_put_add_reg_u32 (ctx->output, target, ctx->pc);
  }
}

static void
gum_arm_relocator_put_sub_original_pc (GumArmRelocator * self,
                                       GumCodeGenCtx * ctx,
                                       arm_reg target)
{
  arm_reg pc_reg;

  if (gum_arm_relocator_put_original_pc_into_scratch (self, ctx,
      1 << (target - ARM_REG_R0), &pc_reg))
  {
    gum_arm_writer_put_sub_reg_reg_reg (ctx->output, target, target, pc_reg);
  }
  else
  {
    gum_arm_writer_put_sub_reg_u32 (ctx->output, target, ctx->pc);
  }
}

static gboolean
gum_arm_relocator_put_original_pc_into_scratch (GumArmRelocator * self,
                                                GumCodeGenCtx * ctx,
                                                guint16 busy_regs,
                                                arm_reg * pc_reg)
{
  guint i;

  for (i = 0; i != self->n_scratch_regs; i++)
  {
    arm_reg reg = self->scratch_regs[i];
    guint16 bit = 1 << (reg - ARM_REG_R0);

    if (((busy_regs | self->clobbered_regs) & bit) != 0 ||
        gum_arm_insn_references_reg (self, ctx->insn, reg))
    {
      continue;
    }

    self->clobbered_regs |= bit;
    gum_arm_writer_put_ldr_reg_address (ctx->output, reg, ctx->pc);
    *pc_reg = reg;

    return TRUE;
  }

  return FALSE;
}

static gconstpointer
gum_arm_relocator_put_skip_unless_condition (GumArmRelocator * self,
                                             GumCodeGenCtx * ctx)
{
  gsize unique_id = GPOINTER_TO_SIZE (ctx->output->code) << 1;
  gconstpointer taken = GSIZE_TO_POINTER (unique_id | 1);
  gconstpointer not_taken = GSIZE_TO_POINTER (unique_id | 0);

  gum_arm_writer_put_b_cond_label (ctx->output, ctx->detail->cc, taken);
  gum_arm_writer_put_b_label (ctx->output, not_taken);
  gum_arm_writer_put_label (ctx->output, taken);

  return not_taken;
}

static gboolean
gum_arm_relocator_rewrite_ldr (GumArmRelocator * self,
                               GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];
  arm_reg target;
  guint32 pushed_size;

  if (src->type != ARM_OP_MEM || src->mem.base != ARM_REG_PC)
    return FALSE;

  if (ctx->detail->writeback)
  {
    /* FIXME: LDR with writeback not yet supported. */
    g_assert_not_reached ();
    return FALSE;
  }

  if (dst->reg != ARM_REG_PC && dst->reg != ARM_REG_SP)
  {
    target = dst->reg;
    pushed_size = 0;
  }
  else if (gum_arm_relocator_borrow_scratch_regs (self, ctx, &target, 1))
  {
    pushed_size = 0;
  }
  else
  {
    /*
     * When choosing a scratch register, we favor Rm since it is often this
     * value we wish to use to start our calculation and this avoids a register
     * move.
     *
     * If however Rm is an immediate, we choose an arbitrary register.
     */
    target = (src->mem.index != ARM_REG_INVALID &&
        src->mem.index != ARM_REG_SP) ? src->mem.index : ARM_REG_R0;

    gum_arm_writer_put_push_regs (ctx->output, 2, target, ARM_REG_PC);
    pushed_size = 2 * sizeof (guint32);
  }

  /* Handle 'LDR Rt, [Rn, #x]' or 'LDR Rt, [Rn, #-x]' */
  if (src->mem.index == ARM_REG_INVALID)
  {
    gum_arm_writer_put_ldr_reg_address (ctx->output, target,
        ctx->pc + src->mem.disp);
  }
  else
  {
    /* Handle 'LDR Rt, [Rn, Rm, lsl #x]' */
    gum_arm_relocator_put_original_value (ctx, target, src->mem.index,
        src->shift.type, src->shift.value, pushed_size);
    if (src->subtracted)
      gum_arm_writer_put_rsb_reg_reg_imm (ctx->output, target, target, 0);

    gum_arm_relocator_put_add_original_pc (self, ctx, target, 0);
  }

  if (ctx->insn->id == ARM_INS_LDRH)
    gum_arm_writer_put_ldrh_reg_reg_offset (ctx->output, target, target, 0);
  else
    gum_arm_writer_put_ldr_reg_reg_offset (ctx->output, target, target, 0);

  if (target != dst->reg && pushed_size == 0)
  {
    gum_arm_relocator_put_scratch_into_dst (ctx, target);
  }
  else if (dst->reg == ARM_REG_PC)
  {
    gum_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    gum_arm_writer_put_pop_regs (ctx->output, 2, target, ARM_REG_PC);
  }
  else if (dst->reg == ARM_REG_SP)
  {
    gum_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    gum_arm_writer_put_pop_regs (ctx->output, 1, target);
    gum_arm_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP, ARM_REG_SP,
        0);
  }

  return TRUE;
}

static gboolean
gum_arm_relocator_rewrite_vldr (GumArmRelocator * self,
                                GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];
  arm_reg address_reg;

  if (src->type != ARM_OP_MEM || src->mem.base != ARM_REG_PC)
    return FALSE;

  if (gum_arm_relocator_borrow_scratch_regs (self, ctx, &address_reg, 1))
  {
    gum_arm_writer_put_ldr_reg_address (ctx->output, address_reg,
        ctx->pc + src->mem.disp);
    gum_arm_writer_put_vldr_reg_reg_offset (ctx->output, dst->reg,
        address_reg, 0);
    return TRUE;
  }

  gum_arm_writer_put_push_regs (ctx->output, 1, ARM_REG_R0);
  gum_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_R0,
      ctx->pc + src->mem.disp);
  gum_arm_writer_put_vldr_reg_reg_offset (ctx->output, dst->reg, ARM_REG_R0,
      0);
  gum_arm_writer_put_pop_regs (ctx->output, 1, ARM_REG_R0);

  return TRUE;
}

static gboolean
gum_arm_relocator_rewrite_str (GumArmRelocator * self,
                               GumCodeGenCtx * ctx)
{
  const cs_arm_op * src = &ctx->detail->operands[0];
  const cs_arm_op * dst = &ctx->detail->operands[1];
  arm_reg scratch_regs[2], address_reg, value_reg;
  gboolean value_is_original;
  guint32 pushed_size;

  if (dst->type != ARM_OP_MEM || dst->mem.base != ARM_REG_PC ||
      dst->mem.index == ARM_REG_PC || ctx->detail->writeback)
  {
    return FALSE;
  }

  value_is_original = src->reg != ARM_REG_SP && src->reg != ARM_REG_PC;
  if (gum_arm_relocator_borrow_scratch_regs (self, ctx, scratch_regs,
      value_is_original ? 1 : 2))
  {
    address_reg = scratch_regs[0];
    value_reg = value_is_original ? src->reg : scratch_regs[1];
    pushed_size = 0;
  }
  else if (value_is_original)
  {
    address_reg = ARM_REG_R0;
    while (address_reg == src->reg || address_reg == dst->mem.index)
      address_reg++;
    value_reg = src->reg;

    gum_arm_writer_put_push_regs (ctx->output, 1, address_reg);
    pushed_size = sizeof (guint32);
  }
  else
  {
    address_reg = ARM_REG_R0;
    while (address_reg == src->reg || address_reg == dst->mem.index)
      address_reg++;
    value_reg = address_reg + 1;
    while (value_reg == dst->mem.index)
      value_reg++;

    gum_arm_writer_put_push_regs (ctx->output, 2, address_reg, value_reg);
    pushed_size = 2 * sizeof (guint32);
  }

  if (dst->mem.index == ARM_REG_INVALID)
  {
    gum_arm_writer_put_ldr_reg_address (ctx->output, address_reg,
        ctx->pc + dst->mem.disp);
  }
  else
  {
    gum_arm_relocator_put_original_value (ctx, address_reg, dst->mem.index,
        dst->shift.type, dst->shift.value, pushed_size);
    if (dst->subtracted)
    {
      gum_arm_writer_put_rsb_reg_reg_imm (ctx->output, address_reg,
          address_reg, 0);
    }
    gum_arm_relocator_put_add_original_pc (self, ctx, address_reg,
        1 << (value_reg - ARM_REG_R0));
  }

  if (value_reg != src->reg)
  {
    gum_arm_relocator_put_original_value (ctx, value_reg, src->reg,
        ARM_SFT_INVALID, 0, pushed_size);
  }

  gum_arm_writer_put_str_reg_reg_offset (ctx->output, value_reg, address_reg,
      0);

  if (pushed_size == 0)
    return TRUE;

  if (value_reg != src->reg)
    gum_arm_writer_put_pop_regs (ctx->output, 2, address_reg, value_reg);
  else
    gum_arm_writer_put_pop_regs (ctx->output, 1, address_reg);

  return TRUE;
}

static gboolean
gum_arm_relocator_rewrite_stm (GumArmRelocator * self,
                               GumCodeGenCtx * ctx)
{
  const cs_arm * arm = ctx->detail;
  guint8 first_index;
  gint n;
  arm_reg base_reg, scratch_reg;
  gboolean writeback, stores_below_sp;
  gssize pc_offset, slot_below_sp;
  guint32 insn;

  if (ctx->insn->id == ARM_INS_PUSH)
  {
    base_reg = ARM_REG_SP;
    writeback = TRUE;
    first_index = 0;
  }
  else
  {
    base_reg = arm->operands[0].reg;
    writeback = arm->writeback;
    first_index = 1;
  }

  if (arm->operands[arm->op_count - 1].reg != ARM_REG_PC ||
      base_reg == ARM_REG_PC)
  {
    return FALSE;
  }

  n = arm->op_count - first_index;

  switch (ctx->insn->id)
  {
    case ARM_INS_STM:
      pc_offset = writeback ? -4 : 4 * (n - 1);
      break;
    case ARM_INS_STMIB:
      pc_offset = writeback ? 0 : 4 * n;
      break;
    case ARM_INS_STMDA:
      pc_offset = writeback ? 4 * n : 0;
      break;
    default:
      pc_offset = writeback ? (4 * n) - 4 : -4;
      break;
  }

  memcpy (&insn, ctx->insn->bytes, sizeof (insn));
  gum_arm_writer_put_instruction (ctx->output,
      (GUINT32_FROM_LE (insn) & ~0xf0000000) | 0xe0000000);

  if (gum_arm_relocator_borrow_scratch_regs (self, ctx, &scratch_reg, 1) ||
      gum_arm_relocator_borrow_stored_scratch_reg (self, base_reg,
          &scratch_reg))
  {
    slot_below_sp = (base_reg == ARM_REG_SP && pc_offset < 0) ? -pc_offset : 0;
    if (slot_below_sp != 0)
    {
      gum_arm_writer_put_sub_reg_reg_imm (ctx->output, ARM_REG_SP, ARM_REG_SP,
          slot_below_sp);
    }

    gum_arm_writer_put_ldr_reg_address (ctx->output, scratch_reg, ctx->pc);
    gum_arm_writer_put_str_reg_reg_offset (ctx->output, scratch_reg, base_reg,
        pc_offset + slot_below_sp);

    if (slot_below_sp != 0)
    {
      gum_arm_writer_put_add_reg_reg_imm (ctx->output, ARM_REG_SP, ARM_REG_SP,
          slot_below_sp);
    }

    return TRUE;
  }

  stores_below_sp = base_reg == ARM_REG_SP && !writeback &&
      (ctx->insn->id == ARM_INS_STMDA || ctx->insn->id == ARM_INS_STMDB);
  if (stores_below_sp)
  {
    gum_arm_writer_put_sub_reg_reg_imm (ctx->output, ARM_REG_SP, ARM_REG_SP,
        4 * n);
    pc_offset += 4 * n;
  }

  scratch_reg = (base_reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;

  gum_arm_writer_put_push_regs (ctx->output, 1, scratch_reg);
  if (base_reg == ARM_REG_SP)
    pc_offset += sizeof (guint32);

  gum_arm_writer_put_ldr_reg_address (ctx->output, scratch_reg, ctx->pc);
  gum_arm_writer_put_str_reg_reg_offset (ctx->output, scratch_reg, base_reg,
      pc_offset);

  gum_arm_writer_put_pop_regs (ctx->output, 1, scratch_reg);

  if (stores_below_sp)
  {
    gum_arm_writer_put_add_reg_reg_imm (ctx->output, ARM_REG_SP, ARM_REG_SP,
        4 * n);
  }

  return TRUE;
}

static gboolean
gum_arm_relocator_borrow_stored_scratch_reg (GumArmRelocator * self,
                                             arm_reg base_reg,
                                             arm_reg * reg)
{
  guint i;

  for (i = 0; i != self->n_scratch_regs; i++)
  {
    arm_reg candidate = self->scratch_regs[i];

    if (candidate != base_reg)
    {
      *reg = candidate;
      self->clobbered_regs |= 1 << (candidate - ARM_REG_R0);
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_arm_relocator_rewrite_mov (GumArmRelocator * self,
                               GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];

  if (src->type != ARM_OP_REG || src->reg != ARM_REG_PC ||
      src->shift.type != ARM_SFT_INVALID || ctx->detail->update_flags)
  {
    return FALSE;
  }

  gum_arm_writer_put_ldr_reg_address (ctx->output, dst->reg, ctx->pc);
  return TRUE;
}

static gboolean
gum_arm_relocator_rewrite_add (GumArmRelocator * self,
                               GumCodeGenCtx * ctx)
{
  const cs_arm_op * operands = ctx->detail->operands;
  const cs_arm_op * dst = &operands[0];
  const cs_arm_op * left = &operands[1];
  const cs_arm_op * right = &operands[2];
  arm_reg target, right_reg;
  guint32 pushed_size;

  if (right->type == ARM_OP_REG && right->reg == ARM_REG_PC)
  {
    const cs_arm_op * l = left;
    left = right;
    right = l;
  }

  if (left->reg != ARM_REG_PC || ctx->detail->update_flags)
    return FALSE;

  if (dst->reg != ARM_REG_PC && dst->reg != ARM_REG_SP)
  {
    target = dst->reg;
    pushed_size = 0;
  }
  else if (gum_arm_relocator_borrow_scratch_regs (self, ctx, &target, 1))
  {
    pushed_size = 0;
  }
  else
  {
    /*
     * When choosing a scratch register, we favor Rm since it is often this
     * value we wish to use to start our calculation and this avoids a register
     * move.
     *
     * If however Rm is an immediate, we choose an arbitrary register.
     */
    target = (right->type == ARM_OP_REG && right->reg != ARM_REG_SP &&
        right->reg != ARM_REG_PC) ? right->reg : ARM_REG_R0;

    gum_arm_writer_put_push_regs (ctx->output, 2, target, ARM_REG_PC);
    pushed_size = 2 * sizeof (guint32);
  }

  right_reg = right->reg;
  if (right->type == ARM_OP_REG &&
      (right->reg == ARM_REG_PC ||
       (right->reg == ARM_REG_SP && pushed_size != 0)))
  {
    gum_arm_relocator_put_original_value (ctx, target, right->reg,
        ARM_SFT_INVALID, 0, pushed_size);
    right_reg = target;
  }

  if (right->shift.type == ARM_SFT_INVALID && ctx->detail->op_count < 4)
  {
    /*
     * We have no shift to apply, so we start our calculation with the value of
     * PC since we can store this as a literal in the code stream and reduce the
     * number of instructions we need to generate.
     */
    if (right->type == ARM_OP_IMM)
    {
      /* Handle 'ADD Rd, Rn, #x' */
      gum_arm_writer_put_ldr_reg_address (ctx->output, target, ctx->pc);
      gum_arm_writer_put_add_reg_u32 (ctx->output, target, right->imm);
    }
    else if (right_reg == target)
    {
      /*
       * Handle 'ADD Rd, Rn, Rd'. This is a special case since we cannot load PC
       * from a literal into Rd since in doing so, we lose the value of Rm which
       * we want to add on. This calculation can be simplified to just adding
       * the PC to Rd.
       */
      gum_arm_relocator_put_add_original_pc (self, ctx, target, 0);
    }
    else
    {
      /* Handle 'ADD Rd, Rn, Rm' */
      gum_arm_writer_put_ldr_reg_address (ctx->output, target, ctx->pc);
      gum_arm_writer_put_add_reg_reg_reg (ctx->output, target, target,
          right_reg);
    }
  }
  else
  {
    /*
     * As we have a shift operation to apply, we must start by calculating this
     * value and adding on PC, as we would otherwise need a second scratch
     * register to calculate this. Note that in this case, we don't have to
     * worry if Rd == Rm since although we may be using Rd to hold the
     * intermediate result, we perform all necessary calculations on Rm before
     * we update Rd.
     */

    if (right->type == ARM_OP_IMM)
    {
      /* Handle 'ADD Rd, Rn, #x, lsl #n' */
      gum_arm_writer_put_ldr_reg_u32 (ctx->output, target, right->imm);
    }
    else
    {
      /* Handle 'ADD Rd, Rn, Rm, lsl #n' */
      gum_arm_writer_put_mov_reg_reg (ctx->output, target, right_reg);
    }

    if (ctx->detail->op_count < 4)
    {
      gum_arm_writer_put_mov_reg_reg_shift (ctx->output, target, target,
          right->shift.type, right->shift.value);
    }
    else
    {
      gum_arm_writer_put_mov_reg_reg_shift (ctx->output, target, target,
          ARM_SFT_ROR, operands[3].imm);
    }

    /*
     * Now the shifted second operand has been calculated, we can simply add the
     * PC value.
     */
    gum_arm_relocator_put_add_original_pc (self, ctx, target, 0);
  }

  if (target != dst->reg && pushed_size == 0)
  {
    gum_arm_relocator_put_scratch_into_dst (ctx, target);
  }
  else if (dst->reg == ARM_REG_PC)
  {
    gum_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    gum_arm_writer_put_pop_regs (ctx->output, 2, target, ARM_REG_PC);
  }
  else if (dst->reg == ARM_REG_SP)
  {
    gum_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    gum_arm_writer_put_pop_regs (ctx->output, 1, target);
    gum_arm_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP, ARM_REG_SP,
        0);
  }

  return TRUE;
}

static gboolean
gum_arm_relocator_rewrite_sub (GumArmRelocator * self,
                               GumCodeGenCtx * ctx)
{
  const cs_arm_op * operands = ctx->detail->operands;
  const cs_arm_op * dst = &operands[0];
  const cs_arm_op * left = &operands[1];
  const cs_arm_op * right = &operands[2];
  gboolean pc_is_involved;
  arm_reg target;
  guint32 pushed_size;

  pc_is_involved = (left->type == ARM_OP_REG && left->reg == ARM_REG_PC) ||
      (right->type == ARM_OP_REG && right->reg == ARM_REG_PC);
  if (!pc_is_involved || ctx->detail->update_flags)
    return FALSE;

  if (dst->reg != ARM_REG_PC && dst->reg != ARM_REG_SP)
  {
    target = dst->reg;
    pushed_size = 0;
  }
  else if (gum_arm_relocator_borrow_scratch_regs (self, ctx, &target, 1))
  {
    pushed_size = 0;
  }
  else
  {
    /*
     * When choosing a scratch register, we favor Rm since it is often this
     * value we wish to use to start our calculation and this avoids a register
     * move.
     *
     * If however Rm is an immediate, we choose an arbitrary register.
     */
    target = (right->type == ARM_OP_REG && right->reg != ARM_REG_SP &&
        right->reg != ARM_REG_PC) ? right->reg : ARM_REG_R0;

    gum_arm_writer_put_push_regs (ctx->output, 2, target, ARM_REG_PC);
    pushed_size = 2 * sizeof (guint32);
  }

  if (right->type == ARM_OP_IMM)
  {
    if (right->shift.value == 0)
    {
      /* Handle 'SUB Rd, PC, #x'. */
      gum_arm_writer_put_ldr_reg_address (ctx->output, target, ctx->pc);
      gum_arm_writer_put_sub_reg_u32 (ctx->output, target, right->imm);
    }
    else
    {
      /* Handle 'SUB Rd, PC, #x, lsl #n'. */
      gum_arm_writer_put_ldr_reg_u32 (ctx->output, target, right->imm);
      gum_arm_writer_put_mov_reg_reg_shift (ctx->output, target, target,
          right->shift.type, right->shift.value);
      gum_arm_writer_put_rsb_reg_reg_imm (ctx->output, target, target, 0);
      gum_arm_relocator_put_add_original_pc (self, ctx, target, 0);
    }
  }
  else if (left->reg == right->reg && right->shift.type == ARM_SFT_INVALID)
  {
    /* Handle 'SUB Rd, PC, PC'. */
    gum_arm_writer_put_sub_reg_reg_reg (ctx->output, target, target, target);
  }
  else if (right->reg == ARM_REG_PC)
  {
    /*
     * Whilst technically possible, it seems quite unlikely that anyone would
     * want to perform any shifting operations on the PC itself.
     */
    g_assert (right->shift.type == ARM_SFT_INVALID);

    /* Handle 'SUB Rd, Rn, PC'. */
    gum_arm_relocator_put_original_value (ctx, target, left->reg,
        ARM_SFT_INVALID, 0, pushed_size);
    gum_arm_relocator_put_sub_original_pc (self, ctx, target);
  }
  else
  {
    /* Handle 'SUB Rd, PC, Rm, lsl #n'. */
    gum_arm_relocator_put_original_value (ctx, target, right->reg,
        right->shift.type, right->shift.value, pushed_size);
    gum_arm_writer_put_rsb_reg_reg_imm (ctx->output, target, target, 0);
    gum_arm_relocator_put_add_original_pc (self, ctx, target, 0);
  }

  if (target != dst->reg && pushed_size == 0)
  {
    gum_arm_relocator_put_scratch_into_dst (ctx, target);
  }
  else if (dst->reg == ARM_REG_PC)
  {
    gum_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    gum_arm_writer_put_pop_regs (ctx->output, 2, target, ARM_REG_PC);
  }
  else if (dst->reg == ARM_REG_SP)
  {
    gum_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    gum_arm_writer_put_pop_regs (ctx->output, 1, target);
    gum_arm_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP, ARM_REG_SP,
        0);
  }

  return TRUE;
}

static void
gum_arm_relocator_put_original_value (GumCodeGenCtx * ctx,
                                      arm_reg dst_reg,
                                      arm_reg src_reg,
                                      arm_shifter shift,
                                      guint16 shift_value,
                                      guint32 pushed_size)
{
  if (src_reg == ARM_REG_PC)
  {
    gum_arm_writer_put_ldr_reg_address (ctx->output, dst_reg, ctx->pc);
    src_reg = dst_reg;
  }
  else if (src_reg == ARM_REG_SP)
  {
    gum_arm_writer_put_add_reg_reg_imm (ctx->output, dst_reg, ARM_REG_SP,
        pushed_size);
    src_reg = dst_reg;
  }

  gum_arm_writer_put_mov_reg_reg_shift (ctx->output, dst_reg, src_reg, shift,
      shift_value);
}

static gboolean
gum_arm_relocator_rewrite_b (GumArmRelocator * self,
                             cs_mode target_mode,
                             GumCodeGenCtx * ctx)
{
  const cs_arm_op * target = &ctx->detail->operands[0];

  if (target->type == ARM_OP_REG && target->reg == ARM_REG_PC)
  {
    gum_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_PC, ctx->pc);
    return TRUE;
  }

  if (target->type != ARM_OP_IMM)
    return FALSE;

  gum_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_PC,
      (target_mode == CS_MODE_THUMB) ? target->imm | 1 : target->imm);
  return TRUE;
}

static gboolean
gum_arm_relocator_rewrite_bl (GumArmRelocator * self,
                              cs_mode target_mode,
                              GumCodeGenCtx * ctx)
{
  const cs_arm_op * target = &ctx->detail->operands[0];

  if (target->type != ARM_OP_IMM)
    return FALSE;

  gum_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_LR,
      ctx->output->pc + (2 * 4));
  gum_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_PC,
      (target_mode == CS_MODE_THUMB) ? target->imm | 1 : target->imm);
  return TRUE;
}

static gboolean
gum_arm_relocator_rewrite_by_substitution (GumArmRelocator * self,
                                           GumCodeGenCtx * ctx)
{
  arm_reg pc_reg;
  guint32 word;

  switch (ctx->insn->id)
  {
    case ARM_INS_PLD:
    case ARM_INS_PLDW:
    case ARM_INS_PLI:
      return TRUE;
    default:
      break;
  }

  if (!gum_arm_insn_can_be_substituted (ctx->insn))
    return FALSE;

  pc_reg = gum_arm_relocator_pick_destination (self, ctx);
  if (pc_reg == ARM_REG_INVALID &&
      !gum_arm_relocator_borrow_scratch_regs (self, ctx, &pc_reg, 1))
  {
    return gum_arm_relocator_put_substitute_on_stack (self, ctx);
  }

  if (!gum_arm_relocator_substitute (self, ctx->insn, pc_reg,
      ARM_REG_INVALID, &word))
  {
    return FALSE;
  }

  gum_arm_writer_put_ldr_reg_address (ctx->output, pc_reg, ctx->pc);
  gum_arm_writer_put_instruction (ctx->output, word);
  if (gum_arm_insn_writes_pc (ctx->insn))
    gum_arm_writer_put_mov_reg_reg (ctx->output, ARM_REG_PC, pc_reg);

  return TRUE;
}

static gboolean
gum_arm_insn_can_be_substituted (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint32 word;
  gboolean is_data_processing;
  guint8 i;

  word = gum_arm_insn_read_word (insn);
  if ((word >> 28) == 0xf)
    return FALSE;

  is_data_processing = ((word >> 26) & 3) == 0 && (word & 0x90) != 0x90;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->shift.type >= ARM_SFT_ASR_REG)
      return FALSE;

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC &&
        (op->access & CS_AC_WRITE) != 0 &&
        (!is_data_processing || arm->update_flags))
    {
      return FALSE;
    }

    if (op->type == ARM_OP_MEM &&
        (op->mem.index == ARM_REG_PC ||
         (arm->writeback && op->mem.base == ARM_REG_PC)))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static arm_reg
gum_arm_relocator_pick_destination (GumArmRelocator * self,
                                    GumCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  if (dst->type != ARM_OP_REG || dst->access != CS_AC_WRITE ||
      dst->reg == ARM_REG_PC || dst->reg == ARM_REG_SP)
  {
    return ARM_REG_INVALID;
  }

  cs_regs_access (self->capstone, ctx->insn, regs_read, &num_regs_read,
      regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (regs_read[i] == dst->reg)
      return ARM_REG_INVALID;
  }

  return dst->reg;
}

static gboolean
gum_arm_insn_writes_pc (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC &&
        (op->access & CS_AC_WRITE) != 0)
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_arm_relocator_put_substitute_on_stack (GumArmRelocator * self,
                                           GumCodeGenCtx * ctx)
{
  arm_reg pc_reg, sp_reg, exit_reg;
  guint32 word, gap_size, slot_size, pushed_size;
  gboolean uses_sp_reg;

  if (!gum_arm_insn_compute_gap_below_sp (ctx->insn, &gap_size))
    return FALSE;

  pc_reg = gum_arm_relocator_pick_unreferenced (self, ctx->insn,
      ARM_REG_INVALID);
  sp_reg = gum_arm_relocator_pick_unreferenced (self, ctx->insn, pc_reg);

  uses_sp_reg = gum_arm_insn_references_any (ctx->insn, ARM_REG_SP);
  if (!gum_arm_relocator_substitute (self, ctx->insn, pc_reg,
      uses_sp_reg ? sp_reg : ARM_REG_INVALID, &word))
  {
    return FALSE;
  }

  if (gum_arm_insn_writes_pc (ctx->insn))
    exit_reg = ARM_REG_PC;
  else if (uses_sp_reg && gum_arm_insn_writes_sp (ctx->insn))
    exit_reg = ARM_REG_SP;
  else
    exit_reg = ARM_REG_INVALID;

  if (exit_reg == ARM_REG_PC && gap_size != 0)
    return FALSE;

  slot_size = (exit_reg != ARM_REG_INVALID) ? sizeof (guint32) : 0;
  if (gap_size + slot_size != 0)
  {
    gum_arm_writer_put_sub_reg_u32 (ctx->output, ARM_REG_SP,
        gap_size + slot_size);
  }

  if (uses_sp_reg)
  {
    gum_arm_writer_put_push_regs (ctx->output, 2, pc_reg, sp_reg);
    pushed_size = 2 * sizeof (guint32);
  }
  else
  {
    gum_arm_writer_put_push_regs (ctx->output, 1, pc_reg);
    pushed_size = sizeof (guint32);
  }

  gum_arm_writer_put_ldr_reg_address (ctx->output, pc_reg, ctx->pc);
  if (uses_sp_reg)
  {
    gum_arm_writer_put_add_reg_reg_imm (ctx->output, sp_reg, ARM_REG_SP,
        pushed_size);
    if (slot_size + gap_size != 0)
    {
      gum_arm_writer_put_add_reg_u32 (ctx->output, sp_reg,
          slot_size + gap_size);
    }
  }

  gum_arm_writer_put_instruction (ctx->output, word);

  if (exit_reg != ARM_REG_INVALID)
  {
    gum_arm_writer_put_str_reg_reg_offset (ctx->output,
        (exit_reg == ARM_REG_PC) ? pc_reg : sp_reg, ARM_REG_SP, pushed_size);
  }

  if (uses_sp_reg)
    gum_arm_writer_put_pop_regs (ctx->output, 2, pc_reg, sp_reg);
  else
    gum_arm_writer_put_pop_regs (ctx->output, 1, pc_reg);

  switch (exit_reg)
  {
    case ARM_REG_PC:
      gum_arm_writer_put_pop_regs (ctx->output, 1, ARM_REG_PC);
      break;
    case ARM_REG_SP:
      gum_arm_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP,
          ARM_REG_SP, 0);
      break;
    default:
      if (gap_size != 0)
        gum_arm_writer_put_add_reg_u32 (ctx->output, ARM_REG_SP, gap_size);
      break;
  }

  return TRUE;
}

static gboolean
gum_arm_insn_compute_gap_below_sp (const cs_insn * insn,
                                   guint32 * gap_size)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  *gap_size = 0;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];
    gint32 disp;

    if (op->type != ARM_OP_MEM)
      continue;

    if (op->mem.index == ARM_REG_SP)
      return FALSE;

    if (op->mem.base != ARM_REG_SP)
      continue;

    if (op->mem.index != ARM_REG_INVALID)
      return FALSE;

    disp = op->subtracted ? -ABS (op->mem.disp) : op->mem.disp;
    if (disp < 0)
      *gap_size = (-disp + 7) & ~7;
  }

  return TRUE;
}

static gboolean
gum_arm_insn_writes_sp (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_SP &&
        (op->access & CS_AC_WRITE) != 0)
    {
      return TRUE;
    }

    if (op->type == ARM_OP_MEM && op->mem.base == ARM_REG_SP &&
        arm->writeback)
    {
      return TRUE;
    }
  }

  return FALSE;
}

static arm_reg
gum_arm_relocator_pick_unreferenced (GumArmRelocator * self,
                                     const cs_insn * insn,
                                     arm_reg taken_reg)
{
  arm_reg candidate = ARM_REG_R0;

  while (candidate == taken_reg ||
      gum_arm_insn_references_reg (self, insn, candidate) ||
      gum_arm_insn_references_any (insn, candidate))
  {
    candidate++;
  }

  return candidate;
}

static gboolean
gum_arm_relocator_substitute (GumArmRelocator * self,
                              const cs_insn * insn,
                              arm_reg pc_reg,
                              arm_reg sp_reg,
                              guint32 * word)
{
  static const guint8 field_offsets[] = { 16, 12, 8, 0 };
  guint32 substituted;
  cs_insn * decoded;
  gboolean complete;
  guint i;

  substituted = gum_arm_insn_read_word (insn);

  decoded = cs_malloc (self->capstone);

  for (i = 0; i != G_N_ELEMENTS (field_offsets); i++)
  {
    guint offset = field_offsets[i];
    guint field = (substituted >> offset) & 0xf;
    arm_reg replacement;
    GumArmRegInfo ri;
    guint32 candidate;

    if (field == 15)
      replacement = pc_reg;
    else if (field == 13 && sp_reg != ARM_REG_INVALID)
      replacement = sp_reg;
    else
      continue;

    gum_arm_reg_describe (replacement, &ri);
    candidate = (substituted & ~(0xfU << offset)) | (ri.index << offset);

    if (gum_arm_relocator_decodes_as_substitute (self, candidate, insn,
        pc_reg, sp_reg, decoded))
    {
      substituted = candidate;
    }
  }

  complete = gum_arm_relocator_decodes_as_substitute (self, substituted, insn,
      pc_reg, sp_reg, decoded) &&
      !gum_arm_insn_references_any (decoded, ARM_REG_PC) &&
      (sp_reg == ARM_REG_INVALID ||
       !gum_arm_insn_references_any (decoded, ARM_REG_SP));

  cs_free (decoded, 1);

  if (!complete)
    return FALSE;

  *word = substituted;

  return TRUE;
}

static gboolean
gum_arm_relocator_decodes_as_substitute (GumArmRelocator * self,
                                         guint32 candidate,
                                         const cs_insn * original,
                                         arm_reg pc_reg,
                                         arm_reg sp_reg,
                                         cs_insn * decoded)
{
  guint32 code = GUINT32_TO_LE (candidate);
  const uint8_t * code_ptr = (const uint8_t *) &code;
  size_t size = sizeof (code);
  uint64_t address = original->address;
  const cs_arm * a, * b;
  guint8 i;

  if (!cs_disasm_iter (self->capstone, &code_ptr, &size, &address, decoded))
    return FALSE;

  a = &original->detail->arm;
  b = &decoded->detail->arm;

  if (decoded->id != original->id || b->cc != a->cc ||
      b->update_flags != a->update_flags || b->writeback != a->writeback ||
      b->post_index != a->post_index || b->op_count != a->op_count)
  {
    return FALSE;
  }

  for (i = 0; i != a->op_count; i++)
  {
    const cs_arm_op * x = &a->operands[i];
    const cs_arm_op * y = &b->operands[i];

    if (y->type != x->type || y->subtracted != x->subtracted ||
        y->shift.type != x->shift.type || y->shift.value != x->shift.value ||
        y->vector_index != x->vector_index || y->access != x->access)
    {
      return FALSE;
    }

    switch (x->type)
    {
      case ARM_OP_REG:
        if (!gum_arm_reg_is_substitute (x->reg, y->reg, pc_reg, sp_reg))
          return FALSE;
        break;
      case ARM_OP_MEM:
        if (!gum_arm_reg_is_substitute (x->mem.base, y->mem.base, pc_reg,
            sp_reg) ||
            y->mem.index != x->mem.index || y->mem.scale != x->mem.scale ||
            y->mem.disp != x->mem.disp || y->mem.lshift != x->mem.lshift)
        {
          return FALSE;
        }
        break;
      case ARM_OP_FP:
        if (y->fp != x->fp)
          return FALSE;
        break;
      default:
        if (y->imm != x->imm)
          return FALSE;
        break;
    }
  }

  return TRUE;
}

static gboolean
gum_arm_reg_is_substitute (arm_reg original,
                           arm_reg candidate,
                           arm_reg pc_reg,
                           arm_reg sp_reg)
{
  if (candidate == original)
    return TRUE;

  if (original == ARM_REG_PC)
    return candidate == pc_reg;

  if (original == ARM_REG_SP)
    return candidate == sp_reg;

  return FALSE;
}

static gboolean
gum_arm_insn_references_any (const cs_insn * insn,
                             arm_reg reg)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == reg)
      return TRUE;

    if (op->type == ARM_OP_MEM &&
        (op->mem.base == reg || op->mem.index == reg))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static guint32
gum_arm_insn_read_word (const cs_insn * insn)
{
  guint32 word;

  memcpy (&word, insn->bytes, sizeof (word));

  return GUINT32_FROM_LE (word);
}
