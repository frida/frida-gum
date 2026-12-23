/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumx86relocator.h"

#include "gumlibc.h"
#include "gummemory.h"
#include "gumx86reader.h"
#include "gumx86relocator-priv.h"

#include <string.h>

#define GUM_MAX_INPUT_INSN_COUNT (100)

typedef struct _GumCodeGenCtx GumCodeGenCtx;

struct _GumCodeGenCtx
{
  cs_insn * insn;
  GumAddress pc;

  GumX86Writer * code_writer;

  x86_reg spill_segment;
  gpointer spill_slot;
};

static gboolean gum_x86_relocator_write_one_instruction (
    GumX86Relocator * self, x86_reg spill_segment, gpointer spill_slot);
static void gum_x86_relocator_put_label_for (GumX86Relocator * self,
    cs_insn * insn);

static gboolean gum_x86_relocator_rewrite_unconditional_branch (
    GumX86Relocator * self, GumCodeGenCtx * ctx);
static gboolean gum_x86_relocator_rewrite_conditional_branch (
    GumX86Relocator * self, GumCodeGenCtx * ctx);
static gboolean gum_x86_relocator_rewrite_if_rip_relative (
    GumX86Relocator * self, GumCodeGenCtx * ctx);
static void gum_x86_relocator_rewrite_far_branch (GumCodeGenCtx * ctx,
    GumAddress address);
static guint8 gum_x86_get_far_offset_size (const cs_x86 * x86);
static gboolean gum_x86_relocator_rewrite_with_destination_as_base (
    GumCodeGenCtx * ctx, GumAddress address);
static void gum_x86_relocator_rewrite_push (GumCodeGenCtx * ctx);
static void gum_x86_relocator_rewrite_pop (GumCodeGenCtx * ctx);
static void gum_x86_relocator_rewrite_with_stack_pointer_copy (
    GumCodeGenCtx * ctx);
static gsize gum_x86_get_red_zone_size (const GumX86Writer * cw);
static GumX86Reg gum_x86_pick_base_reg_for (const cs_insn * insn,
    GumX86Reg taken);
static gboolean gum_x86_has_stack_pointer_operand (const cs_insn * insn);
static gboolean gum_x86_has_reg_operand (const cs_insn * insn, x86_reg reg);
static void gum_x86_relocator_put_memory_prefixes (GumX86Writer * cw,
    const cs_x86 * x86);
static void gum_x86_set_base (const cs_insn * insn, guint8 * code,
    GumX86Reg base);
static void gum_x86_clear_base_extension (const cs_insn * insn, guint8 * code);
static void gum_x86_replace_stack_pointer (const cs_insn * insn, guint8 * code,
    GumX86Reg replacement);
static gint gum_x86_find_rex_offset (const cs_insn * insn);
static guint gum_x86_skip_legacy_prefixes (const cs_insn * insn);
static void gum_x86_relocator_log_reference (GumX86Writer * cw,
    GumX86ReferenceKind kind, GumAddress field, GumAddress pc,
    GumAddress target);
static void gum_code_gen_ctx_put_spill (GumCodeGenCtx * ctx, GumX86Reg reg);
static void gum_code_gen_ctx_put_unspill (GumCodeGenCtx * ctx, GumX86Reg reg);

static gboolean gum_x86_branch_is_to_next_instruction (cs_insn * insn);
static gboolean gum_x86_call_try_parse_get_pc_thunk (cs_insn * insn,
    GumCpuType cpu_type, GumX86Reg * pc_reg);

GumX86Relocator *
gum_x86_relocator_new (gconstpointer input_code,
                       GumX86Writer * output)
{
  GumX86Relocator * relocator;

  relocator = g_slice_new (GumX86Relocator);

  gum_x86_relocator_init (relocator, input_code, output);

  return relocator;
}

GumX86Relocator *
gum_x86_relocator_ref (GumX86Relocator * relocator)
{
  g_atomic_int_inc (&relocator->ref_count);

  return relocator;
}

void
gum_x86_relocator_unref (GumX86Relocator * relocator)
{
  if (g_atomic_int_dec_and_test (&relocator->ref_count))
  {
    gum_x86_relocator_clear (relocator);

    g_slice_free (GumX86Relocator, relocator);
  }
}

void
gum_x86_relocator_init (GumX86Relocator * relocator,
                        gconstpointer input_code,
                        GumX86Writer * output)
{
  relocator->ref_count = 1;

  cs_arch_register_x86 ();
  cs_open (CS_ARCH_X86,
      (output->target_cpu == GUM_CPU_AMD64) ? CS_MODE_64 : CS_MODE_32,
      &relocator->capstone);
  cs_option (relocator->capstone, CS_OPT_DETAIL, CS_OPT_ON);
  relocator->input_insns = g_new0 (cs_insn *, GUM_MAX_INPUT_INSN_COUNT);

  relocator->output = NULL;
  relocator->scratch_spill_slot = NULL;

  gum_x86_relocator_reset (relocator, input_code, output);
}

void
gum_x86_relocator_clear (GumX86Relocator * relocator)
{
  guint i;

  gum_x86_relocator_reset (relocator, NULL, NULL);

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
gum_x86_relocator_reset (GumX86Relocator * relocator,
                         gconstpointer input_code,
                         GumX86Writer * output)
{
  relocator->input_start = input_code;
  relocator->input_cur = input_code;
  relocator->input_pc = GUM_ADDRESS (input_code);

  if (output != NULL)
    gum_x86_writer_ref (output);
  if (relocator->output != NULL)
    gum_x86_writer_unref (relocator->output);
  relocator->output = output;

  relocator->inpos = 0;
  relocator->outpos = 0;

  relocator->eob = FALSE;
  relocator->eoi = FALSE;
}

void
gum_x86_relocator_set_scratch_spill_slot (GumX86Relocator * self,
                                          gpointer slot)
{
  self->scratch_spill_slot = slot;
}

static guint
gum_x86_relocator_inpos (GumX86Relocator * self)
{
  return self->inpos % GUM_MAX_INPUT_INSN_COUNT;
}

static guint
gum_x86_relocator_outpos (GumX86Relocator * self)
{
  return self->outpos % GUM_MAX_INPUT_INSN_COUNT;
}

static void
gum_x86_relocator_increment_inpos (GumX86Relocator * self)
{
  self->inpos++;
  g_assert (self->inpos > self->outpos);
}

static void
gum_x86_relocator_increment_outpos (GumX86Relocator * self)
{
  self->outpos++;
  g_assert (self->outpos <= self->inpos);
}

guint
gum_x86_relocator_read_one (GumX86Relocator * self,
                            const cs_insn ** instruction)
{
  cs_insn ** insn_ptr, * insn;
  const uint8_t * code;
  size_t size;
  uint64_t address;

  if (self->eoi)
    return 0;

  insn_ptr = &self->input_insns[gum_x86_relocator_inpos (self)];

  if (*insn_ptr == NULL)
    *insn_ptr = cs_malloc (self->capstone);

  code = self->input_cur;
  size = 16;
  address = self->input_pc;
  insn = *insn_ptr;

  if (!cs_disasm_iter (self->capstone, &code, &size, &address, insn))
    return 0;

  switch (insn->id)
  {
    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
    case X86_INS_JECXZ:
    case X86_INS_JRCXZ:
      self->eob = TRUE;
      break;

    case X86_INS_JMP:
      self->eob = TRUE;
      self->eoi = !gum_x86_branch_is_to_next_instruction (insn);
      break;

    case X86_INS_LJMP:
    case X86_INS_RET:
    case X86_INS_RETF:
      self->eob = TRUE;
      self->eoi = TRUE;
      break;

    case X86_INS_CALL:
      self->eob = !gum_x86_branch_is_to_next_instruction (insn) &&
          !gum_x86_call_try_parse_get_pc_thunk (insn, self->output->target_cpu,
              NULL);
      self->eoi = FALSE;
      break;

    case X86_INS_LCALL:
      self->eob = TRUE;
      self->eoi = FALSE;
      break;

    default:
      if (gum_x86_reader_insn_is_jcc (insn))
        self->eob = TRUE;
      else
        self->eob = FALSE;
      break;
  }

  gum_x86_relocator_increment_inpos (self);

  if (instruction != NULL)
    *instruction = insn;

  self->input_cur = code;
  self->input_pc = address;

  return self->input_cur - self->input_start;
}

cs_insn *
gum_x86_relocator_peek_next_write_insn (GumX86Relocator * self)
{
  if (self->outpos == self->inpos)
    return NULL;

  return self->input_insns[gum_x86_relocator_outpos (self)];
}

gpointer
gum_x86_relocator_peek_next_write_source (GumX86Relocator * self)
{
  cs_insn * next;

  next = gum_x86_relocator_peek_next_write_insn (self);
  if (next == NULL)
    return NULL;

  return GSIZE_TO_POINTER (next->address);
}

void
gum_x86_relocator_skip_one (GumX86Relocator * self)
{
  cs_insn * next;

  next = gum_x86_relocator_peek_next_write_insn (self);
  g_assert (next != NULL);
  gum_x86_relocator_increment_outpos (self);

  gum_x86_relocator_put_label_for (self, next);
}

void
gum_x86_relocator_skip_one_no_label (GumX86Relocator * self)
{
  gum_x86_relocator_peek_next_write_insn (self);
  gum_x86_relocator_increment_outpos (self);
}

gboolean
gum_x86_relocator_write_one (GumX86Relocator * self)
{
  cs_insn * cur;

  if ((cur = gum_x86_relocator_peek_next_write_insn (self)) == NULL)
    return FALSE;

  gum_x86_relocator_put_label_for (self, cur);

  return gum_x86_relocator_write_one_instruction (self, X86_REG_INVALID,
      self->scratch_spill_slot);
}

gboolean
gum_x86_relocator_write_one_no_label (GumX86Relocator * self)
{
  return gum_x86_relocator_write_one_instruction (self, X86_REG_INVALID,
      self->scratch_spill_slot);
}

gboolean
_gum_x86_relocator_write_one_no_label_spilling_to (GumX86Relocator * self,
                                                   x86_reg segment,
                                                   guint32 offset)
{
  return gum_x86_relocator_write_one_instruction (self, segment,
      GSIZE_TO_POINTER (offset));
}

static gboolean
gum_x86_relocator_write_one_instruction (GumX86Relocator * self,
                                         x86_reg spill_segment,
                                         gpointer spill_slot)
{
  cs_insn * insn;
  GumCodeGenCtx ctx;
  gboolean rewritten = FALSE;

  if ((insn = gum_x86_relocator_peek_next_write_insn (self)) == NULL)
    return FALSE;
  gum_x86_relocator_increment_outpos (self);

  ctx.insn = insn;
  ctx.pc = insn->address + insn->size;

  ctx.code_writer = self->output;

  ctx.spill_segment = spill_segment;
  ctx.spill_slot = spill_slot;

  switch (insn->id)
  {
    case X86_INS_CALL:
    case X86_INS_JMP:
      rewritten = gum_x86_relocator_rewrite_unconditional_branch (self, &ctx);
      break;

    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
    case X86_INS_JECXZ:
    case X86_INS_JRCXZ:
      rewritten = gum_x86_relocator_rewrite_conditional_branch (self, &ctx);
      break;

#ifdef HAVE_LINUX
    case X86_INS_SYSCALL:
      /*
       * On x64 platforms in compatibility (32-bit) mode, it is typical to mode
       * switch using the SYSCALL instruction. However, the kernel hard-codes
       * the return address.
       *
       * https://github.com/torvalds/linux/blob/c3d0e3fd41b7f0f5d5d5b6022ab7e813f04ea727/arch/x86/entry/common.c#L165
       *
       * This means if we are instrumenting some code in Stalker which uses a
       * VSYSCALL instruction, we will not return to the instrumented code, but
       * rather the uninstrumented original and hence the current execution flow
       * continues, but is no longer stalked.
       *
       * The kernel states that the SYSCALL instruction should *only* occur in
       * the VDSO for this reason (and many others).
       *
       * https://github.com/torvalds/linux/blob/c3d0e3fd41b7f0f5d5d5b6022ab7e813f04ea727/arch/x86/entry/entry_64_compat.S#L158
       *
       * On some x86 processors, however, the SYSCALL instruction is not
       * supported and is instead interpreted as a NOP. For this reason,
       * __kernel_vsyscall immediately follows the SYSCALL instruction with a
       * good old fashioned INT 0x80. This form of mode-switch does preserve a
       * return address and hence does not encounter this problem.
       *
       * This is part of the reason why the return address for SYSCALL is hard
       * coded, since the return address would need to be advanced past the
       * INT 0x80 to avoid the syscall being called twice on systems which
       * support SYSCALL.
       *
       * Therefore if we simply omit any VSYSCALL instructions, our application
       * will behave as if it were running on an older CPU without support for
       * that instruction. There may be a performance penalty to pay for the
       * slower mode-switch instruction, but mode-switches are inherently slow
       * anyways.
       */
      if (self->output->target_cpu == GUM_CPU_IA32)
        rewritten = TRUE;
      break;
#endif

    default:
      if (gum_x86_reader_insn_is_jcc (insn))
        rewritten = gum_x86_relocator_rewrite_conditional_branch (self, &ctx);
      else if (self->output->target_cpu == GUM_CPU_AMD64)
        rewritten = gum_x86_relocator_rewrite_if_rip_relative (self, &ctx);
      break;
  }

  if (!rewritten)
    gum_x86_writer_put_bytes (ctx.code_writer, insn->bytes, insn->size);

  return TRUE;
}

void
gum_x86_relocator_write_all (GumX86Relocator * self)
{
  G_GNUC_UNUSED guint count = 0;

  while (gum_x86_relocator_write_one (self))
    count++;

  g_assert (count > 0);
}

gboolean
gum_x86_relocator_eob (GumX86Relocator * self)
{
  return self->eob;
}

gboolean
gum_x86_relocator_eoi (GumX86Relocator * self)
{
  return self->eoi;
}

static void
gum_x86_relocator_put_label_for (GumX86Relocator * self,
                                 cs_insn * insn)
{
  gum_x86_writer_put_label (self->output, GSIZE_TO_POINTER (insn->address));
}

gboolean
gum_x86_relocator_can_relocate (gpointer address,
                                guint min_bytes,
                                GumRelocationScenario scenario,
                                guint * maximum)
{
  guint n = 0;
  guint8 * buf;
  GumX86Writer cw;
  GumX86Relocator rl;
  guint reloc_bytes;

  buf = g_alloca (3 * min_bytes);
  gum_x86_writer_init (&cw, buf);

  gum_x86_relocator_init (&rl, address, &cw);

  do
  {
    const cs_insn * insn;
    gboolean safe_to_relocate_further;

    reloc_bytes = gum_x86_relocator_read_one (&rl, &insn);
    if (reloc_bytes == 0)
      break;

    n = reloc_bytes;

    if (scenario == GUM_SCENARIO_ONLINE)
    {
      switch (insn->id)
      {
        case X86_INS_CALL:
        case X86_INS_LCALL:
        case X86_INS_SYSCALL:
        case X86_INS_SYSENTER:
        case X86_INS_INT:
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

  gum_x86_relocator_clear (&rl);

  gum_x86_writer_clear (&cw);

  if (maximum != NULL)
    *maximum = n;

  return n >= min_bytes;
}

guint
gum_x86_relocator_relocate (gpointer from,
                            guint min_bytes,
                            gpointer to)
{
  GumX86Writer cw;
  GumX86Relocator rl;
  guint reloc_bytes;

  gum_x86_writer_init (&cw, to);

  gum_x86_relocator_init (&rl, from, &cw);

  do
  {
    reloc_bytes = gum_x86_relocator_read_one (&rl, NULL);
    g_assert (reloc_bytes != 0);
  }
  while (reloc_bytes < min_bytes);

  gum_x86_relocator_write_all (&rl);

  gum_x86_relocator_clear (&rl);
  gum_x86_writer_clear (&cw);

  return reloc_bytes;
}

static gboolean
gum_x86_relocator_rewrite_unconditional_branch (GumX86Relocator * self,
                                                GumCodeGenCtx * ctx)
{
  cs_insn * insn = ctx->insn;
  cs_x86_op * op = &insn->detail->x86.operands[0];
  GumX86Writer * cw = ctx->code_writer;

  if (ctx->insn->id == X86_INS_CALL)
  {
    GumX86Reg pc_reg;

    if (gum_x86_branch_is_to_next_instruction (insn))
    {
      if (cw->target_cpu == GUM_CPU_AMD64)
      {
        gum_x86_writer_put_push_reg (cw, GUM_X86_XAX);
        gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, ctx->pc);
        gum_x86_writer_put_xchg_reg_reg_ptr (cw, GUM_X86_XAX, GUM_X86_XSP);
      }
      else
      {
        gum_x86_writer_put_push_u32 (cw, ctx->pc);
        gum_x86_relocator_log_reference (cw, GUM_X86_REFERENCE_ADDRESS,
            cw->pc - 4, cw->pc, ctx->pc);
      }

      return TRUE;
    }
    else if (gum_x86_call_try_parse_get_pc_thunk (insn,
        self->output->target_cpu, &pc_reg))
    {
      gum_x86_writer_put_mov_reg_address (cw, pc_reg, ctx->pc);
      return TRUE;
    }
  }
  else if (gum_x86_branch_is_to_next_instruction (insn))
  {
    return TRUE;
  }

  if (op->type == X86_OP_IMM)
  {
    if (insn->id == X86_INS_CALL)
      gum_x86_writer_put_call_address (cw, op->imm);
    else
      gum_x86_writer_put_jmp_address (cw, op->imm);

    return TRUE;
  }
  else if ((insn->id == X86_INS_CALL || insn->id == X86_INS_JMP) &&
      op->type == X86_OP_MEM)
  {
    if (self->output->target_cpu == GUM_CPU_AMD64)
      return gum_x86_relocator_rewrite_if_rip_relative (self, ctx);

    return FALSE;
  }
  else if (insn->id == X86_INS_JMP && op->type == X86_OP_IMM && op->size == 8)
  {
    return FALSE;
  }
  else if (op->type == X86_OP_REG)
  {
    return FALSE;
  }
  else
  {
    /* FIXME */
    g_abort ();
  }
}

static gboolean
gum_x86_relocator_rewrite_conditional_branch (GumX86Relocator * self,
                                              GumCodeGenCtx * ctx)
{
  cs_x86_op * op = &ctx->insn->detail->x86.operands[0];
  gboolean is_short_only;
  gboolean has_addr_size_prefix;

  is_short_only =
      ctx->insn->id == X86_INS_LOOP || ctx->insn->id == X86_INS_LOOPE ||
      ctx->insn->id == X86_INS_LOOPNE ||
      ctx->insn->id == X86_INS_JECXZ || ctx->insn->id == X86_INS_JRCXZ;

  has_addr_size_prefix =
      is_short_only && ctx->insn->detail->x86.prefix[3] == X86_PREFIX_ADDRSIZE;

  if (op->type == X86_OP_IMM)
  {
    GumAddress target = op->imm;

    if (has_addr_size_prefix)
      gum_x86_writer_put_u8 (ctx->code_writer, X86_PREFIX_ADDRSIZE);

    if (target >= self->input_pc - (self->input_cur - self->input_start) &&
        target < self->input_pc)
    {
      gum_x86_writer_put_jcc_short_label (ctx->code_writer, ctx->insn->id,
          GSIZE_TO_POINTER (target), GUM_NO_HINT);
    }
    else if (is_short_only ||
        ctx->code_writer->addressing != GUM_X86_ADDRESSING_RELATIVE ||
        !gum_x86_writer_put_jcc_near (ctx->code_writer, ctx->insn->id,
          GSIZE_TO_POINTER (target), GUM_NO_HINT))
    {
      gsize unique_id = GPOINTER_TO_SIZE (ctx->code_writer->code) << 1;
      gconstpointer is_true = GSIZE_TO_POINTER (unique_id | 1);
      gconstpointer is_false = GSIZE_TO_POINTER (unique_id | 0);

      gum_x86_writer_put_jcc_short_label (ctx->code_writer, ctx->insn->id,
          is_true, GUM_NO_HINT);
      gum_x86_writer_put_jmp_short_label (ctx->code_writer, is_false);

      gum_x86_writer_put_label (ctx->code_writer, is_true);
      gum_x86_writer_put_jmp_address (ctx->code_writer, target);

      gum_x86_writer_put_label (ctx->code_writer, is_false);
    }
  }
  else
  {
    /* FIXME */
    g_abort ();
  }

  return TRUE;
}

static gboolean
gum_x86_relocator_rewrite_if_rip_relative (GumX86Relocator * self,
                                           GumCodeGenCtx * ctx)
{
  cs_insn * insn = ctx->insn;
  cs_x86 * x86 = &insn->detail->x86;
  GumX86Writer * cw = ctx->code_writer;
  gboolean is_rip_relative;
  GumAddress address;
  gssize offset;
  GumX86Reg rip_reg;
  GumAbiType target_abi = self->output->target_abi;
  GumAddress slot;
  gint32 rip_reg_disp, raw_disp;
  guint8 code[16];

  if (x86->encoding.modrm_offset == 0)
    return FALSE;

  is_rip_relative = (x86->modrm & 0xc7) == 0x05;
  if (!is_rip_relative)
    return FALSE;

  address = ctx->pc + x86->disp;
  offset = address - (cw->pc + insn->size);

  if (cw->addressing == GUM_X86_ADDRESSING_RELATIVE &&
      offset >= G_MININT32 && offset <= G_MAXINT32)
  {
    const gint32 raw_offset = GINT32_TO_LE ((gint32) offset);
    gum_memcpy (code, insn->bytes, insn->size);
    gum_memcpy (code + x86->encoding.disp_offset, &raw_offset,
        sizeof (raw_offset));
    gum_x86_relocator_log_reference (cw, GUM_X86_REFERENCE_PC_RELATIVE,
        cw->pc + x86->encoding.disp_offset, cw->pc + insn->size, address);
    gum_x86_writer_put_bytes (cw, code, insn->size);
    return TRUE;
  }

  if (gum_x86_reader_insn_is_far_branch (insn))
  {
    gum_x86_relocator_rewrite_far_branch (ctx, address);
    return TRUE;
  }

  if (insn->id == X86_INS_CALL || insn->id == X86_INS_JMP)
  {
    union
    {
      gint32 value;
      guint8 bytes[4];
    } i32;
    gint32 distance;
    guint8 * return_address_placeholder = NULL;
    guint return_address_reference = 0;
    guint8 * return_address_disp = NULL;

    gum_memcpy (i32.bytes, insn->bytes + insn->size - sizeof (gint32),
        sizeof (i32.bytes));
    distance = GINT32_FROM_LE (i32.value);

    if (insn->id == X86_INS_CALL)
    {
      gum_x86_writer_put_push_reg (cw, GUM_X86_RAX);
      if (cw->addressing == GUM_X86_ADDRESSING_SLOTTED)
      {
        const guint8 lea_rax_rip[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0 };

        gum_x86_writer_put_bytes (cw, lea_rax_rip, sizeof (lea_rax_rip));
        return_address_disp = cw->code - sizeof (gint32);
      }
      else
      {
        gum_x86_writer_put_mov_reg_address (cw, GUM_X86_RAX, 0);
        return_address_placeholder = cw->code - sizeof (guint64);
        if (cw->reference_log != NULL)
          return_address_reference = cw->reference_log->length - 1;
      }
      gum_x86_writer_put_xchg_reg_reg_ptr (cw, GUM_X86_RAX, GUM_X86_RSP);
    }

    gum_x86_writer_put_push_reg (cw, GUM_X86_RAX);
    gum_x86_writer_put_mov_reg_address (cw, GUM_X86_RAX, ctx->pc + distance);
    gum_x86_relocator_put_memory_prefixes (cw, x86);
    gum_x86_writer_put_mov_reg_reg_ptr (cw, GUM_X86_RAX, GUM_X86_RAX);
    gum_x86_writer_put_xchg_reg_reg_ptr (cw, GUM_X86_RAX, GUM_X86_RSP);
    gum_x86_writer_put_ret (cw);

    if (return_address_disp != NULL)
    {
      const GumAddress lea_end = cw->pc - (cw->code -
          (return_address_disp + sizeof (gint32)));

      i32.value = GINT32_TO_LE ((gint32) (cw->pc - lea_end));
      gum_memcpy (return_address_disp, i32.bytes, sizeof (i32.bytes));
      gum_x86_relocator_log_reference (cw, GUM_X86_REFERENCE_PC_RELATIVE,
          lea_end - sizeof (gint32), lea_end, cw->pc);
    }
    else if (return_address_placeholder != NULL)
    {
      guint64 return_address = GUINT64_TO_LE (cw->pc);

      gum_memcpy (return_address_placeholder, &return_address,
          sizeof (return_address));

      if (cw->reference_log != NULL)
      {
        GumX86Reference * reference = gum_metal_array_element_at (
            cw->reference_log, return_address_reference);
        reference->target = cw->pc;
      }
    }

    return TRUE;
  }

  if (cw->addressing == GUM_X86_ADDRESSING_SLOTTED &&
      gum_x86_relocator_rewrite_with_destination_as_base (ctx, address))
  {
    return TRUE;
  }

  rip_reg = gum_x86_pick_base_reg_for (insn, GUM_X86_NONE);

  if (ctx->spill_segment != X86_REG_INVALID || ctx->spill_slot != NULL)
  {
    gum_code_gen_ctx_put_spill (ctx, rip_reg);
    slot = (cw->addressing == GUM_X86_ADDRESSING_SLOTTED)
        ? cw->slot_func (cw, address, cw->slot_data)
        : 0;
    if (slot != 0)
    {
      gum_x86_writer_put_mov_reg_near_ptr (cw, rip_reg, slot);
      rip_reg_disp = 0;
    }
    else
    {
      gum_x86_writer_put_mov_reg_address (cw, rip_reg, ctx->pc);
      rip_reg_disp = x86->disp;
    }

    raw_disp = GINT32_TO_LE (rip_reg_disp);

    gum_memcpy (code, insn->bytes, insn->size);
    gum_x86_set_base (insn, code, rip_reg);
    gum_memcpy (code + x86->encoding.disp_offset, &raw_disp,
        sizeof (raw_disp));
    gum_x86_writer_put_bytes (cw, code, insn->size);

    gum_code_gen_ctx_put_unspill (ctx, rip_reg);

    return TRUE;
  }

  if (insn->id == X86_INS_PUSH)
  {
    gum_x86_relocator_rewrite_push (ctx);
    return TRUE;
  }

  if (insn->id == X86_INS_POP)
  {
    gum_x86_relocator_rewrite_pop (ctx);
    return TRUE;
  }

  if (gum_x86_has_stack_pointer_operand (insn))
  {
    gum_x86_relocator_rewrite_with_stack_pointer_copy (ctx);
    return TRUE;
  }

  if (target_abi == GUM_ABI_UNIX)
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP,
        -GUM_RED_ZONE_SIZE);
  }
  gum_x86_writer_put_push_reg (cw, rip_reg);
  gum_x86_writer_put_mov_reg_address (cw, rip_reg, ctx->pc);

  gum_memcpy (code, insn->bytes, insn->size);
  gum_x86_set_base (insn, code, rip_reg);
  gum_x86_writer_put_bytes (cw, code, insn->size);

  gum_x86_writer_put_pop_reg (cw, rip_reg);
  if (target_abi == GUM_ABI_UNIX)
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP,
        GUM_RED_ZONE_SIZE);
  }

  return TRUE;
}

static void
gum_x86_relocator_rewrite_far_branch (GumCodeGenCtx * ctx,
                                      GumAddress address)
{
  const cs_x86 * x86 = &ctx->insn->detail->x86;
  GumX86Writer * cw = ctx->code_writer;
  const gboolean is_call = ((x86->modrm >> 3) & 7) == 3;
  const guint8 offset_size = gum_x86_get_far_offset_size (x86);
  const gsize red_zone_size = gum_x86_get_red_zone_size (cw);
  const gsize saved_regs_size = 2 * sizeof (guint64);
  const gsize target_size = 2 * sizeof (guint64);
  const gsize return_offset = saved_regs_size + target_size + red_zone_size;
  const gsize return_size = is_call ? 2 * offset_size : 0;
  const guint8 operand_size_prefix = 0x66;
  const guint8 movzx_ecx_word_ptr_rax[] = { 0x0f, 0xb7, 0x08 };
  const guint8 movzx_ecx_selector[] = { 0x0f, 0xb7, 0x48, offset_size };
  const guint8 mov_ecx_cs[] = { 0x8c, 0xc9 };
  const guint8 lea_rcx_rip[] = { 0x48, 0x8d, 0x0d, 0, 0, 0, 0 };
  const guint8 retfq[] = { 0x48, 0xca, red_zone_size, 0x00 };
  guint8 * return_address_disp = NULL;
  GumAddress lea_end = 0;

  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP,
      -(gssize) (target_size + red_zone_size + return_size));
  gum_x86_writer_put_push_reg (cw, GUM_X86_RAX);
  gum_x86_writer_put_push_reg (cw, GUM_X86_RCX);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_RAX, address);

  gum_x86_relocator_put_memory_prefixes (cw, x86);
  if (offset_size == 2)
  {
    gum_x86_writer_put_bytes (cw, movzx_ecx_word_ptr_rax,
        sizeof (movzx_ecx_word_ptr_rax));
  }
  else
  {
    gum_x86_writer_put_mov_reg_reg_ptr (cw,
        (offset_size == 8) ? GUM_X86_RCX : GUM_X86_ECX, GUM_X86_RAX);
  }
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_RSP, saved_regs_size,
      GUM_X86_RCX);

  gum_x86_relocator_put_memory_prefixes (cw, x86);
  gum_x86_writer_put_bytes (cw, movzx_ecx_selector,
      sizeof (movzx_ecx_selector));
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_RSP,
      saved_regs_size + sizeof (guint64), GUM_X86_RCX);

  if (is_call)
  {
    const GumX86Reg value = (offset_size == 8) ? GUM_X86_RCX : GUM_X86_ECX;

    gum_x86_writer_put_bytes (cw, lea_rcx_rip, sizeof (lea_rcx_rip));
    return_address_disp = cw->code - sizeof (gint32);
    lea_end = cw->pc;
    if (offset_size == 2)
      gum_x86_writer_put_u8 (cw, operand_size_prefix);
    gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_RSP, return_offset,
        value);

    gum_x86_writer_put_bytes (cw, mov_ecx_cs, sizeof (mov_ecx_cs));
    if (offset_size == 2)
      gum_x86_writer_put_u8 (cw, operand_size_prefix);
    gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_RSP,
        return_offset + offset_size, value);
  }

  gum_x86_writer_put_pop_reg (cw, GUM_X86_RCX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_RAX);
  gum_x86_writer_put_bytes (cw, retfq, sizeof (retfq));

  if (is_call)
  {
    const gint32 distance = GINT32_TO_LE ((gint32) (cw->pc - lea_end));

    gum_memcpy (return_address_disp, &distance, sizeof (distance));
    gum_x86_relocator_log_reference (cw, GUM_X86_REFERENCE_PC_RELATIVE,
        lea_end - sizeof (gint32), lea_end, cw->pc);
  }
}

static guint8
gum_x86_get_far_offset_size (const cs_x86 * x86)
{
  const gboolean has_rex_w = (x86->rex & 0x08) != 0;

  if (has_rex_w)
    return 8;

  return (x86->prefix[2] == X86_PREFIX_OPSIZE) ? 2 : 4;
}

static gboolean
gum_x86_relocator_rewrite_with_destination_as_base (GumCodeGenCtx * ctx,
                                                    GumAddress address)
{
  cs_insn * insn = ctx->insn;
  cs_x86 * x86 = &insn->detail->x86;
  GumX86Writer * cw = ctx->code_writer;
  const cs_x86_op * dst;
  guint dst_index, modrm_offset, tail_offset, n;
  GumX86Reg base;
  GumAddress slot;
  gint rex_offset;
  guint8 code[16];

  switch (insn->id)
  {
    case X86_INS_MOV:
    case X86_INS_MOVZX:
    case X86_INS_MOVSX:
    case X86_INS_MOVSXD:
    case X86_INS_LEA:
      break;
    default:
      return FALSE;
  }

  if (x86->op_count != 2)
    return FALSE;

  dst = &x86->operands[0];
  if (dst->type != X86_OP_REG || x86->operands[1].type != X86_OP_MEM)
    return FALSE;
  if (dst->size != 4 && dst->size != 8)
    return FALSE;
  if (x86->prefix[1] != 0 || x86->prefix[3] != 0)
    return FALSE;

  dst_index = (((x86->rex & 0x04) != 0) ? 8 : 0) | ((x86->modrm >> 3) & 7);
  if (dst_index == 4)
    return FALSE;
  base = (GumX86Reg) (GUM_X86_RAX + dst_index);

  slot = cw->slot_func (cw, address, cw->slot_data);
  if (slot == 0)
    return FALSE;

  if (insn->id == X86_INS_LEA)
  {
    gum_x86_writer_put_mov_reg_near_ptr (cw, (dst->size == 8)
        ? base
        : (GumX86Reg) (GUM_X86_EAX + dst_index), slot);
    return TRUE;
  }

  gum_x86_writer_put_mov_reg_near_ptr (cw, base, slot);

  modrm_offset = x86->encoding.modrm_offset;
  gum_memcpy (code, insn->bytes, modrm_offset);

  rex_offset = gum_x86_find_rex_offset (insn);
  if (rex_offset != -1)
  {
    code[rex_offset] =
        (code[rex_offset] & ~0x01) | ((dst_index >= 8) ? 0x01 : 0x00);
  }

  n = modrm_offset;
  switch (dst_index & 7)
  {
    case 4:
      code[n++] = (x86->modrm & 0x38) | 0x04;
      code[n++] = 0x24;
      break;
    case 5:
      code[n++] = 0x40 | (x86->modrm & 0x38) | 0x05;
      code[n++] = 0x00;
      break;
    default:
      code[n++] = (x86->modrm & 0x38) | (dst_index & 7);
      break;
  }

  tail_offset = x86->encoding.disp_offset + sizeof (gint32);
  gum_memcpy (code + n, insn->bytes + tail_offset, insn->size - tail_offset);
  n += insn->size - tail_offset;

  gum_x86_writer_put_bytes (cw, code, n);

  return TRUE;
}

static void
gum_x86_relocator_rewrite_push (GumCodeGenCtx * ctx)
{
  cs_insn * insn = ctx->insn;
  GumX86Writer * cw = ctx->code_writer;
  const gsize red_zone_size = gum_x86_get_red_zone_size (cw);
  const GumX86Reg base = gum_x86_pick_base_reg_for (insn, GUM_X86_NONE);
  const guint8 value_size = insn->detail->x86.operands[0].size;
  const guint8 operand_size_prefix = 0x66;
  const guint8 pop_to_stack[] = { 0x8f, 0x84, 0x24 };
  const guint32 value_offset =
      GUINT32_TO_LE (sizeof (guint64) + red_zone_size);
  guint8 code[16];

  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP,
      -(gssize) (red_zone_size + value_size));
  gum_x86_writer_put_push_reg (cw, base);
  gum_x86_writer_put_mov_reg_address (cw, base, ctx->pc);

  gum_memcpy (code, insn->bytes, insn->size);
  gum_x86_set_base (insn, code, base);
  gum_x86_writer_put_bytes (cw, code, insn->size);

  if (value_size == 2)
    gum_x86_writer_put_u8 (cw, operand_size_prefix);
  gum_x86_writer_put_bytes (cw, pop_to_stack, sizeof (pop_to_stack));
  gum_x86_writer_put_bytes (cw, (const guint8 *) &value_offset,
      sizeof (value_offset));

  gum_x86_writer_put_pop_reg (cw, base);
  if (red_zone_size != 0)
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP,
        red_zone_size);
  }
}

static void
gum_x86_relocator_rewrite_pop (GumCodeGenCtx * ctx)
{
  cs_insn * insn = ctx->insn;
  GumX86Writer * cw = ctx->code_writer;
  const gsize red_zone_size = gum_x86_get_red_zone_size (cw);
  const GumX86Reg base = gum_x86_pick_base_reg_for (insn, GUM_X86_NONE);
  const guint8 value_size = insn->detail->x86.operands[0].size;
  const guint8 operand_size_prefix = 0x66;
  const guint8 push_from_stack[] = { 0xff, 0xb4, 0x24 };
  const guint32 value_offset =
      GUINT32_TO_LE (sizeof (guint64) + red_zone_size);
  guint8 code[16];

  if (red_zone_size != 0)
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP,
        -(gssize) red_zone_size);
  }
  gum_x86_writer_put_push_reg (cw, base);
  gum_x86_writer_put_mov_reg_address (cw, base, ctx->pc);

  if (value_size == 2)
    gum_x86_writer_put_u8 (cw, operand_size_prefix);
  gum_x86_writer_put_bytes (cw, push_from_stack, sizeof (push_from_stack));
  gum_x86_writer_put_bytes (cw, (const guint8 *) &value_offset,
      sizeof (value_offset));

  gum_memcpy (code, insn->bytes, insn->size);
  gum_x86_set_base (insn, code, base);
  gum_x86_writer_put_bytes (cw, code, insn->size);

  gum_x86_writer_put_pop_reg (cw, base);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP,
      red_zone_size + value_size);
}

static void
gum_x86_relocator_rewrite_with_stack_pointer_copy (GumCodeGenCtx * ctx)
{
  cs_insn * insn = ctx->insn;
  GumX86Writer * cw = ctx->code_writer;
  const gsize red_zone_size = gum_x86_get_red_zone_size (cw);
  const GumX86Reg base = gum_x86_pick_base_reg_for (insn, GUM_X86_NONE);
  const GumX86Reg sp_copy = gum_x86_pick_base_reg_for (insn, base);
  guint8 code[16];

  if (red_zone_size != 0)
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP,
        -(gssize) red_zone_size);
  }
  gum_x86_writer_put_push_reg (cw, base);
  gum_x86_writer_put_push_reg (cw, sp_copy);
  gum_x86_writer_put_lea_reg_reg_offset (cw, sp_copy, GUM_X86_RSP,
      (2 * sizeof (guint64)) + red_zone_size);
  gum_x86_writer_put_mov_reg_address (cw, base, ctx->pc);

  gum_memcpy (code, insn->bytes, insn->size);
  gum_x86_set_base (insn, code, base);
  gum_x86_replace_stack_pointer (insn, code, sp_copy);
  gum_x86_writer_put_bytes (cw, code, insn->size);

  gum_x86_writer_put_xchg_reg_reg_ptr (cw, sp_copy, GUM_X86_RSP);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, base, GUM_X86_RSP,
      sizeof (guint64));
  gum_x86_writer_put_pop_reg (cw, GUM_X86_RSP);
}

static gsize
gum_x86_get_red_zone_size (const GumX86Writer * cw)
{
  return (cw->target_abi == GUM_ABI_UNIX) ? GUM_RED_ZONE_SIZE : 0;
}

static GumX86Reg
gum_x86_pick_base_reg_for (const cs_insn * insn,
                           GumX86Reg taken)
{
  const GumX86Reg never_implicit_regs[] = {
    GUM_X86_RSI, GUM_X86_RDI, GUM_X86_RBP
  };
  const x86_reg qword_operands[] = { X86_REG_RSI, X86_REG_RDI, X86_REG_RBP };
  const x86_reg dword_operands[] = { X86_REG_ESI, X86_REG_EDI, X86_REG_EBP };
  const guint modrm_reg = (insn->detail->x86.modrm >> 3) & 7;
  guint i;

  for (i = 0; i != G_N_ELEMENTS (never_implicit_regs); i++)
  {
    const GumX86Reg reg = never_implicit_regs[i];

    if (reg != taken && modrm_reg != reg - GUM_X86_RAX &&
        !gum_x86_has_reg_operand (insn, qword_operands[i]) &&
        !gum_x86_has_reg_operand (insn, dword_operands[i]))
    {
      return reg;
    }
  }

  g_assert_not_reached ();
}

static gboolean
gum_x86_has_stack_pointer_operand (const cs_insn * insn)
{
  return gum_x86_has_reg_operand (insn, X86_REG_RSP) ||
      gum_x86_has_reg_operand (insn, X86_REG_ESP) ||
      gum_x86_has_reg_operand (insn, X86_REG_SP) ||
      gum_x86_has_reg_operand (insn, X86_REG_SPL);
}

static gboolean
gum_x86_has_reg_operand (const cs_insn * insn,
                         x86_reg reg)
{
  const cs_x86 * x86 = &insn->detail->x86;
  guint i;

  for (i = 0; i != x86->op_count; i++)
  {
    const cs_x86_op * op = &x86->operands[i];

    if (op->type == X86_OP_REG && op->reg == reg)
      return TRUE;
  }

  return FALSE;
}

static void
gum_x86_relocator_put_memory_prefixes (GumX86Writer * cw,
                                       const cs_x86 * x86)
{
  if (x86->prefix[1] != 0)
    gum_x86_writer_put_u8 (cw, x86->prefix[1]);
  if (x86->prefix[3] != 0)
    gum_x86_writer_put_u8 (cw, x86->prefix[3]);
}

static void
gum_x86_set_base (const cs_insn * insn,
                  guint8 * code,
                  GumX86Reg base)
{
  const cs_x86 * x86 = &insn->detail->x86;

  gum_x86_clear_base_extension (insn, code);
  code[x86->encoding.modrm_offset] =
      0x80 | (x86->modrm & 0x38) | (base - GUM_X86_RAX);
}

static void
gum_x86_clear_base_extension (const cs_insn * insn,
                              guint8 * code)
{
  guint i;

  i = gum_x86_skip_legacy_prefixes (insn);
  if (i == insn->detail->x86.encoding.modrm_offset)
    return;

  switch (insn->bytes[i])
  {
    case 0x62:
    case 0xc4:
      code[i + 1] |= 0x20;
      break;
    case 0x8f:
      if (i + 1 != insn->detail->x86.encoding.modrm_offset)
        code[i + 1] |= 0x20;
      break;
    default:
      if ((insn->bytes[i] & 0xf0) == 0x40)
        code[i] &= ~0x01;
      break;
  }
}

static void
gum_x86_replace_stack_pointer (const cs_insn * insn,
                               guint8 * code,
                               GumX86Reg replacement)
{
  const cs_x86 * x86 = &insn->detail->x86;
  const guint8 sp_index = 4;
  const guint8 replacement_index = replacement - GUM_X86_RAX;
  const guint prefix_offset = gum_x86_skip_legacy_prefixes (insn);
  const guint8 prefix = insn->bytes[prefix_offset];
  gboolean is_in_modrm = TRUE;

  if (prefix == 0xc4 || prefix == 0x8f)
  {
    guint8 * vvvv = &code[prefix_offset + 2];
    const gboolean is_in_vvvv = ((~*vvvv >> 3) & 0x0f) == sp_index;
    const gboolean reg_is_extended = (code[prefix_offset + 1] & 0x80) == 0;

    if (is_in_vvvv)
      *vvvv = (*vvvv & ~0x78) | ((~replacement_index & 0x0f) << 3);

    is_in_modrm = ((x86->modrm >> 3) & 7) == sp_index && !reg_is_extended &&
        (!is_in_vvvv || x86->op_count == 3);
  }

  if (is_in_modrm)
  {
    guint8 * modrm = &code[x86->encoding.modrm_offset];

    *modrm = (*modrm & ~0x38) | (replacement_index << 3);
  }
}

static gint
gum_x86_find_rex_offset (const cs_insn * insn)
{
  guint i;

  i = gum_x86_skip_legacy_prefixes (insn);
  if (i == insn->detail->x86.encoding.modrm_offset)
    return -1;

  return ((insn->bytes[i] & 0xf0) == 0x40) ? (gint) i : -1;
}

static guint
gum_x86_skip_legacy_prefixes (const cs_insn * insn)
{
  guint i;

  for (i = 0; i != insn->detail->x86.encoding.modrm_offset; i++)
  {
    switch (insn->bytes[i])
    {
      case 0xf0:
      case 0xf2:
      case 0xf3:
      case 0x26:
      case 0x2e:
      case 0x36:
      case 0x3e:
      case 0x64:
      case 0x65:
      case 0x66:
      case 0x67:
        break;
      default:
        return i;
    }
  }

  return i;
}

static void
gum_x86_relocator_log_reference (GumX86Writer * cw,
                                 GumX86ReferenceKind kind,
                                 GumAddress field,
                                 GumAddress pc,
                                 GumAddress target)
{
  GumX86Reference * reference;

  if (cw->reference_log == NULL)
    return;

  reference = gum_metal_array_append (cw->reference_log);
  reference->kind = kind;
  reference->size = 4;
  reference->field = field;
  reference->pc = pc;
  reference->target = target;
}

static void
gum_code_gen_ctx_put_spill (GumCodeGenCtx * ctx,
                            GumX86Reg reg)
{
  GumX86Writer * cw = ctx->code_writer;
  const guint32 offset = GPOINTER_TO_SIZE (ctx->spill_slot);

  switch (ctx->spill_segment)
  {
    case X86_REG_FS:
      gum_x86_writer_put_mov_fs_u32_ptr_reg (cw, offset, reg);
      break;
    case X86_REG_GS:
      gum_x86_writer_put_mov_gs_u32_ptr_reg (cw, offset, reg);
      break;
    case X86_REG_DS:
      gum_x86_writer_put_mov_u32_ptr_reg (cw, offset, reg);
      break;
    default:
      if (!gum_x86_writer_put_mov_near_ptr_reg (cw,
          GUM_ADDRESS (ctx->spill_slot), reg))
      {
        g_assert_not_reached ();
      }
      break;
  }
}

static void
gum_code_gen_ctx_put_unspill (GumCodeGenCtx * ctx,
                              GumX86Reg reg)
{
  GumX86Writer * cw = ctx->code_writer;
  const guint32 offset = GPOINTER_TO_SIZE (ctx->spill_slot);

  switch (ctx->spill_segment)
  {
    case X86_REG_FS:
      gum_x86_writer_put_mov_reg_fs_u32_ptr (cw, reg, offset);
      break;
    case X86_REG_GS:
      gum_x86_writer_put_mov_reg_gs_u32_ptr (cw, reg, offset);
      break;
    case X86_REG_DS:
      gum_x86_writer_put_mov_reg_u32_ptr (cw, reg, offset);
      break;
    default:
      if (!gum_x86_writer_put_mov_reg_near_ptr (cw, reg,
          GUM_ADDRESS (ctx->spill_slot)))
      {
        g_assert_not_reached ();
      }
      break;
  }
}

static gboolean
gum_x86_branch_is_to_next_instruction (cs_insn * insn)
{
  cs_x86_op * op = &insn->detail->x86.operands[0];

  return (op->type == X86_OP_IMM
      && (uint64_t) op->imm == insn->address + insn->size);
}

static gboolean
gum_x86_call_try_parse_get_pc_thunk (cs_insn * insn,
                                     GumCpuType cpu_type,
                                     GumX86Reg * pc_reg)
{
  cs_x86_op * op;
  guint8 * p;
  gboolean is_thunk;

  if (cpu_type != GUM_CPU_IA32)
    return FALSE;

  op = &insn->detail->x86.operands[0];
  if (op->type != X86_OP_IMM)
    return FALSE;
  p = (guint8 *) GSIZE_TO_POINTER (op->imm);

  is_thunk =
      ( p[0]         == 0x8b) &&
      ((p[1] & 0xc7) == 0x04) &&
      ( p[2]         == 0x24) &&
      ( p[3]         == 0xc3);
  if (!is_thunk)
    return FALSE;

  if (pc_reg != NULL)
    *pc_reg = (GumX86Reg) ((p[1] & 0x38) >> 3);
  return TRUE;
}
