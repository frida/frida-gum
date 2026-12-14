/*
 * Copyright (C) 2015-2023 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumthumbreader.h"

#include "gumarmreader.h"

#include <capstone.h>

#define GUM_BX_PC                0x4778
#define GUM_B_BACK_TO_BX_PC      0xe7fd
#define GUM_ADD_IP_PC            0x44fc
#define GUM_BX_IP                0x4760
#define GUM_MOV_IMM16_MASK       0xfbf0
#define GUM_MOVW_IMM16           0xf240
#define GUM_MOVT_IMM16           0xf2c0
#define GUM_MOV_IMM16_RD_MASK    0x8f00
#define GUM_MOV_IMM16_RD_IP      0x0c00

static gboolean gum_thumb_reader_try_decode_mov_ip (const guint16 * insn,
    guint16 opcode, guint32 * imm);

gpointer
gum_thumb_reader_try_get_relative_jump_target (gconstpointer address)
{
  gpointer result = NULL;
  cs_insn * insn;
  cs_arm_op * op;

  insn = gum_thumb_reader_disassemble_instruction_at (address);
  if (insn == NULL)
    return NULL;

  op = &insn->detail->arm.operands[0];
  if (insn->id == ARM_INS_B && op->type == ARM_OP_IMM)
    result = GSIZE_TO_POINTER (op->imm | 1);
  else if (insn->id == ARM_INS_BX && op->type == ARM_OP_IMM)
    result = GSIZE_TO_POINTER (op->imm);

  cs_free (insn, 1);

  return result;
}

gpointer
gum_thumb_reader_try_get_indirect_jump_target (gconstpointer address)
{
  const guint16 * code = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (address) & ~1);
  guint32 low, high, value;

  if (GUINT16_FROM_LE (code[0]) == GUM_BX_PC &&
      GUINT16_FROM_LE (code[1]) == GUM_B_BACK_TO_BX_PC)
  {
    return gum_arm_reader_try_get_indirect_jump_target (code + 2);
  }

  if (!gum_thumb_reader_try_decode_mov_ip (code, GUM_MOVW_IMM16, &low) ||
      !gum_thumb_reader_try_decode_mov_ip (code + 2, GUM_MOVT_IMM16, &high))
  {
    return NULL;
  }
  value = (high << 16) | low;

  if (GUINT16_FROM_LE (code[4]) == GUM_BX_IP)
    return GSIZE_TO_POINTER (value);

  if (GUINT16_FROM_LE (code[4]) == GUM_ADD_IP_PC &&
      GUINT16_FROM_LE (code[5]) == GUM_BX_IP)
  {
    return GSIZE_TO_POINTER (GPOINTER_TO_SIZE (code) + 12 + value);
  }

  return NULL;
}

cs_insn *
gum_thumb_reader_disassemble_instruction_at (gconstpointer address)
{
  gconstpointer code = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (address) & ~1);
  csh capstone;
  cs_insn * insn = NULL;

  cs_arch_register_arm ();
  cs_open (CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);

  cs_disasm (capstone, code, 16, GPOINTER_TO_SIZE (code), 1, &insn);

  cs_close (&capstone);

  return insn;
}

static gboolean
gum_thumb_reader_try_decode_mov_ip (const guint16 * insn,
                                    guint16 opcode,
                                    guint32 * imm)
{
  guint16 first, second;

  first = GUINT16_FROM_LE (insn[0]);
  second = GUINT16_FROM_LE (insn[1]);

  if ((first & GUM_MOV_IMM16_MASK) != opcode ||
      (second & GUM_MOV_IMM16_RD_MASK) != GUM_MOV_IMM16_RD_IP)
  {
    return FALSE;
  }

  *imm = ((first & 0xf) << 12) | ((first & 0x400) << 1) |
      ((second & 0x7000) >> 4) | (second & 0xff);

  return TRUE;
}
