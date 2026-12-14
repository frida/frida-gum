/*
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumarmreader.h"

#define GUM_LDR_PC_PC_MINUS_4  0xe51ff004
#define GUM_LDR_IP_PC          0xe59fc000
#define GUM_BX_IP              0xe12fff1c
#define GUM_ADD_PC_PC_IP       0xe08ff00c
#define GUM_ADD_PC_IP_PC       0xe08cf00f
#define GUM_ADD_IP_PC_IP       0xe08fc00c
#define GUM_LDR_IP_PC_4        0xe59fc004
#define GUM_ADD_IP_IP_PC       0xe08cc00f
#define GUM_LDR_PC_IP          0xe59cf000
#define GUM_ADD_IMM_MASK       0xfffff000
#define GUM_ADD_IP_PC_IMM      0xe28fc000
#define GUM_ADD_IP_IP_IMM      0xe28cc000
#define GUM_LDR_PC_IP_IMM_MASK 0xff5ff000
#define GUM_LDR_PC_IP_IMM      0xe51cf000
#define GUM_LDR_ADD_OFFSET     (1U << 23)
#define GUM_MAX_PLT_ADDS       2

static guint32 gum_arm_expand_imm (guint32 insn);

gpointer
gum_arm_reader_try_get_relative_jump_target (gconstpointer address)
{
  gpointer result = NULL;
  cs_insn * insn;
  cs_arm_op * op;

  insn = gum_arm_reader_disassemble_instruction_at (address);
  if (insn == NULL)
    return NULL;

  op = &insn->detail->arm.operands[0];
  if (insn->id == ARM_INS_B && op->type == ARM_OP_IMM)
    result = GSIZE_TO_POINTER (op->imm);

  cs_free (insn, 1);

  return result;
}

gpointer
gum_arm_reader_try_get_indirect_jump_target (gconstpointer address)
{
  const guint32 * code = address;
  gsize slot;
  guint32 insn;
  guint i;

  if (GUINT32_FROM_LE (code[0]) == GUM_LDR_PC_PC_MINUS_4)
    return GSIZE_TO_POINTER (GUINT32_FROM_LE (code[1]));

  if (GUINT32_FROM_LE (code[0]) == GUM_LDR_IP_PC)
  {
    insn = GUINT32_FROM_LE (code[1]);

    if (insn == GUM_BX_IP)
      return GSIZE_TO_POINTER (GUINT32_FROM_LE (code[2]));

    if (insn == GUM_ADD_PC_PC_IP || insn == GUM_ADD_PC_IP_PC)
    {
      return GSIZE_TO_POINTER (
          GPOINTER_TO_SIZE (address) + 12 + GUINT32_FROM_LE (code[2]));
    }
  }

  if (GUINT32_FROM_LE (code[0]) == GUM_LDR_IP_PC_4 &&
      GUINT32_FROM_LE (code[1]) == GUM_ADD_IP_PC_IP &&
      GUINT32_FROM_LE (code[2]) == GUM_BX_IP)
  {
    return GSIZE_TO_POINTER (
        GPOINTER_TO_SIZE (address) + 12 + GUINT32_FROM_LE (code[3]));
  }

  if (GUINT32_FROM_LE (code[0]) == GUM_LDR_IP_PC_4 &&
      GUINT32_FROM_LE (code[1]) == GUM_ADD_IP_IP_PC &&
      GUINT32_FROM_LE (code[2]) == GUM_LDR_PC_IP)
  {
    slot = GPOINTER_TO_SIZE (address) + 12 + GUINT32_FROM_LE (code[3]);
    return *((gpointer *) GSIZE_TO_POINTER (slot));
  }

  insn = GUINT32_FROM_LE (code[0]);
  if ((insn & GUM_ADD_IMM_MASK) != GUM_ADD_IP_PC_IMM)
    return NULL;
  slot = GPOINTER_TO_SIZE (address) + 8 + gum_arm_expand_imm (insn);

  i = 1;
  insn = GUINT32_FROM_LE (code[i]);
  while ((insn & GUM_ADD_IMM_MASK) == GUM_ADD_IP_IP_IMM &&
      i != 1 + GUM_MAX_PLT_ADDS)
  {
    slot += gum_arm_expand_imm (insn);
    insn = GUINT32_FROM_LE (code[++i]);
  }

  if ((insn & GUM_LDR_PC_IP_IMM_MASK) != GUM_LDR_PC_IP_IMM)
    return NULL;
  if ((insn & GUM_LDR_ADD_OFFSET) != 0)
    slot += insn & GUM_INT12_MASK;
  else
    slot -= insn & GUM_INT12_MASK;

  return *((gpointer *) GSIZE_TO_POINTER (slot));
}

cs_insn *
gum_arm_reader_disassemble_instruction_at (gconstpointer address)
{
  csh capstone;
  cs_insn * insn = NULL;

  cs_arch_register_arm ();
  cs_open (CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_V8, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);

  cs_disasm (capstone, address, 4, GPOINTER_TO_SIZE (address), 1, &insn);

  cs_close (&capstone);

  return insn;
}

static guint32
gum_arm_expand_imm (guint32 insn)
{
  guint32 value = insn & 0xff;
  guint rotation = ((insn >> 8) & 0xf) * 2;

  if (rotation == 0)
    return value;

  return (value >> rotation) | (value << (32 - rotation));
}
