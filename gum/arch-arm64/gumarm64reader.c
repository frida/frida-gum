/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumarm64reader.h"

#include <capstone.h>

#define GUM_INDIRECT_JUMP_STUB_MAX_INSNS 5
#define GUM_ZR_OR_SP 31

static guint32 gum_read_insn (const guint32 * code);
static gboolean gum_is_bl_imm (guint32 insn);
static gboolean gum_is_bti (guint32 insn);
static gboolean gum_is_adrp_to_general_register (guint32 insn);
static GumAddress gum_decode_adrp_page (guint32 insn, GumAddress pc);
static gboolean gum_is_add_imm_to_self (guint32 insn, guint reg);
static guint64 gum_decode_add_imm (guint32 insn);
static gboolean gum_is_ldr_x_from_base (guint32 insn, guint base_reg);
static guint gum_decode_ldr_x_offset (guint32 insn);
static gboolean gum_is_indirect_jump_through (guint32 insn, guint target_reg,
    guint base_reg);
static gboolean gum_is_br (guint32 insn);
static gboolean gum_is_braaz (guint32 insn);
static gboolean gum_is_braa (guint32 insn);

static guint gum_decode_rd (guint32 insn);
static guint gum_decode_rt (guint32 insn);
static guint gum_decode_rn (guint32 insn);
static guint gum_decode_pac_modifier (guint32 insn);
static gint64 gum_sign_extend (guint32 value, guint width);

gpointer
gum_arm64_reader_find_next_bl_target (gconstpointer address)
{
  const guint32 * cursor = address;

  do
  {
    guint32 insn = gum_read_insn (cursor);

    if (gum_is_bl_imm (insn))
    {
      union
      {
        gint32 i;
        guint32 u;
      } distance;

      distance.u = insn & GUM_INT26_MASK;
      if ((distance.u & (1 << (26 - 1))) != 0)
        distance.u |= 0xfc000000;

      return (gpointer) (cursor + distance.i);
    }

    cursor++;
  }
  while (TRUE);
}

gpointer
gum_arm64_reader_try_get_relative_jump_target (gconstpointer address)
{
  gpointer result = NULL;
  cs_insn * insn;

  insn = gum_arm64_reader_disassemble_instruction_at (address);
  if (insn == NULL)
    return NULL;

  if (insn->id == ARM64_INS_B)
    result = GSIZE_TO_POINTER (insn->detail->arm64.operands[0].imm);

  cs_free (insn, 1);

  return result;
}

gpointer
gum_arm64_reader_try_get_indirect_jump_target (gconstpointer address)
{
  const guint32 * code = address;
  const guint32 * code_end = code + GUM_INDIRECT_JUMP_STUB_MAX_INSNS;
  guint base_reg, target_reg;
  GumAddress slot;

  if (gum_is_bti (gum_read_insn (code)))
    code++;

  if (!gum_is_adrp_to_general_register (gum_read_insn (code)))
    return NULL;
  base_reg = gum_decode_rd (gum_read_insn (code));
  slot = gum_decode_adrp_page (gum_read_insn (code), GUM_ADDRESS (code));
  code++;

  if (gum_is_add_imm_to_self (gum_read_insn (code), base_reg))
  {
    slot += gum_decode_add_imm (gum_read_insn (code));
    code++;
  }

  if (!gum_is_ldr_x_from_base (gum_read_insn (code), base_reg))
    return NULL;
  target_reg = gum_decode_rt (gum_read_insn (code));
  slot += gum_decode_ldr_x_offset (gum_read_insn (code));
  code++;

  if (gum_is_add_imm_to_self (gum_read_insn (code), base_reg))
    code++;

  if (code == code_end ||
      !gum_is_indirect_jump_through (gum_read_insn (code), target_reg,
          base_reg))
  {
    return NULL;
  }

  return *((gpointer *) GSIZE_TO_POINTER (slot));
}

cs_insn *
gum_arm64_reader_disassemble_instruction_at (gconstpointer address)
{
  csh capstone;
  cs_insn * insn = NULL;

  cs_arch_register_arm64 ();
  cs_open (CS_ARCH_ARM64, GUM_DEFAULT_CS_ENDIAN, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);

  cs_disasm (capstone, address, 16, GPOINTER_TO_SIZE (address), 1, &insn);

  cs_close (&capstone);

  return insn;
}

static guint32
gum_read_insn (const guint32 * code)
{
  return GUINT32_FROM_LE (*code);
}

static gboolean
gum_is_bl_imm (guint32 insn)
{
  return (insn & ~GUM_INT26_MASK) == 0x94000000;
}

static gboolean
gum_is_bti (guint32 insn)
{
  return (insn & 0xffffff3f) == 0xd503241f;
}

static gboolean
gum_is_adrp_to_general_register (guint32 insn)
{
  return (insn & 0x9f000000) == 0x90000000 &&
      gum_decode_rd (insn) != GUM_ZR_OR_SP;
}

static GumAddress
gum_decode_adrp_page (guint32 insn,
                      GumAddress pc)
{
  guint32 immlo, immhi;
  gint64 pages;

  immlo = (insn >> 29) & 0x3;
  immhi = (insn >> 5) & 0x7ffff;
  pages = gum_sign_extend ((immhi << 2) | immlo, 21);

  return (pc & ~G_GUINT64_CONSTANT (0xfff)) + ((guint64) pages << 12);
}

static gboolean
gum_is_add_imm_to_self (guint32 insn,
                        guint reg)
{
  return (insn & 0xff800000) == 0x91000000 &&
      gum_decode_rd (insn) == reg &&
      gum_decode_rn (insn) == reg;
}

static guint64
gum_decode_add_imm (guint32 insn)
{
  guint64 imm;
  gboolean shifted;

  imm = (insn >> 10) & 0xfff;
  shifted = (insn & (1 << 22)) != 0;

  return shifted ? imm << 12 : imm;
}

static gboolean
gum_is_ldr_x_from_base (guint32 insn,
                        guint base_reg)
{
  return (insn & 0xffc00000) == 0xf9400000 &&
      gum_decode_rn (insn) == base_reg;
}

static guint
gum_decode_ldr_x_offset (guint32 insn)
{
  return ((insn >> 10) & 0xfff) * sizeof (guint64);
}

static gboolean
gum_is_indirect_jump_through (guint32 insn,
                              guint target_reg,
                              guint base_reg)
{
  if (gum_decode_rn (insn) != target_reg)
    return FALSE;

  return gum_is_br (insn) ||
      gum_is_braaz (insn) ||
      (gum_is_braa (insn) && gum_decode_pac_modifier (insn) == base_reg);
}

static gboolean
gum_is_br (guint32 insn)
{
  return (insn & 0xfffffc1f) == 0xd61f0000;
}

static gboolean
gum_is_braaz (guint32 insn)
{
  return (insn & 0xfffffc1f) == 0xd61f081f;
}

static gboolean
gum_is_braa (guint32 insn)
{
  return (insn & 0xfffffc00) == 0xd71f0800;
}

static guint
gum_decode_rd (guint32 insn)
{
  return insn & 0x1f;
}

static guint
gum_decode_rt (guint32 insn)
{
  return insn & 0x1f;
}

static guint
gum_decode_rn (guint32 insn)
{
  return (insn >> 5) & 0x1f;
}

static guint
gum_decode_pac_modifier (guint32 insn)
{
  return insn & 0x1f;
}

static gint64
gum_sign_extend (guint32 value,
                 guint width)
{
  guint shift = 64 - width;

  return ((gint64) ((guint64) value << shift)) >> shift;
}
