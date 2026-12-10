/*
 * Copyright (C) 2010-2017 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_ARM_RELOCATOR_H__
#define __GUM_ARM_RELOCATOR_H__

#include "gumarmwriter.h"

#include <capstone.h>

G_BEGIN_DECLS

typedef struct _GumArmRelocator GumArmRelocator;

struct _GumArmRelocator
{
  volatile gint ref_count;

  csh capstone;

  const guint8 * input_start;
  const guint8 * input_cur;
  GumAddress input_pc;
  cs_insn ** input_insns;
  GumArmWriter * output;

  guint inpos;
  guint outpos;

  gboolean eob;
  gboolean eoi;

  arm_reg scratch_regs[16];
  guint n_scratch_regs;
  guint16 clobbered_regs;
};

GUM_API GumArmRelocator * gum_arm_relocator_new (gconstpointer input_code,
    GumArmWriter * output);
GUM_API GumArmRelocator * gum_arm_relocator_ref (GumArmRelocator * relocator);
GUM_API void gum_arm_relocator_unref (GumArmRelocator * relocator);

GUM_API void gum_arm_relocator_init (GumArmRelocator * relocator,
    gconstpointer input_code, GumArmWriter * output);
GUM_API void gum_arm_relocator_clear (GumArmRelocator * relocator);

GUM_API void gum_arm_relocator_reset (GumArmRelocator * relocator,
    gconstpointer input_code, GumArmWriter * output);
GUM_API void gum_arm_relocator_set_scratch_regs (GumArmRelocator * self,
    const arm_reg * regs, guint n_regs);
GUM_API guint16 gum_arm_relocator_get_clobbered_regs (GumArmRelocator * self);

GUM_API guint gum_arm_relocator_read_one (GumArmRelocator * self,
    const cs_insn ** instruction);

GUM_API cs_insn * gum_arm_relocator_peek_next_write_insn (
    GumArmRelocator * self);
GUM_API gpointer gum_arm_relocator_peek_next_write_source (
    GumArmRelocator * self);
GUM_API void gum_arm_relocator_skip_one (GumArmRelocator * self);
GUM_API gboolean gum_arm_relocator_write_one (GumArmRelocator * self);
GUM_API void gum_arm_relocator_write_all (GumArmRelocator * self);

GUM_API gboolean gum_arm_relocator_eob (GumArmRelocator * self);
GUM_API gboolean gum_arm_relocator_eoi (GumArmRelocator * self);

GUM_API gboolean gum_arm_relocator_can_relocate (gpointer address,
    guint min_bytes, guint * maximum);
GUM_API guint gum_arm_relocator_relocate (gpointer from, guint min_bytes,
    gpointer to);

G_END_DECLS

#endif
