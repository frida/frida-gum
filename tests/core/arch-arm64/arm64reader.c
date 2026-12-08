/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumarm64reader.h"

#include "gumarm64writer.h"
#include "testutil.h"

#define TESTCASE(NAME) \
    void test_arm64_reader_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/Arm64Reader", test_arm64_reader, NAME)

TESTLIST_BEGIN (arm64reader)
  TESTENTRY (relative_jump_target_should_be_read_from_b)
  TESTENTRY (auth_stub_should_not_be_read_as_relative_jump)
  TESTENTRY (indirect_jump_target_should_be_read_through_mach_o_stub)
  TESTENTRY (indirect_jump_target_should_be_read_through_auth_stub)
  TESTENTRY (indirect_jump_target_should_be_read_through_plt_entry)
  TESTENTRY (indirect_jump_target_should_be_read_through_braaz)
  TESTENTRY (indirect_jump_target_should_be_read_past_add_before_and_after)
  TESTENTRY (load_without_indirect_jump_should_not_be_resolved)
  TESTENTRY (code_not_starting_with_adrp_should_not_be_resolved)
  TESTENTRY (load_from_other_register_should_not_be_resolved)
  TESTENTRY (jump_through_other_register_should_not_be_resolved)
  TESTENTRY (braa_with_other_modifier_should_not_be_resolved)
  TESTENTRY (stub_longer_than_five_instructions_should_not_be_resolved)
TESTLIST_END ()

#define TEST_BTI_C 0xd503245f
#define TEST_BRAA_X16_X16 0xd71f0a10
#define TEST_BRAA_X16_X17 0xd71f0a11
#define TEST_BRAAZ_X16 0xd61f0a1f

typedef struct _TestStub TestStub;

struct _TestStub
{
  guint32 code[8];
  gpointer slot;
  GumArm64Writer cw;
  GumAddress slot_page;
  guint slot_offset;
};

static void test_stub_init (TestStub * stub);
static void test_stub_clear (TestStub * stub);

TESTCASE (relative_jump_target_should_be_read_from_b)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_b_imm (&stub.cw, GUM_ADDRESS (stub.code) + 0x40);
  test_stub_clear (&stub);

  GUM_ASSERT_CMPADDR (
      gum_arm64_reader_try_get_relative_jump_target (stub.code), ==,
      (guint8 *) stub.code + 0x40);
}

TESTCASE (auth_stub_should_not_be_read_as_relative_jump)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X17,
      stub.slot_page);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X17, stub.slot_offset);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X17, 0);
  gum_arm64_writer_put_instruction (&stub.cw, TEST_BRAA_X16_X17);
  test_stub_clear (&stub);

  g_assert_null (gum_arm64_reader_try_get_relative_jump_target (stub.code));
}

TESTCASE (indirect_jump_target_should_be_read_through_mach_o_stub)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X16,
      stub.slot_page);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X16, stub.slot_offset);
  gum_arm64_writer_put_br_reg (&stub.cw, ARM64_REG_X16);
  test_stub_clear (&stub);

  GUM_ASSERT_CMPADDR (
      gum_arm64_reader_try_get_indirect_jump_target (stub.code), ==,
      stub.slot);
}

TESTCASE (indirect_jump_target_should_be_read_through_auth_stub)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X17,
      stub.slot_page);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X17, stub.slot_offset);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X17, 0);
  gum_arm64_writer_put_instruction (&stub.cw, TEST_BRAA_X16_X17);
  test_stub_clear (&stub);

  GUM_ASSERT_CMPADDR (
      gum_arm64_reader_try_get_indirect_jump_target (stub.code), ==,
      stub.slot);
}

TESTCASE (indirect_jump_target_should_be_read_through_plt_entry)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_instruction (&stub.cw, TEST_BTI_C);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X16,
      stub.slot_page);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X16, stub.slot_offset);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X16, stub.slot_offset);
  gum_arm64_writer_put_br_reg (&stub.cw, ARM64_REG_X17);
  test_stub_clear (&stub);

  GUM_ASSERT_CMPADDR (
      gum_arm64_reader_try_get_indirect_jump_target (stub.code), ==,
      stub.slot);
}

TESTCASE (indirect_jump_target_should_be_read_through_braaz)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X17,
      stub.slot_page);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X17, stub.slot_offset);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X17, 0);
  gum_arm64_writer_put_instruction (&stub.cw, TEST_BRAAZ_X16);
  test_stub_clear (&stub);

  GUM_ASSERT_CMPADDR (
      gum_arm64_reader_try_get_indirect_jump_target (stub.code), ==,
      stub.slot);
}

TESTCASE (indirect_jump_target_should_be_read_past_add_before_and_after)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X17,
      stub.slot_page);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X17, stub.slot_offset);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X17, 0);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X17, 8);
  gum_arm64_writer_put_br_reg (&stub.cw, ARM64_REG_X16);
  test_stub_clear (&stub);

  GUM_ASSERT_CMPADDR (
      gum_arm64_reader_try_get_indirect_jump_target (stub.code), ==,
      stub.slot);
}

TESTCASE (load_without_indirect_jump_should_not_be_resolved)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X16,
      stub.slot_page);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X16, stub.slot_offset);
  gum_arm64_writer_put_ret (&stub.cw);
  test_stub_clear (&stub);

  g_assert_null (gum_arm64_reader_try_get_indirect_jump_target (stub.code));
}

TESTCASE (code_not_starting_with_adrp_should_not_be_resolved)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_nop (&stub.cw);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X16,
      stub.slot_page);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X16, stub.slot_offset);
  gum_arm64_writer_put_br_reg (&stub.cw, ARM64_REG_X16);
  test_stub_clear (&stub);

  g_assert_null (gum_arm64_reader_try_get_indirect_jump_target (stub.code));
}

TESTCASE (load_from_other_register_should_not_be_resolved)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X16,
      stub.slot_page);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X17, stub.slot_offset);
  gum_arm64_writer_put_br_reg (&stub.cw, ARM64_REG_X16);
  test_stub_clear (&stub);

  g_assert_null (gum_arm64_reader_try_get_indirect_jump_target (stub.code));
}

TESTCASE (jump_through_other_register_should_not_be_resolved)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X16,
      stub.slot_page);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X16, stub.slot_offset);
  gum_arm64_writer_put_br_reg (&stub.cw, ARM64_REG_X16);
  test_stub_clear (&stub);

  g_assert_null (gum_arm64_reader_try_get_indirect_jump_target (stub.code));
}

TESTCASE (braa_with_other_modifier_should_not_be_resolved)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X17,
      stub.slot_page);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X17, stub.slot_offset);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X17, 0);
  gum_arm64_writer_put_instruction (&stub.cw, TEST_BRAA_X16_X16);
  test_stub_clear (&stub);

  g_assert_null (gum_arm64_reader_try_get_indirect_jump_target (stub.code));
}

TESTCASE (stub_longer_than_five_instructions_should_not_be_resolved)
{
  TestStub stub;

  test_stub_init (&stub);
  gum_arm64_writer_put_instruction (&stub.cw, TEST_BTI_C);
  gum_arm64_writer_put_adrp_reg_address (&stub.cw, ARM64_REG_X17,
      stub.slot_page);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X17, stub.slot_offset);
  gum_arm64_writer_put_ldr_reg_reg_offset (&stub.cw, ARM64_REG_X16,
      ARM64_REG_X17, 0);
  gum_arm64_writer_put_add_reg_reg_imm (&stub.cw, ARM64_REG_X17,
      ARM64_REG_X17, 8);
  gum_arm64_writer_put_br_reg (&stub.cw, ARM64_REG_X16);
  test_stub_clear (&stub);

  g_assert_null (gum_arm64_reader_try_get_indirect_jump_target (stub.code));
}

static void
test_stub_init (TestStub * stub)
{
  gum_arm64_writer_init (&stub->cw, stub->code);
  stub->cw.ptrauth_support = GUM_PTRAUTH_UNSUPPORTED;

  stub->slot = GSIZE_TO_POINTER (0x1234);
  stub->slot_page = GUM_ADDRESS (&stub->slot) & ~G_GUINT64_CONSTANT (0xfff);
  stub->slot_offset = GPOINTER_TO_SIZE (&stub->slot) & 0xfff;
}

static void
test_stub_clear (TestStub * stub)
{
  gum_arm64_writer_flush (&stub->cw);
  gum_arm64_writer_clear (&stub->cw);
}
