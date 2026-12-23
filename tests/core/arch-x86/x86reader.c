/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumx86reader.h"

#include "gumx86writer.h"
#include "testutil.h"

#define TESTCASE(NAME) \
    void test_x86_reader_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/X86Reader", test_x86_reader, NAME)

TESTLIST_BEGIN (x86reader)
  TESTENTRY (indirect_jump_target_should_be_read_from_slot)
  TESTENTRY (indirect_jump_target_should_be_read_past_endbr)
  TESTENTRY (endbr_without_indirect_jump_should_not_be_resolved)
  TESTENTRY (far_jump_should_not_be_resolved)
TESTLIST_END ()

typedef struct _TestStub TestStub;

struct _TestStub
{
  guint8 code[32];
  gpointer slot;
};

TESTCASE (indirect_jump_target_should_be_read_from_slot)
{
  TestStub stub;
  GumX86Writer cw;

  gum_x86_writer_init (&cw, stub.code);
  gum_x86_writer_put_jmp_near_ptr (&cw, GUM_ADDRESS (&stub.slot));
  gum_x86_writer_clear (&cw);
  stub.slot = GSIZE_TO_POINTER (0x1234);

  GUM_ASSERT_CMPADDR (gum_x86_reader_try_get_indirect_jump_target (stub.code),
      ==, stub.slot);
}

TESTCASE (indirect_jump_target_should_be_read_past_endbr)
{
  TestStub stub;
  GumX86Writer cw;

  gum_x86_writer_init (&cw, stub.code);
  gum_x86_writer_put_endbr (&cw);
  gum_x86_writer_put_u8 (&cw, 0xf2);
  gum_x86_writer_put_jmp_near_ptr (&cw, GUM_ADDRESS (&stub.slot));
  gum_x86_writer_clear (&cw);
  stub.slot = GSIZE_TO_POINTER (0x1234);

  GUM_ASSERT_CMPADDR (gum_x86_reader_try_get_indirect_jump_target (stub.code),
      ==, stub.slot);
}

TESTCASE (endbr_without_indirect_jump_should_not_be_resolved)
{
  TestStub stub;
  GumX86Writer cw;

  gum_x86_writer_init (&cw, stub.code);
  gum_x86_writer_put_endbr (&cw);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_clear (&cw);

  g_assert_null (gum_x86_reader_try_get_indirect_jump_target (stub.code));
}

TESTCASE (far_jump_should_not_be_resolved)
{
  TestStub stub;
  GumX86Writer cw;
  guint8 * opcode_extension;

  gum_x86_writer_init (&cw, stub.code);
  gum_x86_writer_put_jmp_near_ptr (&cw, GUM_ADDRESS (&stub.slot));
  gum_x86_writer_clear (&cw);
  opcode_extension = &stub.code[1];
  *opcode_extension |= 0x08;
  stub.slot = GSIZE_TO_POINTER (0x1234);

  g_assert_null (gum_x86_reader_try_get_indirect_jump_target (stub.code));
}
