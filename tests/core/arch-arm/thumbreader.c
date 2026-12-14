/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumthumbreader.h"

#include "testutil.h"

#define TESTCASE(NAME) \
    void test_thumb_reader_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/ThumbReader", test_thumb_reader, NAME)

TESTLIST_BEGIN (thumbreader)
  TESTENTRY (indirect_jump_target_should_be_read_through_v4_veneer)
  TESTENTRY (indirect_jump_target_should_be_read_through_v4_pic_veneer)
  TESTENTRY (indirect_jump_target_should_be_read_through_v7_veneer)
  TESTENTRY (indirect_jump_target_should_be_read_through_v7_pic_veneer)
  TESTENTRY (movw_movt_without_branch_should_not_be_resolved)
TESTLIST_END ()

TESTCASE (indirect_jump_target_should_be_read_through_v4_veneer)
{
  const guint32 veneer[] = {
    GUINT32_TO_LE (0xe7fd4778),
    GUINT32_TO_LE (0xe51ff004),
    GUINT32_TO_LE (0x04000004),
  };

  g_assert_true (gum_thumb_reader_try_get_indirect_jump_target (
      (const guint8 *) veneer + 1) == GSIZE_TO_POINTER (0x04000004));
}

TESTCASE (indirect_jump_target_should_be_read_through_v4_pic_veneer)
{
  const guint32 veneer[] = {
    GUINT32_TO_LE (0xe7fd4778),
    GUINT32_TO_LE (0xe59fc000),
    GUINT32_TO_LE (0xe08cf00f),
    GUINT32_TO_LE (0x00001000),
  };

  g_assert_true (gum_thumb_reader_try_get_indirect_jump_target (
      (const guint8 *) veneer + 1) == (const guint8 *) veneer + 16 + 0x1000);
}

TESTCASE (indirect_jump_target_should_be_read_through_v7_veneer)
{
  const guint16 veneer[] = {
    GUINT16_TO_LE (0xf240), GUINT16_TO_LE (0x0c01),
    GUINT16_TO_LE (0xf2c0), GUINT16_TO_LE (0x4c00),
    GUINT16_TO_LE (0x4760),
  };

  g_assert_true (gum_thumb_reader_try_get_indirect_jump_target (
      (const guint8 *) veneer + 1) == GSIZE_TO_POINTER (0x04000001));
}

TESTCASE (indirect_jump_target_should_be_read_through_v7_pic_veneer)
{
  const guint16 veneer[] = {
    GUINT16_TO_LE (0xf64f), GUINT16_TO_LE (0x7cdd),
    GUINT16_TO_LE (0xf2c0), GUINT16_TO_LE (0x0c00),
    GUINT16_TO_LE (0x44fc),
    GUINT16_TO_LE (0x4760),
  };

  g_assert_true (gum_thumb_reader_try_get_indirect_jump_target (
      (const guint8 *) veneer + 1) == (const guint8 *) veneer + 12 + 0xffdd);
}

TESTCASE (movw_movt_without_branch_should_not_be_resolved)
{
  const guint16 code[] = {
    GUINT16_TO_LE (0xf240), GUINT16_TO_LE (0x0c01),
    GUINT16_TO_LE (0xf2c0), GUINT16_TO_LE (0x4c00),
    GUINT16_TO_LE (0x4770),
    GUINT16_TO_LE (0x4770),
  };

  g_assert_null (gum_thumb_reader_try_get_indirect_jump_target (
      (const guint8 *) code + 1));
}
