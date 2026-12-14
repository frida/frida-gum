/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumarmreader.h"

#include "testutil.h"

#define TESTCASE(NAME) \
    void test_arm_reader_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/ArmReader", test_arm_reader, NAME)

TESTLIST_BEGIN (armreader)
  TESTENTRY (indirect_jump_target_should_be_read_through_plt_entry)
  TESTENTRY (indirect_jump_target_should_be_read_through_long_plt_entry)
  TESTENTRY (indirect_jump_target_should_be_read_through_lld_long_plt_entry)
  TESTENTRY (indirect_jump_target_should_be_read_through_veneer)
  TESTENTRY (indirect_jump_target_should_be_read_through_v4_veneer)
  TESTENTRY (indirect_jump_target_should_be_read_through_pic_veneer)
  TESTENTRY (indirect_jump_target_should_be_read_through_pic_bx_veneer)
  TESTENTRY (indirect_jump_target_should_be_read_through_v4_pic_veneer)
  TESTENTRY (add_without_indirect_jump_should_not_be_resolved)
TESTLIST_END ()

#define TEST_SLOT_DISTANCE 0x10122c
#define TEST_TARGET GSIZE_TO_POINTER (0x1234)

typedef struct _TestPltEntry TestPltEntry;

struct _TestPltEntry
{
  guint32 * code;
  gsize slot_offset;
  gsize size;
};

static void test_plt_entry_init (TestPltEntry * entry);
static void test_plt_entry_put (TestPltEntry * entry, guint index,
    guint32 insn);
static void test_plt_entry_clear (TestPltEntry * entry);

TESTCASE (indirect_jump_target_should_be_read_through_plt_entry)
{
  TestPltEntry entry;
  gsize offset;

  test_plt_entry_init (&entry);
  offset = entry.slot_offset - 8;
  test_plt_entry_put (&entry, 0, 0xe28fc600 | ((offset >> 20) & 0xff));
  test_plt_entry_put (&entry, 1, 0xe28cca00 | ((offset >> 12) & 0xff));
  test_plt_entry_put (&entry, 2, 0xe5bcf000 | (offset & 0xfff));

  g_assert_true (gum_arm_reader_try_get_indirect_jump_target (entry.code) ==
      TEST_TARGET);

  test_plt_entry_clear (&entry);
}

TESTCASE (indirect_jump_target_should_be_read_through_long_plt_entry)
{
  TestPltEntry entry;
  gsize offset;

  test_plt_entry_init (&entry);
  offset = entry.slot_offset - 8;
  test_plt_entry_put (&entry, 0, 0xe28fc200 | ((offset >> 28) & 0xf));
  test_plt_entry_put (&entry, 1, 0xe28cc600 | ((offset >> 20) & 0xff));
  test_plt_entry_put (&entry, 2, 0xe28cca00 | ((offset >> 12) & 0xff));
  test_plt_entry_put (&entry, 3, 0xe5bcf000 | (offset & 0xfff));

  g_assert_true (gum_arm_reader_try_get_indirect_jump_target (entry.code) ==
      TEST_TARGET);

  test_plt_entry_clear (&entry);
}

TESTCASE (indirect_jump_target_should_be_read_through_lld_long_plt_entry)
{
  TestPltEntry entry;

  test_plt_entry_init (&entry);
  test_plt_entry_put (&entry, 0, 0xe59fc004);
  test_plt_entry_put (&entry, 1, 0xe08cc00f);
  test_plt_entry_put (&entry, 2, 0xe59cf000);
  test_plt_entry_put (&entry, 3, entry.slot_offset - 12);

  g_assert_true (gum_arm_reader_try_get_indirect_jump_target (entry.code) ==
      TEST_TARGET);

  test_plt_entry_clear (&entry);
}

TESTCASE (indirect_jump_target_should_be_read_through_veneer)
{
  const guint32 veneer[] = {
    GUINT32_TO_LE (0xe51ff004),
    GUINT32_TO_LE (0x04000001),
  };

  g_assert_true (gum_arm_reader_try_get_indirect_jump_target (veneer) ==
      GSIZE_TO_POINTER (0x04000001));
}

TESTCASE (indirect_jump_target_should_be_read_through_v4_veneer)
{
  const guint32 veneer[] = {
    GUINT32_TO_LE (0xe59fc000),
    GUINT32_TO_LE (0xe12fff1c),
    GUINT32_TO_LE (0x04000001),
  };

  g_assert_true (gum_arm_reader_try_get_indirect_jump_target (veneer) ==
      GSIZE_TO_POINTER (0x04000001));
}

TESTCASE (indirect_jump_target_should_be_read_through_pic_veneer)
{
  const guint32 veneer[] = {
    GUINT32_TO_LE (0xe59fc000),
    GUINT32_TO_LE (0xe08ff00c),
    GUINT32_TO_LE (0x00001000),
  };

  g_assert_true (gum_arm_reader_try_get_indirect_jump_target (veneer) ==
      (const guint8 *) veneer + 12 + 0x1000);
}

TESTCASE (indirect_jump_target_should_be_read_through_pic_bx_veneer)
{
  const guint32 veneer[] = {
    GUINT32_TO_LE (0xe59fc004),
    GUINT32_TO_LE (0xe08fc00c),
    GUINT32_TO_LE (0xe12fff1c),
    GUINT32_TO_LE (0xfffff001),
  };

  g_assert_true (gum_arm_reader_try_get_indirect_jump_target (veneer) ==
      (const guint8 *) veneer + 12 - 0xfff);
}

TESTCASE (indirect_jump_target_should_be_read_through_v4_pic_veneer)
{
  const guint32 veneer[] = {
    GUINT32_TO_LE (0xe59fc000),
    GUINT32_TO_LE (0xe08cf00f),
    GUINT32_TO_LE (0x00001000),
  };

  g_assert_true (gum_arm_reader_try_get_indirect_jump_target (veneer) ==
      (const guint8 *) veneer + 12 + 0x1000);
}

TESTCASE (add_without_indirect_jump_should_not_be_resolved)
{
  TestPltEntry entry;

  test_plt_entry_init (&entry);
  test_plt_entry_put (&entry, 0, 0xe28fc600);
  test_plt_entry_put (&entry, 1, 0xe12fff1e);

  g_assert_null (gum_arm_reader_try_get_indirect_jump_target (entry.code));

  test_plt_entry_clear (&entry);
}

static void
test_plt_entry_init (TestPltEntry * entry)
{
  gsize page_size;

  page_size = gum_query_page_size ();

  entry->slot_offset = TEST_SLOT_DISTANCE;
  entry->size = GUM_ALIGN_SIZE (entry->slot_offset + sizeof (gpointer),
      page_size);
  entry->code = gum_memory_allocate (NULL, entry->size, page_size,
      GUM_PAGE_RW);

  *((gpointer *) ((guint8 *) entry->code + entry->slot_offset)) = TEST_TARGET;
}

static void
test_plt_entry_put (TestPltEntry * entry,
                    guint index,
                    guint32 insn)
{
  entry->code[index] = GUINT32_TO_LE (insn);
}

static void
test_plt_entry_clear (TestPltEntry * entry)
{
  gum_memory_free (entry->code, entry->size);
}
