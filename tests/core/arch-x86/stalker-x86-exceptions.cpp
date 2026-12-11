/*
 * Copyright (C) 2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include <glib.h>

extern "C"
{
  void test_check_bit (guint32 * val, guint8 bit);
  void test_set_bit (const char * func, guint32 * val, guint8 bit);
  void test_try_and_catch (guint32 * val);
  void test_try_and_dont_catch (guint32 * val);
  void test_try_and_catch_through_pointer (guint32 * val);
  void test_throw_test_exception (guint32 * val);
  void test_try_and_catch_through_nested_excluded (guint32 * val);
  void test_call_thrower_in_activation (guint32 * val);
  G_GNUC_NO_INLINE void test_reach_activation_target (guint32 * val);
  void test_activate_for_nested_throw (void);
}

class TestException;
class FakeException;
class TestResource;
class NestedResource;

static void test_try_and_catch_pp (guint32 * val);
static void test_try_and_dont_catch_pp (guint32 * val);
static void test_try_and_dont_catch_pp_2 (guint32 * val);
static void test_try_and_dont_catch_pp_3 (guint32 * val);

static void (* volatile test_thrower) (guint32 * val) =
    test_throw_test_exception;
static void (* volatile test_activating_thrower) (guint32 * val) =
    test_call_thrower_in_activation;

extern "C"
{
  void
  test_check_bit (guint32 * val,
                  guint8 bit)
  {
    g_assert_true ((*val & (1U << bit)) != 0);
    *val &= ~1U << bit;
  }

  void
  test_set_bit (const char * func,
                guint32 * val,
                guint8 bit)
  {
    if (g_test_verbose ())
      g_print ("\tFunc: %s, Set: %d\n", func, bit);

    *val |= 1U << bit;
  }

  void
  test_try_and_catch (guint32 * val)
  {
    test_try_and_catch_pp (val);
  }

  void
  test_try_and_dont_catch (guint32 * val)
  {
    test_try_and_dont_catch_pp (val);
  }
}

class TestException
{
};

class FakeException
{
};

class TestResource
{
public:
  TestResource (guint32 * val)
    : val (val)
  {
    test_set_bit ("TestResource", val, 0);
  }

  ~TestResource ()
  {
    test_set_bit ("TestResource", val, 1);
  }

private:
  guint32 * val;
};

class NestedResource
{
public:
  NestedResource (guint32 * val)
    : val (val)
  {
    test_set_bit ("NestedResource", val, 7);
  }

  ~NestedResource ()
  {
    test_set_bit ("NestedResource", val, 8);
  }

private:
  guint32 * val;
};

static void
test_try_and_catch_pp (guint32 * val)
{
  try
  {
    test_set_bit ("test_try_and_catch_pp", val, 0);

    throw TestException ();

    test_set_bit ("test_try_and_catch_pp", val, 1);
  }
  catch (TestException & ex)
  {
    test_set_bit ("test_try_and_catch_pp", val, 2);
  }

  test_set_bit ("test_try_and_catch_pp", val, 3);
}

static void
test_try_and_dont_catch_pp (guint32 * val)
{
  try
  {
    test_set_bit ("test_try_and_dont_catch_pp", val, 2);

    test_try_and_dont_catch_pp_2 (val);

    test_set_bit ("test_try_and_dont_catch_pp", val, 3);
  }
  catch (FakeException &)
  {
    test_set_bit ("test_try_and_dont_catch_pp", val, 4);
  }
  catch (TestException &)
  {
    test_set_bit ("test_try_and_dont_catch_pp", val, 5);
  }

  test_set_bit ("test_try_and_dont_catch_pp", val, 6);
}

static void
test_try_and_dont_catch_pp_2 (guint32 * val)
{
  TestResource x (val);

  try
  {
    test_set_bit ("test_try_and_dont_catch_pp_2", val, 7);

    test_try_and_dont_catch_pp_3 (val);

    test_set_bit ("test_try_and_dont_catch_pp_2", val, 8);
  }
  catch (FakeException &)
  {
    test_set_bit ("test_try_and_dont_catch_pp_2", val, 9);
  }

  test_set_bit ("test_try_and_dont_catch_pp_2", val, 10);
}

static void
test_try_and_dont_catch_pp_3 (guint32 * val)
{
  test_set_bit ("test_try_and_dont_catch_pp_3", val, 11);

  throw TestException ();

  test_set_bit ("test_try_and_dont_catch_pp_3", val, 12);
}

void
test_try_and_catch_through_pointer (guint32 * val)
{
  try
  {
    test_set_bit ("test_try_and_catch_through_pointer", val, 0);

    test_thrower (val);

    test_set_bit ("test_try_and_catch_through_pointer", val, 4);
  }
  catch (TestException &)
  {
    test_set_bit ("test_try_and_catch_through_pointer", val, 2);
  }

  test_set_bit ("test_try_and_catch_through_pointer", val, 3);
}

void
test_throw_test_exception (guint32 * val)
{
  test_set_bit ("test_throw_test_exception", val, 1);

  throw TestException ();
}

__attribute__ ((section (".stalked"))) void
test_try_and_catch_through_nested_excluded (guint32 * val)
{
  try
  {
    test_set_bit ("test_try_and_catch_through_nested_excluded", val, 0);

    test_activating_thrower (val);

    test_set_bit ("test_try_and_catch_through_nested_excluded", val, 4);
  }
  catch (TestException &)
  {
    test_set_bit ("test_try_and_catch_through_nested_excluded", val, 2);
  }

  test_set_bit ("test_try_and_catch_through_nested_excluded", val, 3);
}

void
test_call_thrower_in_activation (guint32 * val)
{
  NestedResource resource (val);

  test_activate_for_nested_throw ();
  test_reach_activation_target (val);

  test_thrower (val);

  test_set_bit ("test_call_thrower_in_activation", val, 5);
}

void
test_reach_activation_target (guint32 * val)
{
  test_set_bit ("test_reach_activation_target", val, 6);
}
