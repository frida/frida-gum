/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#if defined (HAVE_ARM64)
# include "arch-arm64/stalker-arm64-fixture.c"
#endif

#if defined (HAVE_ARM64)
# define CACHE_TEST_FUNC(NAME) test_arm64_stalker_ ## NAME
typedef TestArm64StalkerFixture TestCacheFixture;
#endif

#include "gumstalker-priv.h"
#include "testutil.h"
