/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalker-priv.h"

#if defined (HAVE_I386)
# include "arch-x86/stalker-x86-fixture.c"
#elif defined (HAVE_ARM)
# include "arch-arm/stalker-arm-fixture.c"
#elif defined (HAVE_ARM64)
# include "arch-arm64/stalker-arm64-fixture.c"
#endif

#if defined (HAVE_I386)
# define CACHE_TEST_FUNC(NAME) test_stalker_ ## NAME
typedef TestStalkerFixture TestCacheFixture;
#elif defined (HAVE_ARM)
# define CACHE_TEST_FUNC(NAME) test_arm_stalker_ ## NAME
typedef TestArmStalkerFixture TestCacheFixture;
#elif defined (HAVE_ARM64)
# define CACHE_TEST_FUNC(NAME) test_arm64_stalker_ ## NAME
typedef TestArm64StalkerFixture TestCacheFixture;
#endif

#include "testutil.h"
