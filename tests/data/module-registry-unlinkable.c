/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

int gum_module_registry_dependency_function (void);
int gum_module_registry_missing_function (void);

int
gum_module_registry_unlinkable_function (void)
{
  return gum_module_registry_dependency_function () +
      gum_module_registry_missing_function ();
}
