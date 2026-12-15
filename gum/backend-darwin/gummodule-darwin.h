/*
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_MODULE_DARWIN_H__
#define __GUM_MODULE_DARWIN_H__

#include "gummodule.h"
#include "gum/gumdarwinmoduleresolver.h"

G_BEGIN_DECLS

#define GUM_TYPE_NATIVE_MODULE (gum_native_module_get_type ())
G_DECLARE_FINAL_TYPE (GumNativeModule, gum_native_module, GUM, NATIVE_MODULE,
                      GObject)

G_GNUC_INTERNAL GumNativeModule * _gum_native_module_make (const gchar * path,
    const GumMemoryRange * range, GumDarwinModuleResolver * resolver);

G_GNUC_INTERNAL void _gum_native_module_detach_resolver (
    GumNativeModule * self);

G_GNUC_INTERNAL GumMachoModule * _gum_native_module_get_macho_module (
    GumNativeModule * self);
G_GNUC_INTERNAL GArray * _gum_native_module_get_function_starts (
    GumNativeModule * self);

G_END_DECLS

#endif
