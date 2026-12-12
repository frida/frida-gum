/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_MODULE_PROSPERO_H__
#define __GUM_MODULE_PROSPERO_H__

#include "gummodule.h"

#define GUM_PROSPERO_MAX_MODULE_SEGMENTS 4

G_BEGIN_DECLS

typedef struct _GumProsperoModuleInfo GumProsperoModuleInfo;
typedef struct _GumProsperoModuleSegment GumProsperoModuleSegment;
typedef gboolean (* GumFoundProsperoModuleFunc) (int handle,
    const GumProsperoModuleInfo * info, gpointer user_data);

struct _GumProsperoModuleSegment
{
  gpointer base_address;
  guint32 size;
  gint32 prot;
};

struct _GumProsperoModuleInfo
{
  gsize size;
  gchar name[256];
  GumProsperoModuleSegment segments[GUM_PROSPERO_MAX_MODULE_SEGMENTS];
  guint32 num_segments;
  guint8 fingerprint[20];
};

G_GNUC_INTERNAL void _gum_prospero_enumerate_modules (
    GumFoundProsperoModuleFunc func, gpointer user_data);

G_GNUC_INTERNAL void _gum_prospero_module_enumerate_exports (
    const gchar * path, GumFoundExportFunc func, gpointer user_data);
G_GNUC_INTERNAL void _gum_prospero_module_enumerate_symbols (
    const gchar * path, GumFoundSymbolFunc func, gpointer user_data);
G_GNUC_INTERNAL void _gum_prospero_module_enumerate_sections (
    const gchar * path, GumFoundSectionFunc func, gpointer user_data);

G_END_DECLS

#endif
