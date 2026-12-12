/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gummoduleregistry-elf.h"

#include "gummodule-elf.h"
#include "gummodule-prospero.h"

#include <dlfcn.h>
#include <ps5/kernel.h>
#include <unistd.h>

#define GUM_MAX_MODULE_PATH 1024
#define GUM_MAX_REDIRECT_SIZE 16

typedef struct _GumEnumerateModulesContext GumEnumerateModulesContext;

struct _GumEnumerateModulesContext
{
  GumFoundModuleFunc func;
  gpointer user_data;
};

extern int kernel_dynlib_path (pid_t pid, uint32_t handle, char * buffer,
    size_t size);
extern int sceKernelLoadStartModule (const char * path, gsize argc,
    const void * argv, guint32 flags, const void * options, int * result);
extern int sceKernelStopUnloadModule (int handle, gsize argc,
    const void * argv, guint32 flags, const void * options, int * result);

static gboolean gum_emit_module (int handle, const GumProsperoModuleInfo * info,
    gpointer user_data);
static const gchar * gum_query_module_path (int handle,
    const GumProsperoModuleInfo * info, gchar * buffer);
static gpointer gum_create_module_handle (GumNativeModule * module,
    gpointer user_data);

static void gum_compute_module_range (const GumProsperoModuleInfo * info,
    GumMemoryRange * range);

void
_gum_module_registry_enumerate_loaded_modules (GumFoundModuleFunc func,
                                               gpointer user_data)
{
  GumEnumerateModulesContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;

  _gum_prospero_enumerate_modules (gum_emit_module, &ctx);
}

static gboolean
gum_emit_module (int handle,
                 const GumProsperoModuleInfo * info,
                 gpointer user_data)
{
  GumEnumerateModulesContext * ctx = user_data;
  gchar path[GUM_MAX_MODULE_PATH];
  GumMemoryRange range;
  GumNativeModule * module;
  gboolean carry_on;

  gum_compute_module_range (info, &range);

  module = _gum_native_module_make (gum_query_module_path (handle, info, path),
      &range, gum_create_module_handle, NULL, NULL, (GDestroyNotify) dlclose);

  carry_on = ctx->func (GUM_MODULE (module), ctx->user_data);

  g_object_unref (module);

  return carry_on;
}

static const gchar *
gum_query_module_path (int handle,
                       const GumProsperoModuleInfo * info,
                       gchar * buffer)
{
  if (kernel_dynlib_path (getpid (), handle, buffer, GUM_MAX_MODULE_PATH) != 0)
    return info->name;

  return buffer;
}

static gpointer
gum_create_module_handle (GumNativeModule * module,
                          gpointer user_data)
{
  return dlopen (module->path, RTLD_LAZY);
}

void
_gum_module_registry_enumerate_rtld_notifiers (GumFoundRtldNotifierFunc func,
                                               gpointer user_data)
{
  GumRtldNotifierDetails notifier;

  notifier.point_cut = GUM_POINT_LEAVE;

  notifier.location = GUM_FUNCPTR_TO_POINTER (sceKernelLoadStartModule);
  gum_ensure_code_readable (notifier.location, GUM_MAX_REDIRECT_SIZE);
  func (&notifier, user_data);

  notifier.location = GUM_FUNCPTR_TO_POINTER (sceKernelStopUnloadModule);
  gum_ensure_code_readable (notifier.location, GUM_MAX_REDIRECT_SIZE);
  func (&notifier, user_data);
}

void
_gum_module_registry_handle_rtld_notification (GumSynchronizeModulesFunc sync,
                                               GumInvocationContext * ic)
{
  sync ();
}

static void
gum_compute_module_range (const GumProsperoModuleInfo * info,
                          GumMemoryRange * range)
{
  GumAddress lowest, highest;
  guint32 i;

  lowest = G_MAXUINT64;
  highest = 0;

  for (i = 0; i != info->num_segments; i++)
  {
    const GumProsperoModuleSegment * segment = &info->segments[i];
    GumAddress start = GUM_ADDRESS (segment->base_address);

    lowest = MIN (lowest, start);
    highest = MAX (highest, start + segment->size);
  }

  range->base_address = lowest;
  range->size = highest - lowest;
}
