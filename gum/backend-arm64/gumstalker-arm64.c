/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2017 Antonio Ken Iannillo <ak.iannillo@gmail.com>
 * Copyright (C) 2019 John Coates <john@johncoates.dev>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024 Alex Soler <asoler@nowsecure.com>
 * Copyright (C) 2024 Sai Cao <1665673333@qq.com>
 * Copyright (C) 2026 Christopher Pruijsen <christopher.pruijsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalker.h"

#include "gum-init.h"
#include "gumarm64reader.h"
#include "gumarm64relocator.h"
#include "gumarm64writer.h"
#include "gummemory-priv.h"
#include "gummemory.h"
#include "gumspinlock.h"
#include "gumstalker-arm64-priv.h"
#include "gumstalker-priv.h"
#ifdef GUM_HAVE_STALKER_CACHE
# include "gumstalkercache-priv.h"
#endif
#include "gumtls.h"
#include "gumunwindbroker.h"

#ifdef HAVE_PTRAUTH
# include <ptrauth.h>
#endif
#ifdef GUM_HAVE_STALKER_CACHE
# include "gummetalhash.h"
# include "gumstalkercache.h"
#endif
#ifdef HAVE_LINUX
# include "guminterceptor.h"
#endif

#include <stdlib.h>
#include <string.h>
#ifdef HAVE_WINDOWS
# include <windows.h>
#endif
#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
# include <pthread.h>
#endif
#ifdef HAVE_LINUX
# include <unwind.h>
# include <sys/syscall.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif

#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
# define GUM_HAVE_UNWIND_PC_TRANSLATION 1
#endif

#define GUM_STALKER_STACK_SIZE (256 * 1024)
#define GUM_SCRATCH_SPILL_COUNT (ARM64_REG_X28 - ARM64_REG_X0 + 1)
#define GUM_USER_DATA_REG_BOTTOM ARM64_REG_X23
#define PROLOG_SAVED_X19_OFFSET 0
#define PROLOG_SAVED_X20_OFFSET 8
#define PROLOG_SAVED_LR_OFFSET 16
#define PROLOG_SAVED_SP_OFFSET 32
#define PROLOG_SAVED_CTX_OFFSET 40
#define GUM_SCRATCH_REG_BOTTOM ARM64_REG_X21
#define GUM_SCRATCH_REG_TOP ARM64_REG_X28
#define GUM_SCRATCH_REG_COUNT \
    (GUM_SCRATCH_REG_TOP - GUM_SCRATCH_REG_BOTTOM + 1)
#define GUM_CODE_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC  (320 * 1024)
#define GUM_POOL_SLAB_SIZE_INITIAL  (64 * 1024)
#define GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC  (256 * 1024)
#define GUM_SLOW_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC  (768 * 1024)
#define GUM_LITERAL_MAX_DISTANCE    (1024 * 1024)
#define GUM_DATA_SLAB_SIZE_INITIAL  (GUM_CODE_SLAB_SIZE_INITIAL / 5)
#define GUM_DATA_SLAB_SIZE_DYNAMIC  (4 * 1024 * 1024 / 5)
#define GUM_SCRATCH_SLAB_SIZE       16384
#define GUM_DIRECT_BRANCH_REACH     (128 * 1024 * 1024)
#define GUM_SHARED_CODE_RANGE_SIZE  GUM_DIRECT_BRANCH_REACH
#define GUM_PRIVATE_CODE_RANGE_SIZE (32 * 1024 * 1024)
#define GUM_EXEC_BLOCK_MIN_CAPACITY 2048
#define GUM_STALKER_BLOCK_WORST_CASE_CAPACITY (64 * 1024)
#define GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY (32 * 1024)
#define GUM_DATA_BLOCK_MIN_CAPACITY (sizeof (GumExecBlock) + 1024)
#define GUM_STALKER_CODE_ALIGNMENT         4
#define GUM_STALKER_BRANCH_TARGET_SHIFT    2
#define GUM_STALKER_SLOT_ALIGNMENT         8
#define GUM_STALKER_TAG_EXCLUDED_CALL(t)   ((guint8 *) (t) + 1)
#define GUM_STALKER_CPU_TYPE               GUM_CPU_ARM64
#define GUM_STALKER_CODE_VERSION           1
#define GUM_STALKER_N_HELPERS              5
#define GUM_STALKER_N_INVALIDATORS         1
#define GUM_STALKER_FIRST_INVALIDATOR      GUM_HELPER_INVALIDATOR
#define GUM_STALKER_TRAMPOLINE_SIZE        16
#define GUM_STALKER_FAR_LINK_STUB_MAX_SIZE 64
#define GUM_STALKER_BODY_OFFSET            GUM_RESTORATION_PROLOG_SIZE
#define GUM_STALKER_ENTRY_FIELD_OFFSET     GUM_RESTORATION_PROLOG_SIZE

#if defined (HAVE_WINDOWS)
# define GUM_LOAD_CURRENT_CTX_SIZE         8
# define GUM_PREFERRED_EXEC_CTX_KEY        63
# define GUM_EXEC_CTX_KEY_LIMIT            TLS_MINIMUM_AVAILABLE
# define GUM_TEB_TLS_SLOTS_OFFSET          0x1480
#elif defined (HAVE_DARWIN)
# define GUM_LOAD_CURRENT_CTX_SIZE         16
# define GUM_PREFERRED_EXEC_CTX_KEY        700
# define GUM_EXEC_CTX_KEY_LIMIT            G_MAXUINT
#elif defined (HAVE_GLIBC)
# define GUM_LOAD_CURRENT_CTX_SIZE         16
# define GUM_PREFERRED_EXEC_CTX_KEY        31
# define GUM_EXEC_CTX_KEY_LIMIT            32
# define GUM_SUB_IMM_LIMIT                 4096
#elif defined (HAVE_ANDROID)
# define GUM_LOAD_CURRENT_CTX_SIZE         16
# define GUM_PREFERRED_EXEC_CTX_KEY        128
# define GUM_EXEC_CTX_KEY_LIMIT            G_MAXUINT
# define GUM_BIONIC_TLS_SLOT_OFFSET        (-8)
# define GUM_BIONIC_TLS_SEARCH_SIZE        4096
#else
# define GUM_LOAD_CURRENT_CTX_SIZE         4
#endif
#ifdef HAVE_ANDROID
# define GUM_TLS_KEY_INDEX(k)              ((guint) ((k) & 0x7fffffff))
#else
# define GUM_TLS_KEY_INDEX(k)              ((guint) (k))
#endif
#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
# define GUM_TLS_KEY_DATA_STRIDE     16
# define GUM_TLS_KEY_SENTINEL        G_GUINT64_CONSTANT (0x5e17e1a1c0de0001)
# define GUM_TLS_HELPER_KEY_SENTINEL G_GUINT64_CONSTANT (0x5e17e1a1c0de0002)
#endif

#define GUM_EXEC_CTX_COOKIE                G_GUINT64_CONSTANT (0xffffffffff0000)
#define GUM_RESTORATION_PROLOG_SIZE        (GUM_LOAD_CURRENT_CTX_SIZE + 8)
#define GUM_LATE_LINK_STUB_MAX_SIZE        64
#define GUM_EXCLUSIVE_ACCESS_MAX_DEPTH     8

#define GUM_INSTRUCTION_OFFSET_NONE (-1)

#define GUM_CACHED_BLOCK_FORMAT_VERSION 12
#define GUM_CACHED_BLOCK_MAX_UNITS      32
#define GUM_CACHED_BLOCK_MAX_REGIONS    32
#define GUM_CACHE_CONSTANT_LIMIT        (1024 * 1024)
#define GUM_CACHED_BLOCK_NO_CALLOUT     G_MAXUINT32
#define GUM_N_CODE_PARTS                3
#define GUM_CACHE_IMAGE_MAGIC           0x6d696773
#define GUM_CACHE_IMAGE_FORMAT_VERSION  12
#define GUM_CACHE_IMAGE_PAGE_SIZE       (16 * 1024)
#define GUM_CACHE_IMAGE_MAX_UNITS       64
#define GUM_CACHE_IMAGE_MAX_REGIONS     64
#define GUM_CACHE_SLOT_SIZE             GLIB_SIZEOF_VOID_P
#define GUM_CACHE_N_SLOT_KINDS          (GUM_CACHED_FIXUP_N_TARGETS * 2)
#define GUM_CACHE_SLOT_KIND(target, form) \
    (((target) << 1) | ((form) == GUM_CACHED_FIXUP_FORM_SIGNED_SLOT))
#define GUM_CACHE_SLOT_KIND_TARGET(kind) ((kind) >> 1)
#define GUM_CACHE_SLOT_KIND_IS_SIGNED(kind) (((kind) & 1) != 0)
#define GUM_LDR_X22_LITERAL             0x58000016
#define GUM_LDR_X16_LITERAL             0x58000010
#define GUM_ADRP_X17                    0x90000011
#define GUM_LDR_X17_X17_OFFSET          0xf9400231
#define GUM_B_IMM                       0x14000000
#define GUM_NOP                         0xd503201f
#define GUM_STLR_W17_X16                0x889ffe11

#define GUM_STALKER_LOCK(o) g_mutex_lock (&(o)->mutex)
#define GUM_STALKER_UNLOCK(o) g_mutex_unlock (&(o)->mutex)

typedef guint GumCodeWriteMode;
typedef enum _GumSuccession GumSuccession;
typedef struct _GumInfectContext GumInfectContext;
typedef struct _GumDisinfectContext GumDisinfectContext;
typedef struct _GumActivation GumActivation;
typedef struct _GumCallProbe GumCallProbe;
#ifdef GUM_HAVE_STALKER_CACHE
typedef struct _GumCodeReference GumCodeReference;
typedef guint GumCodeReferenceKind;
typedef struct _GumBlockRecorder GumBlockRecorder;
#endif

typedef struct _GumExecCtx GumExecCtx;
typedef struct _GumExecCtxSlotLayout GumExecCtxSlotLayout;
typedef struct _GumExecCtxSlot GumExecCtxSlot;
#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
typedef struct _GumTlsKeyData GumTlsKeyData;
#endif
typedef struct _GumCodeStoreKey GumCodeStoreKey;
typedef struct _GumAddressMap GumAddressMap;
typedef struct _GumAddressMapEntry GumAddressMapEntry;
typedef struct _GumCodeStoreWriters GumCodeStoreWriters;
typedef struct _GumCodeStore GumCodeStore;
typedef struct _GumPendingActivation GumPendingActivation;
typedef struct _GumStoreRange GumStoreRange;
typedef void (* GumExecHelperWriteFunc) (GumExecCtx * ctx, GumArm64Writer * cw);
typedef struct _GumExecBlock GumExecBlock;
typedef guint GumExecBlockFlags;
typedef guint GumFieldWriteMode;
typedef struct _GumCodeWriteBatch GumCodeWriteBatch;
typedef gpointer (* GumExecCtxReplaceCurrentBlockFunc) (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn);

typedef struct _GumCodeSlab GumCodeSlab;
typedef struct _GumSlowSlab GumSlowSlab;
typedef struct _GumDataSlab GumDataSlab;
typedef struct _GumSlab GumSlab;

typedef guint GumPrologType;
typedef guint GumCodeContext;
typedef guint GumIteratorState;
typedef struct _GumGeneratorContext GumGeneratorContext;
typedef struct _GumCalloutEntry GumCalloutEntry;
typedef struct _GumInstruction GumInstruction;
typedef struct _GumBranchTarget GumBranchTarget;
typedef struct _GumIcEntry GumIcEntry;

typedef guint GumVirtualizationRequirements;
typedef guint GumBackpatchType;
typedef guint GumInlineCacheFallback;

typedef struct _GumBackpatchCall GumBackpatchCall;
typedef struct _GumBackpatchJmp GumBackpatchJmp;
typedef struct _GumBackpatchInlineCache GumBackpatchInlineCache;
typedef struct _GumBackpatchExcludedCall GumBackpatchExcludedCall;
typedef struct _GumBackpatchJumpTarget GumBackpatchJumpTarget;
typedef struct _GumBackpatchCallTarget GumBackpatchCallTarget;

typedef struct _GumFollowResult GumFollowResult;
typedef struct _GumGlueResult GumGlueResult;

#ifdef GUM_HAVE_STALKER_CACHE
typedef guint GumCodePart;
typedef struct _GumCacheRecipe GumCacheRecipe;
typedef struct _GumCachedBlockHeader GumCachedBlockHeader;
typedef guint GumCachedBlockFlags;
typedef guint GumCachedBlockLookup;
typedef struct _GumCachedFixup GumCachedFixup;
typedef guint GumCachedFixupTarget;
typedef guint GumCachedFixupForm;
typedef gsize GumCacheSlot;
typedef struct _GumCachedExcludedCall GumCachedExcludedCall;
typedef struct _GumCachedLink GumCachedLink;
typedef struct _GumCachedBlock GumCachedBlock;
typedef struct _GumCacheLoad GumCacheLoad;
typedef struct _GumStoreImage GumStoreImage;
typedef guint GumImageBlockFlags;
typedef guint GumImageAdoption;
typedef struct _GumCacheImageHeader GumCacheImageHeader;
typedef struct _GumCacheImageSection GumCacheImageSection;
typedef guint GumCacheImageSectionId;
typedef struct _GumStoreImageSpan GumStoreImageSpan;
typedef struct _GumStoreImageDataGroup GumStoreImageDataGroup;
typedef struct _GumCacheImageBlock GumCacheImageBlock;
typedef struct _GumCacheImageLookupEntry GumCacheImageLookupEntry;
typedef struct _GumCacheImageSpan GumCacheImageSpan;
typedef struct _GumCacheImageDataRun GumCacheImageDataRun;
typedef struct _GumCacheImageDataGroup GumCacheImageDataGroup;
typedef struct _GumCacheImageChunk GumCacheImageChunk;
typedef struct _GumCacheImageSlotGroup GumCacheImageSlotGroup;
typedef struct _GumCacheImageLink GumCacheImageLink;
typedef struct _GumCacheImageLinkStub GumCacheImageLinkStub;
typedef struct _GumCacheImageLateLink GumCacheImageLateLink;
typedef struct _GumCacheImageStubTemplates GumCacheImageStubTemplates;
typedef struct _GumCacheImageTemplates GumCacheImageTemplates;
typedef struct _GumCacheImageBuilder GumCacheImageBuilder;
typedef struct _GumCacheImagePlan GumCacheImagePlan;
typedef struct _GumCacheImageTarget GumCacheImageTarget;
typedef struct _GumCacheImageFarTarget GumCacheImageFarTarget;
typedef guint GumCacheImageFarTargetFlags;
typedef struct _GumCacheImageLinkRequest GumCacheImageLinkRequest;
typedef struct _GumCacheImageLateLinkStub GumCacheImageLateLinkStub;
#endif

#ifdef HAVE_LINUX
typedef struct _Unwind_Exception _Unwind_Exception;
typedef struct _Unwind_Context _Unwind_Context;
struct dwarf_eh_bases;
#endif

enum
{
  PROP_0,
  PROP_IC_ENTRIES,
};

struct _GumStalker
{
  GObject parent;

  guint ic_entries;

  gsize ctx_size;
  gsize ctx_header_size;

  goffset thunks_offset;
  gsize thunks_size;

  gsize shared_code_range_size;
  gsize private_code_range_size;
  gsize entry_reach;
  gsize range_header_size;

  gsize store_size;
  gsize store_header_size;

  goffset code_slab_offset;
  gsize code_slab_size_initial;
  gsize code_slab_size_dynamic;

  goffset pool_slab_offset;
  gsize pool_slab_size_initial;
  gsize pool_slab_size_dynamic;

  /*
   * The instrumented code which Stalker generates is split into two parts.
   * There is the part which is always run (the fast path) and the part which
   * is run only when attempting to find the next block and call the backpatcher
   * (the slow path). Backpatching is applied to the fast path so that
   * subsequent executions no longer need to transit the slow path.
   *
   * By separating the code in this way, we can improve the locality of the code
   * executing in the fast path. This has a performance benefit as well as
   * making the backpatched code much easier to read when working in the
   * debugger.
   *
   * The slow path makes use of its own slab and its own code writer.
   */
  goffset slow_slab_offset;
  gsize slow_slab_size_initial;
  gsize slow_slab_size_dynamic;

  gsize data_slab_size_initial;
  gsize data_slab_size_dynamic;

  goffset scratch_slab_offset;
  gsize scratch_slab_size;

  gsize unit_size;

  gsize page_size;
  GumCpuFeatures cpu_features;
  GumCodeWriteMode code_write_mode;

  GMutex mutex;
  GSList * contexts;
  GSList * shared_stores;

  GArray * exclusions;
  gint trust_threshold;
  gchar * cache_dir;
#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCache * cache;
  gsize cache_image_span_size;
  gsize cache_journal_threshold;
  GumStalkerCacheLoadMode cache_load_mode;
  GumStalkerCacheObstacle cache_obstacle;
  volatile gint cached_block_loads;
#endif
  volatile gboolean any_probes_attached;
  volatile gint last_probe_id;
  volatile gint entry_gate_visits;
  GumSpinlock probe_lock;
  GHashTable * probe_target_by_id;
  GHashTable * probe_array_by_address;

  GumUnwindBroker * unwind_broker;
};

enum _GumCodeWriteMode
{
  GUM_CODE_WRITE_IN_PLACE,
  GUM_CODE_WRITE_VIA_ALIAS,
  GUM_CODE_WRITE_WHILE_THAWED,
};

enum _GumSuccession
{
  GUM_SUCCESSION_NONE,
  GUM_SUCCESSION_QUEUED,
  GUM_SUCCESSION_AWAITING_DEPARTURE
};

struct _GumInfectContext
{
  GumStalker * stalker;
  GumExecCtx * exec_ctx;
};

struct _GumDisinfectContext
{
  GumExecCtx * exec_ctx;
  gboolean success;
};

struct _GumActivation
{
  GumExecCtx * ctx;
  gboolean pending;
  gconstpointer target;
};

struct _GumCallProbe
{
  gint ref_count;
  GumProbeId id;
  GumCallProbeCallback callback;
  gpointer user_data;
  GDestroyNotify user_notify;
};

#ifdef GUM_HAVE_STALKER_CACHE

struct _GumCodeReference
{
  GumCodeReferenceKind kind;
  GumCachedFixupForm form;
  GumAddress field;
  GumAddress target;
};

enum _GumCodeReferenceKind
{
  GUM_CODE_REFERENCE_ADDRESS,
  GUM_CODE_REFERENCE_INTEGER,
  GUM_CODE_REFERENCE_PC_RELATIVE,
};

struct _GumBlockRecorder
{
  GumCodeStore * store;
  gboolean active;
  gboolean cacheable;
  const GumStalkerCacheUnit * unit;
  guint8 * pool_start;
  gsize pool_size;

  GumMetalArray references;
  GumMetalArray ic_tables;
  GumMetalArray excluded_calls;
  GumMetalArray links;
  GumMetalArray cache_data;
  guint flags;
  gconstpointer call_target;

  GumMetalArray fixups;
  GumMetalArray units;
  GumMetalArray regions;
  GumMetalArray record;
};

#endif

struct _GumExecCtx
{
  volatile gint state;
  GumExecCtx * successor;

  GumStalker * stalker;
  GumThreadId thread_id;

  GumStalkerTransformer * transformer;
  GumCodeStore * store;
  GumIcEntry ** jump_targets;
  GumIcEntry ** call_targets;

  gpointer user_data;
  guint64 scratch_shadow[GUM_SCRATCH_REG_COUNT];
  gpointer follow_return_address;
  guint64 scratch_spill[GUM_SCRATCH_SPILL_COUNT];
  gpointer stack_base;
  gpointer stack_top;
  gpointer prolog_sp;
  GumEventSink * sink;
  GumEventType sink_mask;
  gboolean sink_started;
  void (* sink_process_impl) (GumEventSink * self, const GumEvent * event,
      GumCpuContext * cpu_context);
  GumStalkerObserver * observer;
  gboolean branch_targets_pending;

  gboolean unfollow_called_while_still_following;
  GumExecBlock * current_block;
  gpointer pending_return_location;
  gsize pending_calls;

  gpointer resume_at;
  gpointer departure_target;
  gpointer return_at;
  gconstpointer activation_target;

  gpointer thunks;
  gssize thunks_writable_delta;
  gpointer thunk_prolog;
  gpointer thunk_epilog;
  gpointer departure_thunk;
  gpointer infect_thunk;
  GumAddress infect_body;

  /*
   * Stalker for AArch64 no longer makes use of a shadow stack for handling
   * CALL/RET instructions, so we instead keep a count of the depth of the stack
   * here when GUM_CALL or GUM_RET events are enabled.
   */
  gsize depth;
};

struct _GumExecCtxSlotLayout
{
  guint64 cookie;
  guint32 base_offset;
  guint32 value_offset;
};

struct _GumExecCtxSlot
{
  GumTlsKey key;
  gboolean has_layout;
  GumExecCtxSlotLayout layout;
#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
  gsize key_sequence;
#endif
};

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
struct _GumTlsKeyData
{
  gsize sequence;
  gpointer value;
};
#endif

enum _GumExecCtxState
{
  GUM_EXEC_CTX_ACTIVE,
  GUM_EXEC_CTX_UNFOLLOW_PENDING,
  GUM_EXEC_CTX_DESTROY_PENDING,
  GUM_EXEC_CTX_DEPARTED
};

struct _GumCodeStoreKey
{
  GumStalkerTransformer * transformer;
  const gchar * cache_key;
  const GumStalkerCacheRegion * cache_regions;
  guint n_cache_regions;
  const GumMemoryRange * exclusions;
  guint n_exclusions;
  GumEventType sink_mask;
  GumStalkerUserDataUse user_data_use;
  gpointer user_data;
  gint trust_class;
#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCache * cache;
#endif
};

struct _GumAddressMap
{
  GumCodeStore * store;
  GumAddressMapEntry ** buckets;
  gsize mask;
  gsize size;
  GumAddressMapEntry * spare_entries;
  gsize n_spare_entries;
};

struct _GumAddressMapEntry
{
  gconstpointer key;
  gpointer value;
  GumAddressMapEntry * next;
};

struct _GumCodeStoreWriters
{
  GumArm64Writer code_writer;
  GumArm64Writer slow_writer;
  GumArm64Relocator relocator;
#ifdef GUM_HAVE_STALKER_CACHE
  GumMetalArray code_references;
  GumMetalArray slow_references;
#endif
};

struct _GumCodeStore
{
  GumStalker * stalker;
  GumCodeStoreKey key;
  GumExecCtx * owner;
  guint ref_count;
  const GumExecCtxSlot * ctx_slot;

  GumCodeStoreWriters writers;

  void (* transform_block_impl) (GumStalkerTransformer * self,
      GumStalkerIterator * iterator, GumStalkerOutput * output);

  GumSpinlock code_lock;
  volatile gint summon_requested;
  GumStoreRange * range;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumDataSlab * data_slab;
  GumCodeSlab * scratch_slab;
  GumAddressMap mappings;
  guint branch_target_index_bits;
  GumIcEntry ** branch_targets;
  GumAddressMap excluded_call_targets;

  gpointer helpers[GUM_STALKER_N_HELPERS];

  /*
   * GumExecBlocks are attached to a singly linked list when they are generated,
   * this allows us to store other data in the data slab (rather than relying on
   * them being found in there in sequential order).
   */
  GumExecBlock * block_list;

  GumMetalArray pending_activations;

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  GumAddressMap excluded_calls;
#endif

#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCache * cache;
  GumStalkerCacheRecipe * cache_recipe;
  GumBlockRecorder recorder;
  GumMetalHashTable * images;
#endif
};

struct _GumPendingActivation
{
  GumExecCtx * ctx;
  gconstpointer target;
};

struct _GumStoreRange
{
  guint8 * base;
  gsize code_size;
  gsize data_size;
  gssize writable_delta;
  GumPageProtection code_prot;
  gsize code_used;
  gsize data_used;
#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCacheView view;
#endif
  GumStoreRange * next;
};

struct _GumExecBlock
{
  /*
   * GumExecBlock instances are held in a singly linked list to allow them to be
   * disposed. This is necessary since other data may also be stored in the data
   * slab (e.g. inline caches) and hence we cannot simply rely on them being
   * contiguous.
   */
  GumExecBlock * next;

  GumCodeStore * store;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumExecBlock * storage_block;
  gconstpointer far_target;

  guint8 * real_start;
  guint8 * code_start;
  guint8 * slow_start;
  guint real_size;
  guint code_size;
  guint slow_size;
  guint capacity;
  GumCalloutEntry * last_callout;

  GumExecBlockFlags flags;
  gint recycle_count;
  gboolean invalidated;

  GumIcEntry ** ic_entries;
};

enum _GumExecBlockFlags
{
  GUM_EXEC_BLOCK_ACTIVATION_TARGET     = 1 << 0,
  GUM_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD    = 1 << 1,
  GUM_EXEC_BLOCK_HAS_EXCLUSIVE_STORE   = 1 << 2,
  GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS = 1 << 3,
  GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL = 1 << 4,
  GUM_EXEC_BLOCK_DETACHED              = 1 << 5,
};

enum _GumFieldWriteMode
{
  GUM_FIELD_WRITE_PATCH,
  GUM_FIELD_WRITE_THAW,
  GUM_FIELD_WRITE_DIRECT,
};

struct _GumSlab
{
  guint8 * data;
  gssize writable_delta;
  guint offset;
  guint size;
  GumSlab * next;
#ifdef GUM_HAVE_STALKER_CACHE
  gboolean is_mapped;
#endif
};

struct _GumCodeSlab
{
  GumSlab slab;

  GumDataSlab * pool;
  gpointer invalidators[GUM_STALKER_N_INVALIDATORS];
};

struct _GumSlowSlab
{
  GumSlab slab;

  GumDataSlab * pool;
  gpointer invalidators[GUM_STALKER_N_INVALIDATORS];
};

struct _GumDataSlab
{
  GumSlab slab;
};

enum _GumPrologType
{
  GUM_PROLOG_NONE,
  GUM_PROLOG_MINIMAL,
  GUM_PROLOG_FULL
};

enum
{
  GUM_HELPER_PROLOG_MINIMAL,
  GUM_HELPER_EPILOG_MINIMAL,
  GUM_HELPER_PROLOG_FULL,
  GUM_HELPER_EPILOG_FULL,
  GUM_HELPER_INVALIDATOR,
};

enum _GumCodeContext
{
  GUM_CODE_INTERRUPTIBLE,
  GUM_CODE_UNINTERRUPTIBLE
};

enum _GumIteratorState
{
  GUM_ITERATOR_OPEN,
  GUM_ITERATOR_CLOSED
};

struct _GumGeneratorContext
{
  GumExecCtx * ctx;
  GumInstruction * instruction;
  GumArm64Relocator * relocator;
  GumArm64Writer * code_writer;
  GumArm64Writer * slow_writer;
  gpointer continuation_real_address;
  GumPrologType opened_prolog;
  arm64_reg user_data_reg;
  gconstpointer activation_target;
};

struct _GumInstruction
{
  const cs_insn * ci;
  guint8 * start;
  guint8 * end;
};

struct _GumStalkerIterator
{
  GumExecCtx * exec_context;
  GumExecBlock * exec_block;
  GumGeneratorContext * generator_context;

  GumInstruction instruction;
  GumVirtualizationRequirements requirements;
  GumIteratorState state;
};

struct _GumCalloutEntry
{
  GumStalkerCallout callout;
  gpointer data;
  GDestroyNotify data_destroy;
  gboolean uses_user_data;

  gpointer pc;

  GumCalloutEntry * next;
};

struct _GumBranchTarget
{
  gpointer origin_ip;

  gpointer absolute_address;
  gssize relative_offset;

  arm64_reg reg;
};

struct _GumIcEntry
{
  gpointer real_start;
  gpointer code_start;
};

enum _GumVirtualizationRequirements
{
  GUM_REQUIRE_NOTHING          = 0,
  GUM_REQUIRE_RELOCATION       = 1 << 0,
};

enum _GumBackpatchType
{
  GUM_BACKPATCH_CALL,
  GUM_BACKPATCH_JMP,
  GUM_BACKPATCH_INLINE_CACHE,
  /*
   * On AArch64, immediate branches have limited range, and therefore indirect
   * branches are common. We therefore need to check dynamically whether these
   * are to excluded ranges to avoid stalking large amounts of code
   * unnecessarily.
   *
   * However, calling _gum_stalker_is_excluding() repeatedly whenever an
   * indirect call is encountered would be expensive since it would be necessary
   * to open and close a prolog to preserve the register state. We therefore
   * backpatch any excluded calls into the same inline cache used for
   * translating real addresses into their instrumented blocks. We do this by
   * setting the real and instrumented addresses the same.
   *
   * However, since all instructions in AArch64 are 32-bits in length and 32-bit
   * aligned, we use the low bit of the instrumented address as a marker that
   * the call is to an excluded range, and we can therefore handle it
   * accordingly.
   *
   * Note, however, that unlike when we do something similar to handle returns
   * into the slab, we are dealing with real rather than instrumented addresses
   * for our excluded calls. Since the forkserver and it's child both share the
   * same address space, we can be certain that these real addresses will be the
   * same. Therefore unlike returns into the slab, these can also be prefetched.
   */
  GUM_BACKPATCH_EXCLUDED_CALL,
  GUM_BACKPATCH_JUMP_TARGET,
  GUM_BACKPATCH_CALL_TARGET,
};

struct _GumBackpatchCall
{
  gsize code_offset;
  GumPrologType opened_prolog;
  gpointer ret_real_address;
};

struct _GumBackpatchJmp
{
  gsize code_offset;
  GumPrologType opened_prolog;
};

struct _GumBackpatchInlineCache
{
  guint8 dummy;
};

struct _GumBackpatchExcludedCall
{
  guint8 dummy;
};

struct _GumBackpatchJumpTarget
{
  guint8 dummy;
};

struct _GumBackpatchCallTarget
{
  guint8 dummy;
};

struct _GumBackpatch
{
  GumBackpatchType type;
  gpointer to;
  gpointer from;
  gpointer from_insn;

  union
  {
    GumBackpatchCall call;
    GumBackpatchJmp jmp;
    GumBackpatchInlineCache inline_cache;
    GumBackpatchExcludedCall excluded_call;
    GumBackpatchJumpTarget jump_target;
    GumBackpatchCallTarget call_target;
  };
};

enum _GumInlineCacheFallback
{
  GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS,
  GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS,
};

struct _GumFollowResult
{
  gpointer scratch_shadow;
  gpointer resume_at;
};

struct _GumGlueResult
{
  gpointer resume_at;
  gpointer return_address;
};

#ifdef GUM_HAVE_STALKER_CACHE

enum _GumCodePart
{
  GUM_CODE_PART_FAST,
  GUM_CODE_PART_SLOW,
  GUM_CODE_PART_POOL,
};

struct _GumCacheRecipe
{
  guint32 format_version;
  guint32 cpu_type;
  guint32 code_version;
  guint8 libgum_id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  guint32 sink_mask;
  guint32 user_data_use;
  guint32 ic_entries;
  guint32 branch_target_index_bits;
  gint32 trust_class;
  guint32 code_features;
  GumExecCtxSlotLayout exec_ctx_slot_layout;
  guint64 recompile_impl_offset;
  guint32 image_span_size;
  guint32 image_data_group_size;
};

struct _GumCachedBlockHeader
{
  guint32 real_size;
  guint32 code_size;
  guint32 slow_size;
  guint32 pool_size;
  guint32 last_callout_offset;
  guint32 flags;
  guint32 n_ic_tables;
  guint32 n_units;
  guint32 n_regions;
  guint32 region_names_size;
  guint32 n_fixups;
  guint32 n_excluded_calls;
  guint32 n_links;
  guint32 cache_data_size;
  guint32 call_target_unit;
  guint64 call_target_offset;
};

enum _GumCachedBlockFlags
{
  GUM_CACHED_BLOCK_CALL_CHECKED  = 1 << 0,
  GUM_CACHED_BLOCK_CALL_EXCLUDED = 1 << 1,
  GUM_CACHED_BLOCK_WITHHELD      = 1 << 2,
  GUM_CACHED_BLOCK_DEAD          = 1 << 3,
};

enum _GumCachedBlockLookup
{
  GUM_CACHED_BLOCK_MISSING,
  GUM_CACHED_BLOCK_LOADED,
  GUM_CACHED_BLOCK_WITHHOLDING,
  GUM_CACHED_BLOCK_DEFERRED,
};

struct _GumCachedFixup
{
  guint8 target;
  guint8 form;
  guint8 part;
  guint8 arg;
  guint32 offset;
  guint64 value;
};

enum _GumCachedFixupTarget
{
  GUM_CACHED_FIXUP_TARGET_NONE,
  GUM_CACHED_FIXUP_TARGET_BLOCK,
  GUM_CACHED_FIXUP_TARGET_IC,
  GUM_CACHED_FIXUP_TARGET_CODE,
  GUM_CACHED_FIXUP_TARGET_IMAGE,
  GUM_CACHED_FIXUP_TARGET_REGION,
  GUM_CACHED_FIXUP_TARGET_USER_DATA,
  GUM_CACHED_FIXUP_TARGET_HELPER,

  GUM_CACHED_FIXUP_N_TARGETS
};

enum _GumCachedFixupForm
{
  GUM_CACHED_FIXUP_FORM_SLOT,
  GUM_CACHED_FIXUP_FORM_SIGNED_SLOT,
  GUM_CACHED_FIXUP_FORM_BACKEND_FIRST = 16,
};

enum _GumArm64FixupForm
{
  GUM_ARM64_FIXUP_FORM_INSN = GUM_CACHED_FIXUP_FORM_BACKEND_FIRST,
  GUM_ARM64_FIXUP_FORM_PAGE_OFFSET,
};

struct _GumCachedExcludedCall
{
  guint32 code_offset;
  guint32 real_offset;
};

struct _GumCachedLink
{
  guint32 code_offset;
  guint32 target_unit;
  guint64 target_offset;
};

struct _GumCachedBlock
{
  const GumCachedBlockHeader * header;
  const guint8 * unit_ids;
  const gchar * region_names;
  const GumCachedFixup * fixups;
  const GumCachedExcludedCall * excluded_calls;
  const GumCachedLink * links;
  const guint8 * cache_data;
  const guint8 * real_code;
  const guint8 * code;
  const guint8 * slow_code;
  const guint8 * pool;
};

struct _GumCacheLoad
{
  GumCodeStore * store;
  GumExecBlock * block;
  const GumStalkerCacheUnit * unit;
  const GumCachedBlock * cached;

  const GumStalkerCacheUnit * units[GUM_CACHED_BLOCK_MAX_UNITS];
  const GumStalkerCacheRegion * regions[GUM_CACHED_BLOCK_MAX_REGIONS];
  guint8 * ic_tables;
  guint8 * parts[GUM_N_CODE_PARTS];
  gsize part_sizes[GUM_N_CODE_PARTS];
  gssize writable_deltas[GUM_N_CODE_PARTS];
};

enum _GumImageBlockFlags
{
  GUM_IMAGE_BLOCK_FAILED   = 1 << 0,
  GUM_IMAGE_BLOCK_REJECTED = 1 << 1,
  GUM_IMAGE_BLOCK_LISTED   = 1 << 2,
  GUM_IMAGE_BLOCK_DEFERRED = 1 << 3,
};

enum _GumImageAdoption
{
  GUM_IMAGE_ADOPTION_UNAVAILABLE,
  GUM_IMAGE_ADOPTION_FAILED,
  GUM_IMAGE_ADOPTION_REJECTED,
  GUM_IMAGE_ADOPTION_DEFERRED,
  GUM_IMAGE_ADOPTION_DONE,
};

struct _GumStoreImage
{
  const GumStalkerCacheUnit * unit;
  GumAddress unit_base;
  GumStalkerCacheRecord file;

  const GumCacheImageBlock * blocks;
  guint n_blocks;
  const GumCacheImageLookupEntry * lookup;
  guint n_lookup_entries;
  const GumCacheImageLink * links;
  guint n_links;
  const GumCacheImageLateLink * late_links;
  guint n_late_links;
  gboolean writable_code;
  const GumCachedExcludedCall * excluded_calls;
  const guint8 * cache_data;

  GumStoreImageSpan * spans;
  guint n_spans;
  GumStoreImageDataGroup * data_groups;
  guint n_data_groups;
  guint8 * block_flags;

  const guint8 * unit_ids;
  guint n_units;
  guint unit_generation;
  const GumStalkerCacheUnit * units[GUM_CACHE_IMAGE_MAX_UNITS];
  GumAddress unit_bases[GUM_CACHE_IMAGE_MAX_UNITS];
  const GumStalkerCacheRegion * regions[GUM_CACHE_IMAGE_MAX_REGIONS];
  guint64 unresolved_units;
  guint64 unresolved_regions;
};

struct _GumStoreImageSpan
{
  guint8 * code;
  guint8 * origin;
  guint32 size;

  GumCodeSlab code_slab;
  GumSlowSlab slow_slab;
  GumDataSlab pool;
};

struct _GumStoreImageDataGroup
{
  guint32 first_block;
  guint32 first_ic_table;
  GumExecBlock * exec_blocks;
  guint8 * ic_tables;
};

struct _GumCodeWriteBatch
{
  gsize page_size;
  GumMetalArray patches;
};

struct _GumCacheImageSection
{
  guint32 offset;
  guint32 size;
};

enum _GumCacheImageSectionId
{
  GUM_CACHE_IMAGE_SECTION_BLOCKS,
  GUM_CACHE_IMAGE_SECTION_LOOKUP,
  GUM_CACHE_IMAGE_SECTION_SPANS,
  GUM_CACHE_IMAGE_SECTION_DATA_GROUPS,
  GUM_CACHE_IMAGE_SECTION_CHUNKS,
  GUM_CACHE_IMAGE_SECTION_UNITS,
  GUM_CACHE_IMAGE_SECTION_REGION_NAMES,
  GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS,
  GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS,
  GUM_CACHE_IMAGE_SECTION_LINKS,
  GUM_CACHE_IMAGE_SECTION_LATE_LINKS,
  GUM_CACHE_IMAGE_SECTION_LINK_STUBS,
  GUM_CACHE_IMAGE_SECTION_DATA_RUNS,
  GUM_CACHE_IMAGE_SECTION_CACHE_DATA,
  GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS,
  GUM_CACHE_IMAGE_SECTION_SLOTS,
  GUM_CACHE_IMAGE_SECTION_CODE,

  GUM_CACHE_IMAGE_N_SECTIONS
};

struct _GumCacheImageHeader
{
  guint32 magic;
  guint32 format_version;
  guint32 code_version;
  guint32 page_size;
  guint32 helpers[GUM_STALKER_N_HELPERS];
  guint32 helpers_size;
  guint32 helpers_literals;
  guint32 invalidator_literal;
  guint32 far_link_stub_size;
  guint32 n_ic_tables;
  GumCacheImageSection sections[GUM_CACHE_IMAGE_N_SECTIONS];
};

struct _GumCacheImageBlock
{
  guint64 real_offset;
  guint64 call_target_offset;
  guint64 unit_mask;
  guint64 region_mask;
  guint32 real_size;
  guint32 code_offset;
  guint32 code_size;
  guint32 slow_offset;
  guint32 slow_size;
  guint32 last_callout_offset;
  guint32 first_ic_table;
  guint32 n_ic_tables;
  guint32 flags;
  guint32 call_target_unit;
  guint32 first_excluded_call;
  guint32 n_excluded_calls;
  guint32 cache_data_offset;
  guint32 cache_data_size;
};

struct _GumCacheImageLookupEntry
{
  guint32 real_offset;
  guint32 block;
};

struct _GumCacheImageSpan
{
  guint32 code_offset;
  guint32 code_size;
  guint32 first_data_run;
  guint32 n_data_runs;
};

struct _GumCacheImageDataRun
{
  guint32 offset;
  guint32 size;
};

struct _GumCacheImageDataGroup
{
  guint32 first_block;
  guint32 n_blocks;
  guint32 first_ic_table;
  guint32 n_ic_tables;
};

struct _GumCacheImageChunk
{
  guint32 sizes[GUM_N_CODE_PARTS];
  guint32 bases[GUM_N_CODE_PARTS];
};

struct _GumCacheImageSlotGroup
{
  guint16 kind;
  guint16 span;
  guint32 arg;
  guint32 n_slots;
};

struct _GumCacheImageLink
{
  guint32 field;
  guint32 original;
  guint32 source;
  guint32 target;
};

struct _GumCacheImageLateLink
{
  guint32 source;
  guint32 field;
  guint32 cell;
  guint32 target_offset;
  guint32 target;
};

struct _GumCacheImageLinkStub
{
  guint32 offset;
  guint32 target;
};

struct _GumCacheImageStubTemplates
{
  guint8 far_link_stub[GUM_STALKER_FAR_LINK_STUB_MAX_SIZE];
  guint32 far_link_stub_reference;
  guint8 late_link_stub[GUM_LATE_LINK_STUB_MAX_SIZE];
  guint32 late_link_stub_cell_load;
  guint32 late_link_stub_miss;
};

struct _GumCacheImageTemplates
{
  GumMetalArray helpers_code;
  guint32 helpers[GUM_STALKER_N_HELPERS];
  guint32 helpers_literals;
  GumMetalArray helper_references;
  guint32 far_link_stub_size;
  guint32 late_link_stub_size;
  GumCacheImageStubTemplates stubs;
};

struct _GumCacheImageBuilder
{
  const GumCacheRecipe * recipe;
  gsize ic_size;
  GumStalkerCacheImage * image;

  const GumCacheImageHeader * base;
  const GumCacheImageBlock * base_blocks;
  guint32 n_base_blocks;
  guint8 * base_dead;
  guint n_base_spans;
  guint n_base_chunks;
  guint first_open_span;
  guint n_base_link_stubs;

  GumMetalArray plans;
  GumMetalArray spans;
  GumMetalArray chunks;
  GumMetalArray lookup;
  GumMetalArray data_groups;
  GumMetalArray far_targets;
  GumMetalArray link_requests;
  GumMetalArray links;
  GumMetalArray late_flags;
  GumMetalArray late_links;
  GumMetalArray late_link_stubs;
  GumMetalArray data_runs;
  GumMetalArray unit_ids;
  GumMetalArray region_names;
  guint64 region_extents[GUM_CACHE_IMAGE_MAX_REGIONS];

  GumCacheImageTemplates templates;
  guint32 libgum_unit;
  guint invalidator_literal_kind;
  guint32 invalidator_literal;
  GumCacheSlot invalidator_literal_value;
  gboolean links_enabled;
  guint own_unit;
  guint32 code_size;
  guint32 span_stub_reserve;

  guint8 * payload;
  GumCacheImageHeader * header;
  guint32 ic_table_cursor;
  guint32 excluded_call_cursor;
  guint32 cache_data_cursor;

  guint32 n_blocks;
  guint32 n_ic_tables;
  guint32 n_excluded_calls;
  guint32 cache_data_size;
  guint32 n_link_stubs;
  guint n_slot_args;
  guint32 n_slot_groups;
  guint32 n_slots;
  guint32 * slot_counts;
  guint32 * slot_cursors;
};

struct _GumCacheImagePlan
{
  guint64 real_offset;
  guint64 checksum;
  GumCachedBlock cached;
  guint8 units[GUM_CACHED_BLOCK_MAX_UNITS];
  guint8 regions[GUM_CACHED_BLOCK_MAX_REGIONS];
  guint64 unit_mask;
  guint64 region_mask;
  gboolean included;
  guint32 index;
  guint data_group;
  guint32 first_late_flag;
  guint n_late_sites;

  guint span;
  guint chunk;
  guint32 offsets[GUM_N_CODE_PARTS];
};

struct _GumCacheImageTarget
{
  guint32 index;
  guint span;
  guint32 position;
};

struct _GumCacheImageFarTarget
{
  guint64 key;
  guint32 offset;
  guint32 literal;
  GumCacheImageFarTargetFlags flags;
};

enum _GumCacheImageFarTargetFlags
{
  GUM_FAR_TARGET_REQUIRED = 1 << 0,
  GUM_FAR_TARGET_EXISTING = 1 << 1,
};

struct _GumCacheImageLinkRequest
{
  guint32 source;
  guint32 field;
  guint64 target_offset;
  guint plan;
  guint span;
  guint32 late_index;
};

struct _GumCacheImageLateLinkStub
{
  guint32 field;
  guint32 stub;
  guint32 cell;
};

#endif

static void gum_stalker_unwind_translator_iface_init (gpointer iface,
    gpointer iface_data);
static void gum_stalker_dispose (GObject * object);
static void gum_stalker_finalize (GObject * object);
static void gum_stalker_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void gum_stalker_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);

G_STATIC_ASSERT (G_STRUCT_OFFSET (GumExecCtx, follow_return_address) ==
    G_STRUCT_OFFSET (GumExecCtx, scratch_shadow) + 8 * GUM_SCRATCH_REG_COUNT);
G_STATIC_ASSERT (GUM_CODE_SLAB_SIZE_INITIAL + GUM_POOL_SLAB_SIZE_INITIAL <=
    GUM_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (GUM_POOL_SLAB_SIZE_INITIAL + GUM_SLOW_SLAB_SIZE_INITIAL <=
    GUM_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC +
    GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC <= GUM_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC +
    GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC <= GUM_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (GUM_SHARED_CODE_RANGE_SIZE <= GUM_DIRECT_BRANCH_REACH);
G_STATIC_ASSERT (GUM_PRIVATE_CODE_RANGE_SIZE <= GUM_DIRECT_BRANCH_REACH);

#ifdef GUM_HAVE_STALKER_CACHE
static gboolean gum_stalker_identify_own_cache_unit (GumStalker * self,
    GumStalkerCacheUnit * unit, GError ** error);
#endif
G_GNUC_INTERNAL GumFollowResult _gum_stalker_do_follow_me (GumStalker * self,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    gpointer ret_addr);
static gboolean gum_stalker_queue_behind_departing_exec_ctx (
    GumStalker * self, GumExecCtx * ctx);
static GumSuccession gum_stalker_try_queue_exec_ctx (GumStalker * self,
    GumExecCtx * ctx);
static void gum_stalker_infect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gpointer gum_exec_ctx_write_infect_thunk (GumExecCtx * ctx,
    gconstpointer svc, gpointer code_address);
static void gum_stalker_disinfect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
G_GNUC_INTERNAL GumGlueResult _gum_stalker_do_activate (GumStalker * self,
    gconstpointer target, gpointer ret_addr, const guint64 * scratch_values);
G_GNUC_INTERNAL GumGlueResult _gum_stalker_do_deactivate (GumStalker * self,
    gpointer ret_addr);
static void gum_stalker_do_invalidate (GumExecCtx * ctx,
    gconstpointer address, GumActivation * activation);
static void gum_stalker_invalidate_block (GumExecCtx * ctx,
    GumExecBlock * block, GumActivation * activation);
static void gum_stalker_invalidate_block_owned_by_thread (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);

static GumCallProbe * gum_call_probe_ref (GumCallProbe * probe);
static void gum_call_probe_unref (GumCallProbe * probe);

static GumExecCtx * gum_stalker_create_exec_ctx (GumStalker * self,
    GumThreadId thread_id, GumStalkerTransformer * transformer,
    GumEventSink * sink);
static void gum_stalker_destroy_exec_ctx (GumStalker * self, GumExecCtx * ctx);
static void _gum_code_store_join (GumStalker * stalker, GumExecCtx * ctx,
    GumCodeStoreKey * key);
static GumCodeStore * gum_code_store_find_shared (GumStalker * stalker,
    const GumCodeStoreKey * key);
static void _gum_code_store_leave (GumStalker * stalker, GumExecCtx * ctx);
static void gum_stalker_attach_exec_ctx (GumExecCtx * ctx);
static void gum_stalker_detach_exec_ctx (GumExecCtx * ctx);
static GumExecCtx * gum_stalker_get_exec_ctx (void);
static void gum_exec_ctx_slot_claim (GumExecCtxSlot * self);
static void gum_exec_ctx_slot_set_value (const GumExecCtxSlot * self,
    GumExecCtx * ctx);
static GumExecCtx * gum_exec_ctx_slot_get_value (const GumExecCtxSlot * self);
static gpointer gum_exec_ctx_slot_get_masked_value (
    const GumExecCtxSlot * self);
#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
static const GumTlsKeyData * gum_tls_key_data_from_layout (
    const GumExecCtxSlotLayout * layout);
#endif
static gpointer gum_mask_exec_ctx (gpointer ctx);
static GumExecCtx * gum_stalker_find_exec_ctx_by_thread_id (GumStalker * self,
    GumThreadId thread_id);
static GumExecCtx * gum_stalker_find_exec_ctx_by_stack_address (
    GumStalker * self, GumThreadId thread_id, gsize address);

static gsize _gum_stalker_snapshot_space_needed_for (GumStalker * self,
    gsize real_size);
static gsize _gum_stalker_get_ic_entry_size (GumStalker * self);

static gpointer gum_stalker_obtain_departure_gate (GumStalker * self);
static gpointer gum_stalker_create_departure_gate (GumStalker * self);
static void gum_stalker_deinit_departure_gate (void);
static void _gum_stalker_thaw (GumStalker * self, gpointer code, gsize size);
static void _gum_stalker_freeze (GumStalker * self, gpointer code, gsize size);
static void _gum_stalker_seal_code (GumStalker * self, gpointer code,
    gsize size);
static gssize _gum_stalker_alias_code (GumStalker * self, gpointer code,
    gsize size);
static void _gum_stalker_unalias_code (gpointer code, gsize size,
    gssize writable_delta);

static GumAddress gum_stalker_translate_unwind_pc (
    GumUnwindPcTranslator * translator, GumAddress code_address);
static gboolean gum_stalker_install_unwind_resume_context (
    GumUnwindPcTranslator * translator, gpointer unwind_context,
    GumAddress real_resume_ip);

static GumExecCtx * gum_exec_ctx_new (GumStalker * self, GumThreadId thread_id,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static void gum_exec_ctx_dispose (GumExecCtx * ctx);
static void gum_exec_ctx_complete_activation (GumExecCtx * ctx);
static void gum_exec_ctx_free (GumExecCtx * ctx);
static void gum_exec_ctx_select_branch_targets (GumExecCtx * ctx);
static gboolean gum_exec_ctx_consults_switch_callback (GumExecCtx * ctx);
static void gum_exec_ctx_withhold_branch_targets (GumExecCtx * ctx);
static gboolean gum_exec_ctx_uses_branch_targets (GumExecCtx * ctx);
static void gum_exec_ctx_write_thunk_helpers (GumExecCtx * ctx);
static void gum_exec_ctx_write_departure_thunk (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_exec_ctx_seed_scratch_shadow (GumExecCtx * ctx,
    const guint64 * scratch_values);
static gboolean gum_exec_ctx_maybe_unfollow (GumExecCtx * ctx,
    gpointer resume_at);
static void gum_exec_ctx_unfollow (GumExecCtx * ctx, gpointer resume_at);
static void gum_exec_ctx_retire (GumExecCtx * ctx, gpointer resume_at);
static GumExecCtx * gum_exec_ctx_close_succession (GumExecCtx * ctx);
static gpointer gum_exec_ctx_take_over (GumExecCtx * ctx,
    GumExecCtx * predecessor, gpointer real_address);
static void gum_exec_ctx_retire_unentered (GumExecCtx * ctx);
static gboolean gum_exec_ctx_has_executed (GumExecCtx * ctx);
static gpointer gum_exec_ctx_switch_block (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn);
static gboolean gum_exec_ctx_query_link_target (GumExecCtx * ctx,
    GumExecBlock * block, gpointer from_insn, gpointer * target);
static void gum_exec_ctx_query_block_switch_callback (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn,
    gpointer * target);

static gboolean gum_exec_ctx_revive_block (GumExecCtx * ctx,
    GumExecBlock * block);
static GumExecBlock * gum_exec_ctx_obtain_block_for (GumExecCtx * ctx,
    gpointer real_address, gpointer * code_address);
static void gum_exec_ctx_recompile_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_do_recompile_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void _gum_exec_block_replace (GumExecBlock * block, GumExecCtx * ctx);
static GumExecBlock * _gum_exec_ctx_compile_storage_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_rewrite_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_write_scratch_slab (GumExecCtx * ctx,
    GumExecBlock * block, guint * input_size, guint * output_size,
    guint * slow_size);
static GumExecBlock * gum_exec_ctx_build_block (GumExecCtx * ctx,
    gpointer real_address);
#ifdef GUM_HAVE_STALKER_CACHE
static const GumStalkerCacheUnit * _gum_code_store_find_cache_unit (
    GumCodeStore * store, GumExecCtx * ctx, gconstpointer real_start,
    GumExecBlockFlags flags);
static gboolean gum_code_store_is_foreign_libgum (GumCodeStore * store,
    const GumStalkerCacheUnit * unit);
static gboolean _gum_stalker_has_call_probes_at (GumStalker * self,
    gconstpointer address);
static GumImageAdoption _gum_code_store_adopt_image_block (GumCodeStore * store,
    GumExecCtx * ctx, const GumStalkerCacheUnit * unit, gpointer real_address,
    GumExecBlock ** block);
static void _gum_exec_block_forward (GumExecBlock * block,
    GumExecBlock * target);
static gboolean _gum_store_image_reconsider_block (GumStoreImage * self,
    guint index, GumExecCtx * ctx);
static gboolean gum_store_image_retire_block (GumStoreImage * self, guint index,
    GumExecCtx * ctx);
static GumCachedBlockLookup _gum_cached_block_load (GumExecCtx * ctx,
    GumExecBlock * block, const GumStalkerCacheUnit * unit);
static gboolean _gum_cached_block_parse (GumCachedBlock * self,
    gconstpointer data, gsize size);
static guint64 _gum_cached_block_measure (const GumCachedBlockHeader * header);
static gboolean _gum_cached_block_is_well_formed (const GumCachedBlock * self);
static gboolean _gum_cached_block_owns_slot (const GumCachedBlock * self,
    guint fixup_index);
static GumCachedBlockLookup gum_cached_block_place (const GumCachedBlock * self,
    GumExecCtx * ctx, GumExecBlock * block, const GumStalkerCacheUnit * unit);
static gboolean gum_cache_load_init (GumCacheLoad * self,
    GumExecBlock * block, const GumStalkerCacheUnit * unit,
    const GumCachedBlock * cached);
static gboolean gum_cache_load_resolve_units (GumCacheLoad * self);
static gboolean gum_cache_load_resolve_regions (GumCacheLoad * self);
static gboolean gum_cache_load_apply_fixup (GumCacheLoad * self,
    const GumCachedFixup * fixup);
static gboolean gum_cache_load_resolve (GumCacheLoad * self,
    const GumCachedFixup * fixup, GumAddress * value);
static gboolean _gum_cached_fixup_form_suits_target (
    const GumCachedFixup * self);
static gboolean _gum_cached_fixup_is_slot (const GumCachedFixup * self);
static guint _gum_cached_fixup_measure (const GumCachedFixup * self);
static guint _gum_stalker_measure_fixup_form (GumCachedFixupForm form);
static gboolean _gum_stalker_apply_fixup_form (GumCachedFixupForm form,
    guint8 * field, GumAddress field_address, GumAddress target);
static gboolean gum_encode_pc_relative (guint32 * location, GumAddress pc,
    GumAddress target);
static void gum_encode_page_offset (guint32 * location, GumAddress target);
static GumStalkerRestoreResult _gum_exec_block_restore (GumExecBlock * block,
    GumExecCtx * ctx, gconstpointer cache_data, gsize cache_data_size);
static void _gum_exec_block_describe_cached (GumExecBlock * block,
    gconstpointer cache_data, gsize cache_data_size,
    GumStalkerCachedBlock * details);
static void _gum_exec_ctx_restore_blocks (GumExecCtx * ctx,
    const GumStalkerCachedBlock * available_blocks, guint n_blocks,
    const GumStalkerCachedBlock * requested_block,
    GumStalkerRestoreResult * results);
static void _gum_exec_block_restore_excluded_calls (GumExecBlock * block,
    const GumCachedExcludedCall * calls, guint n_calls);
#endif
static void gum_exec_ctx_compile_new_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_compile_block (GumExecCtx * ctx, GumExecBlock * block,
    GumExecBlock * replaced, gconstpointer input_code, gpointer output_code,
    GumAddress output_pc, guint * input_size, guint * output_size,
    guint * slow_size);
static gconstpointer gum_exec_ctx_query_activation_target (GumExecCtx * ctx,
    GumExecBlock * block, GumExecBlock * replaced);
#ifdef GUM_HAVE_STALKER_CACHE
static void _gum_block_recorder_finish (GumBlockRecorder * self,
    GumExecBlock * block);
static gboolean gum_block_recorder_classify_references (GumBlockRecorder * self,
    GumExecBlock * block);
static gboolean gum_block_recorder_classify_address (GumBlockRecorder * self,
    GumExecBlock * block, GumAddress value, GumCachedFixup * fixup);
static gboolean _gum_exec_block_find_code_part (GumExecBlock * block,
    GumAddress address, GumCodePart * part, gsize * offset);
#endif
static void gum_exec_ctx_maybe_emit_compile_event (GumExecCtx * ctx,
    GumExecBlock * block);

static gboolean gum_stalker_iterator_is_out_of_space (
    GumStalkerIterator * self);
static gsize gum_measure_pending_literals (GumArm64Writer * cw);
static void gum_generator_context_release_user_data_reg (
    GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_exec_block_write_scratch_write_through (GumExecBlock * block,
    GumGeneratorContext * gc);
static arm64_reg gum_generator_context_pick_scratch_reg (
    GumGeneratorContext * gc, arm64_reg lowest);
static gboolean gum_instruction_touches_reg (GumGeneratorContext * gc,
    arm64_reg reg);
static arm64_reg gum_to_x_register (arm64_reg reg);
static gsize gum_scratch_shadow_offset (arm64_reg reg);
static void gum_exec_ctx_write_restore_scratch_reg (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg reg);
static void gum_exec_ctx_write_load_current_ctx (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg reg);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static void gum_write_load_ctx_from_slot (const GumExecCtxSlotLayout * layout,
    GumArm64Writer * cw, arm64_reg reg);
#endif
static void gum_write_load_ctx_from_prolog_frame (GumArm64Writer * cw,
    arm64_reg reg);
static void gum_stalker_invoke_callout (GumCalloutEntry * entry,
    GumExecCtx * ctx, GumCpuContext * cpu_context);
static gsize gum_scratch_spill_offset (arm64_reg reg);
static void gum_exec_ctx_write_spill_pair (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg reg_a, arm64_reg reg_b);
static void gum_exec_ctx_write_restore_pair (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg reg_a, arm64_reg reg_b);
static void gum_exec_ctx_write_block_prefix (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_exec_block_write_patch_point (GumArm64Writer * cw);

static void gum_exec_ctx_write_thunk_prolog (GumExecCtx * ctx,
    gboolean switch_stack, GumArm64Writer * cw);
static void gum_exec_ctx_write_thunk_epilog (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_exec_ctx_write_thunk_jmp_to_block (GumExecCtx * ctx,
    GumArm64Writer * cw, gpointer block_start);
static void gum_exec_ctx_write_prolog (GumExecCtx * ctx, GumPrologType type,
    GumArm64Writer * cw);

static void gum_code_store_write_helpers (GumCodeStore * store,
    GumExecCtx * ctx);
static gsize _gum_exec_ctx_put_helper (GumExecCtx * ctx, guint helper,
    GumCodeSlab * code_slab, gpointer code);
static void gum_write_minimal_prolog_helper (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_minimal_epilog_helper (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_full_prolog_helper (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_full_epilog_helper (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_prolog_helper (GumPrologType type, GumArm64Writer * cw);
static void gum_write_epilog_helper (GumPrologType type, GumArm64Writer * cw);
static void gum_exec_ctx_write_invalidator (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_far_entry (GumArm64Writer * cw);

static gboolean _gum_code_store_link (GumCodeStore * store, GumExecCtx * ctx,
    GumExecBlock * from, gsize code_offset, gpointer target);
#ifdef GUM_HAVE_STALKER_CACHE
static gboolean _gum_store_image_link_late (GumStoreImage * self,
    guint source, gsize code_offset, gpointer target, GumCodeStore * store);
#endif
static gpointer gum_code_store_write_far_link_stub (GumCodeStore * store,
    GumExecCtx * ctx, gconstpointer link_site, gpointer target);
static gsize _gum_exec_ctx_put_far_link_stub (GumExecCtx * ctx,
    GumCodeSlab * code_slab, gpointer code, gpointer target);
static void gum_exec_ctx_write_jmp_to_block_start (GumExecCtx * ctx,
    gpointer block_start);
static gboolean _gum_code_store_publish_ic_entry (GumCodeStore * store,
    GumIcEntry ** table, GumIcEntry * entry);
static gboolean _gum_code_store_publish_new_ic_entry (GumCodeStore * store,
    GumIcEntry ** table, gpointer real_start, gpointer code_start);
static gboolean gum_exec_ctx_publish_excluded_call_target (GumExecCtx * ctx,
    gpointer target);

static GumCodeStore * gum_code_store_new (GumStalker * stalker,
    GumCodeStoreKey * key, GumExecCtx * owner);
static void gum_code_store_dispose (GumCodeStore * store);
static void gum_code_store_free (GumCodeStore * store);
static void _gum_code_store_writers_init (GumCodeStoreWriters * self);
static void _gum_code_store_writers_clear (GumCodeStoreWriters * self);
static gboolean _gum_code_store_is_shareable (GumCodeStore * store);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static gboolean _gum_code_store_is_thread_agnostic (GumCodeStore * store);
#endif
static void _gum_code_store_unlock (GumCodeStore * store);
static void _gum_code_store_request_summon (GumCodeStore * store);
static void gum_code_store_try_summon (GumCodeStore * store);
static void gum_code_store_summon_blocks (GumCodeStore * store);
static void gum_code_store_summon_blocks_on_thread (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void gum_code_store_patch_summons (GumCodeStore * store);
#ifdef GUM_HAVE_STALKER_CACHE
static void gum_code_store_setup_cache (GumCodeStore * store);
static void gum_code_store_teardown_cache (GumCodeStore * store);
static GumCpuFeatures _gum_stalker_query_code_features (GumStalker * self);
static GumAddress _gum_stalker_get_recompile_impl (void);
static void _gum_code_store_writers_init_logs (GumCodeStoreWriters * self);
static void _gum_code_store_writers_clear_logs (GumCodeStoreWriters * self);
static GumStoreImage * gum_code_store_obtain_image (GumCodeStore * store,
    GumExecCtx * ctx, const GumStalkerCacheUnit * unit,
    gconstpointer requested_address);
static void _gum_store_image_load (GumStoreImage * self, GumCodeStore * store,
    GumExecCtx * ctx, gconstpointer requested_address);
static gboolean gum_store_image_can_place (GumCodeStore * store,
    const GumCacheImageHeader * header);
static gsize gum_store_image_measure_data_group (GumCodeStore * store,
    const GumCacheImageDataGroup * entry);
static GumStoreRange * gum_store_image_find_range (GumCodeStore * store,
    gsize code_size, gsize data_size);
static void gum_store_image_place_data_group (GumCodeStore * store,
    const GumCacheImageDataGroup * entry, GumStoreImageDataGroup * group);
static gboolean gum_store_image_map_spans (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header,
    const GumCacheImageSpan * entries);
static guint8 * gum_store_image_map_span (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header,
    const GumCacheImageSpan * entry, GumStalkerCacheView * view);
static gboolean gum_store_image_protect_span (guint8 * code,
    const GumCacheImageHeader * header, const GumCacheImageSpan * entry);
static void gum_store_image_unmap_span (guint8 * code, gsize size,
    const GumStalkerCacheView * view);
static void gum_store_image_add_view_range (GumCodeStore * store,
    guint8 * code, gsize size, const GumStalkerCacheView * view);
static void gum_store_image_place_span (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header,
    const GumCacheImageSpan * entry, GumStoreImageSpan * span);
static void gum_store_image_span_init (GumStoreImageSpan * self,
    GumCodeStore * store, const GumCacheImageHeader * header,
    const GumCacheImageSpan * entry, guint8 * code, gssize writable_delta,
    gboolean is_mapped);
static void gum_store_image_apply_slots (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header);
static gboolean _gum_store_image_call_verdict_holds (GumCodeStore * store,
    GumCachedBlockFlags flags, GumAddress target);
static gboolean _gum_exec_ctx_may_link_image (GumExecCtx * ctx);
static GumExecBlock * _gum_code_store_lookup_image_block (GumCodeStore * store,
    gconstpointer address);
static GumStoreImage * _gum_code_store_find_image_block (GumCodeStore * store,
    gconstpointer address, guint * index);
static void gum_code_store_summon_image_blocks (GumCodeStore * store);
static void gum_code_store_clear_image_blocks (GumCodeStore * store);

static void _gum_store_image_free (GumStoreImage * self);
static void gum_store_image_resolve_units (GumStoreImage * self,
    GumStalkerCache * cache, const GumCacheImageHeader * header);
static void gum_store_image_resolve_regions (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header);
static gboolean gum_store_image_resolve_slot_base (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageSlotGroup * group,
    GumAddress * base);
static gboolean _gum_store_image_find_block (GumStoreImage * self,
    guint64 real_offset, guint * index);
static void gum_store_image_prepare_blocks (GumStoreImage * self,
    GumExecCtx * ctx, gconstpointer requested_address);
static GumExecBlock * _gum_store_image_get_block (GumStoreImage * self,
    guint index);
static GumStoreImageDataGroup * gum_store_image_find_data_group (
    GumStoreImage * self, guint index);
static GumStoreImageSpan * gum_store_image_find_span (GumStoreImage * self,
    guint32 code_offset);
static void gum_store_image_prepare_block (GumStoreImage * self,
    GumStoreImageSpan * span, GumStoreImageDataGroup * data,
    const GumCacheImageBlock * entry, GumExecBlock * block,
    GumCodeStore * store, gpointer real_address);
static gboolean gum_store_image_block_is_valid (GumStoreImage * self,
    GumStoreImageSpan * span, const GumCacheImageBlock * entry,
    GumCodeStore * store, gpointer real_address);
static guint8 gum_store_image_block_flags_for_restore_result (
    GumStalkerRestoreResult result);
static void gum_store_image_activate_block (GumStoreImage * self,
    guint index, GumCodeStore * store);
static void gum_store_image_admit_block (GumStoreImage * self, guint index,
    GumCodeStore * store);
static void _gum_store_image_list_block (GumStoreImage * self, guint index,
    GumCodeStore * store);
static void gum_store_image_divert_failed_blocks (GumStoreImage * self,
    GumCodeStore * store);
static gconstpointer gum_store_image_find_diversion (GumStoreImage * self,
    guint index);
static gboolean gum_store_image_find_replacement (GumStoreImage * self,
    guint index, guint * replacement);
static void gum_store_image_route_activation_targets (GumStoreImage * self,
    GumCodeStore * store);
static void gum_store_image_unlink (GumStoreImage * self,
    const GumCacheImageHeader * header);
static void gum_store_image_apply_late_links (GumStoreImage * self,
    const GumCacheImageHeader * header);
static void gum_store_image_publish_branch_targets (GumStoreImage * self,
    GumCodeStore * store);
static void gum_store_image_publish_branch_target (GumStoreImage * self,
    guint index, GumCodeStore * store);
static void _gum_store_image_verify_units (GumStoreImage * self,
    GumStalkerCache * cache);
static void gum_store_image_invalidate_units (GumStoreImage * self,
    guint64 unit_mask);

static gboolean _gum_cache_image_header_is_valid (
    const GumCacheImageHeader * header, gsize size);
static gboolean gum_cache_image_invalidators_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_data_runs_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_spans_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_data_groups_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_lookup_is_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_slot_groups_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_regions_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_links_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_late_links_are_valid (
    const GumCacheImageHeader * header);
static gboolean gum_cache_image_link_stubs_are_valid (
    const GumCacheImageHeader * header);
static gconstpointer _gum_cache_image_section_data (
    const GumCacheImageHeader * header, GumCacheImageSectionId id);
static guint _gum_cache_image_section_length (
    const GumCacheImageHeader * header, GumCacheImageSectionId id,
    gsize element_size);

static gboolean _gum_cache_image_builder_build_image (gconstpointer recipe,
    gsize recipe_size, const guint8 * unit_id,
    const GumStalkerCacheImageBase * base, GumStalkerCacheEntry * entries,
    guint n_entries, GumStalkerCacheImage * image);
static void gum_cache_image_builder_init (GumCacheImageBuilder * self,
    gconstpointer recipe, GumStalkerCacheImage * image, guint n_entries);
static void gum_cache_image_builder_clear (GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_adopt_base (GumCacheImageBuilder * self,
    const GumStalkerCacheImageBase * base);
static void gum_cache_image_builder_adopt_table (GumCacheImageBuilder * self,
    GumMetalArray * array, GumCacheImageSectionId id);
static void _gum_cache_image_write_templates (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static void gum_cache_image_write_helpers (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static void gum_cache_image_write_invalidator (const GumCacheRecipe * recipe,
    const GumCacheImageTemplates * templates, GumArm64Writer * cw);
static void gum_cache_image_write_far_link_stub (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static void gum_cache_image_write_late_link_stub (
    const GumCacheRecipe * recipe, GumCacheImageTemplates * templates);
static gboolean gum_cache_image_builder_note_invalidator_literal (
    GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_matches_base (
    GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_map_unit (GumCacheImageBuilder * self,
    const guint8 * id, guint * index);
static gboolean gum_cache_image_builder_find_unit (GumCacheImageBuilder * self,
    const guint8 * id, guint * index);
static void gum_cache_image_builder_plan_block (GumCacheImageBuilder * self,
    const GumStalkerCacheEntry * entry);
static gboolean gum_cache_image_builder_accepts_fixups (
    GumCacheImageBuilder * self, const GumCachedBlock * cached);
static gboolean gum_cache_image_builder_map_units (GumCacheImageBuilder * self,
    GumCacheImagePlan * plan);
static gboolean gum_cache_image_builder_map_regions (
    GumCacheImageBuilder * self, GumCacheImagePlan * plan);
static void gum_cache_image_builder_note_region_extents (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan);
static void gum_cache_image_builder_revise_base (GumCacheImageBuilder * self);
static GumCacheImageLinkRequest * gum_cache_image_builder_request_link (
    GumCacheImageBuilder * self, guint32 source, guint32 field,
    guint64 target_offset, guint plan, guint span);
static void gum_cache_image_builder_sort_plans (GumCacheImageBuilder * self);
static gint gum_compare_lookup_entries (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_flag_late_sites (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_lay_out (GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_chunk_can_take (
    GumCacheImageBuilder * self, const GumCacheImageChunk * chunk,
    const GumCacheImagePlan * plan, const guint32 * sizes);
static GumCacheImageChunk * gum_cache_image_builder_open_chunk (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan,
    const guint32 * sizes);
static void gum_cache_image_builder_open_span (GumCacheImageBuilder * self);
static guint32 gum_cache_image_builder_measure_far_link_stubs (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan, guint span);
static guint64 gum_cache_image_builder_measure_stub_area (
    GumCacheImageBuilder * self, guint64 stubs_size);
static void gum_cache_image_builder_close_chunk (GumCacheImageBuilder * self,
    GumCacheImageChunk * chunk);
static guint32 gum_cache_image_builder_measure_helpers (
    GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_can_relocate (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan);
static void gum_cache_image_builder_locate_parts (GumCacheImageBuilder * self,
    const GumCacheImagePlan * plan, guint32 * positions);
static guint32 gum_cache_image_builder_locate_helper (
    GumCacheImageBuilder * self, guint span, guint helper);
static guint32 gum_cache_image_builder_locate_helpers (
    GumCacheImageBuilder * self, guint span);
static gboolean gum_cache_image_builder_relocate (GumCacheImageBuilder * self,
    const GumCacheImagePlan * plan, const guint32 * positions,
    const GumCachedFixup * fixup, guint8 * field);
static void gum_cache_image_builder_index_blocks (GumCacheImageBuilder * self);
static void gum_cache_image_builder_group_data (GumCacheImageBuilder * self);
static void gum_cache_image_builder_request_links (GumCacheImageBuilder * self);
static void gum_cache_image_builder_plan_far_links (
    GumCacheImageBuilder * self);
static gint gum_compare_far_targets (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_place_far_link_stubs (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_assign_stub_literals (
    GumCacheImageBuilder * self, GumCacheImageFarTarget * targets,
    guint n_targets, guint32 stubs_offset, guint32 literals_offset);
static guint gum_cache_image_builder_append_stubs (GumCacheImageBuilder * self,
    const GumCacheImageSpan * span, GumCacheImageFarTarget * targets,
    guint n_targets, GumCacheImageFarTargetFlags flags, guint n_stubs);
static void gum_cache_image_builder_resolve_links (GumCacheImageBuilder * self);
static void gum_cache_image_builder_add_late_link (
    GumCacheImageBuilder * self, const GumCacheImageLinkRequest * request,
    const GumCacheImagePlan * plan, const guint32 * positions, guint32 field);
static gint gum_compare_links (gconstpointer a, gconstpointer b);
static gint _gum_cache_image_compare_late_links (gconstpointer a,
    gconstpointer b);
static const GumCacheImageFarTarget * gum_cache_image_builder_find_far_target (
    GumCacheImageBuilder * self, guint64 key);
static gboolean gum_cache_image_builder_find_target (
    GumCacheImageBuilder * self, guint64 real_offset,
    GumCacheImageTarget * target);
static const GumCacheImagePlan * gum_cache_image_builder_find_plan (
    GumCacheImageBuilder * self, guint64 real_offset);
static gboolean gum_cache_image_builder_find_base_block (
    GumCacheImageBuilder * self, guint64 real_offset, guint32 * index);
static guint gum_cache_image_builder_find_span (GumCacheImageBuilder * self,
    guint32 code_offset);
static void gum_cache_image_builder_count (GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit (GumCacheImageBuilder * self);
static void gum_cache_image_builder_collect_data_runs (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_add_data_run (GumCacheImageBuilder * self,
    guint32 offset, guint32 size);
static gint gum_compare_data_runs (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_bake_links (GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_late_link_stubs (
    GumCacheImageBuilder * self);
static void _gum_cache_image_put_late_link_stub (
    const GumCacheImageTemplates * self, guint8 * code, GumAddress pc,
    GumAddress cell, GumAddress miss_target);
static guint gum_cache_image_builder_count_base_lookup (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_base (GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_lookup (GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_link_stub_table (
    GumCacheImageBuilder * self);
static gint gum_compare_link_stubs (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_emit_base_slots (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_span (GumCacheImageBuilder * self,
    guint index);
static void gum_cache_image_builder_emit_far_link_stubs (
    GumCacheImageBuilder * self);
static void _gum_cache_image_put_far_link_stub (
    const GumCacheImageTemplates * self, guint8 * code, GumAddress pc,
    GumAddress literal);
static void gum_cache_image_builder_emit_block (GumCacheImageBuilder * self,
    const GumCacheImagePlan * plan);
static void gum_cache_image_builder_write_trampoline (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan,
    const guint32 * positions);
static gboolean _gum_cache_image_put_trampoline (
    const GumCacheImageTemplates * self, guint8 * code, GumAddress pc,
    GumAddress literal, GumAddress helpers);
static void gum_cache_image_builder_fill_slot (GumCacheImageBuilder * self,
    const GumCacheImagePlan * plan, const guint32 * positions,
    const GumCachedFixup * fixup);
static void gum_cache_image_builder_add_slot (GumCacheImageBuilder * self,
    guint span, guint kind, guint arg, guint32 location);
static void gum_cache_image_builder_describe (GumCacheImageBuilder * self);
static guint gum_cache_image_builder_index_slot_group (
    GumCacheImageBuilder * self, guint span, guint kind, guint arg);
static guint gum_cache_image_builder_find_data_group (
    GumCacheImageBuilder * self, guint32 block);
static guint32 gum_cache_image_builder_measure_chunk (const guint32 * sizes);
static guint64 gum_cache_image_far_target_make (guint span, guint32 block);
static guint gum_cache_image_far_target_get_span (guint64 target);
static guint32 gum_cache_image_far_target_get_block (guint64 target);
static gboolean gum_cache_image_far_target_is_new (
    const GumCacheImageFarTarget * self);

static guint gum_cache_image_plan_map_arg (const GumCacheImagePlan * self,
    const GumCachedFixup * fixup);
static const guint8 * gum_cache_image_plan_get_source (
    const GumCacheImagePlan * self, GumCodePart part);
#endif
static GumCodeSlab * gum_code_store_add_code_slab (GumCodeStore * store,
    GumCodeSlab * code_slab);
static GumSlowSlab * gum_code_store_add_slow_slab (GumCodeStore * store,
    GumSlowSlab * slow_slab);
static GumDataSlab * gum_code_store_add_data_slab (GumCodeStore * store,
    GumDataSlab * data_slab);
static gpointer gum_code_store_take_code (GumCodeStore * store, gsize size);
static gpointer gum_code_store_take_data (GumCodeStore * store, gsize size);
static void gum_code_store_add_range (GumCodeStore * store);
static gboolean _gum_code_store_contains (GumCodeStore * store,
    gconstpointer address);
static gboolean _gum_code_store_is_excluding_call (GumCodeStore * store,
    gconstpointer target);
static gboolean gum_code_store_is_excluding (GumCodeStore * store,
    gconstpointer address);
static gboolean gum_code_store_has_exclusions (GumCodeStore * store);
static gpointer _gum_stalker_resolve_indirect_jump (gconstpointer code);
static GumIcEntry * _gum_code_store_obtain_excluded_call_target (
    GumCodeStore * store, gpointer target);
#ifdef GUM_HAVE_STALKER_CACHE
static void _gum_block_recorder_start (GumBlockRecorder * self,
    const GumStalkerCacheUnit * unit);
static void _gum_code_store_start_logging_references (GumCodeStore * self);
static void _gum_code_store_stop_logging_references (GumCodeStore * self,
    GumMetalArray * references);
static void gum_append_code_references (GumMetalArray * references,
    GumMetalArray * log);
static void _gum_code_store_log_address (GumCodeStore * self,
    GumAddress field, GumAddress target);
static gboolean gum_block_recorder_classify_branch_target (
    GumBlockRecorder * self, GumExecBlock * block, GumCodePart part,
    const GumCodeReference * reference, GumCachedFixup * fixup);
static gboolean gum_block_recorder_find_ic_table (GumBlockRecorder * self,
    GumAddress address, guint * index, gsize * offset);
static gboolean gum_block_recorder_find_cache_region (GumBlockRecorder * self,
    GumAddress address, guint * index, gsize * offset);
static gboolean gum_block_recorder_index_cache_unit (GumBlockRecorder * self,
    const GumStalkerCacheUnit * unit, guint * index);
static gboolean gum_block_recorder_find_helper (GumBlockRecorder * self,
    GumAddress address, guint * index);
static void gum_block_recorder_serialize (GumBlockRecorder * self,
    GumExecBlock * block);
static void gum_block_recorder_resolve_links (GumBlockRecorder * self);
static void _gum_block_recorder_maybe_store (GumBlockRecorder * self,
    GumExecBlock * block);
static void _gum_code_store_withhold_block (GumCodeStore * store,
    GumExecBlock * block);
static void _gum_code_store_spread_exclusive_access (GumCodeStore * store,
    GumExecBlock * block);
static void _gum_store_image_mark_exclusive_successors (GumStoreImage * self,
    guint index, guint depth);
static void gum_store_image_mark_exclusive_successor (GumStoreImage * self,
    guint index, guint depth);
static guint gum_store_image_follow_diversion (GumStoreImage * self,
    guint index);
static guint gum_store_image_find_first_link (GumStoreImage * self,
    guint source);
static guint gum_store_image_find_first_late_link (GumStoreImage * self,
    guint source);
static void _gum_block_recorder_note_callout (GumBlockRecorder * self,
    GumAddress location, const GumCalloutEntry * entry);
#endif
static void gum_code_store_write_prolog_with_loaded_ctx (GumCodeStore * store,
    GumPrologType type, GumArm64Writer * cw);
static void gum_write_prolog_with_helper (gpointer helper,
    gboolean switch_stack, GumArm64Writer * cw);
static void gum_code_store_write_epilog (GumCodeStore * store,
    GumPrologType type, GumArm64Writer * cw);
static void gum_write_epilog_with_helper (gpointer helper, GumArm64Writer * cw);
static void gum_code_store_write_epilog_loading_resume_at (GumCodeStore * store,
    GumPrologType type, gboolean spill_x16_x17, GumArm64Writer * cw);
static void gum_write_pop_prolog_frame (gpointer epilog_helper,
    GumArm64Writer * cw);
static void gum_write_restore_prolog_scratch_regs (GumArm64Writer * cw);
static guint32 _gum_stalker_encode_jump (GumAddress field,
    GumAddress target);
static gboolean _gum_stalker_can_jump (GumAddress field, GumAddress target);
#ifdef GUM_HAVE_STALKER_CACHE
static GumAddress _gum_stalker_decode_jump (guint32 value, GumAddress field);
#endif
static gboolean _gum_code_store_can_enter_directly (GumCodeStore * store,
    gconstpointer field, gconstpointer target);
static void _gum_code_store_update_field (GumCodeStore * store, GumSlab * slab,
    gpointer location, guint32 value, GumFieldWriteMode mode,
    GumCodeWriteBatch * batch);
static void gum_code_store_patch_field (GumCodeStore * store, GumSlab * slab,
    gpointer location, guint32 value);
static void gum_code_store_write_field (GumCodeStore * store, GumSlab * slab,
    gpointer location, guint32 value);
static void gum_code_store_write_code (GumSlab * slab,
    gconstpointer location, guint32 value);
#ifdef GUM_HAVE_STALKER_CACHE
static void _gum_code_write_batch_init (GumCodeWriteBatch * self);
static void _gum_code_write_batch_write_code (GumCodeWriteBatch * self,
    GumSlab * slab, gconstpointer location, guint32 value);
static void gum_code_write_batch_queue (GumCodeWriteBatch * self,
    gconstpointer location, guint32 value);
static void _gum_code_write_batch_finish (GumCodeWriteBatch * self);
static gint gum_compare_code_patches (gconstpointer a, gconstpointer b);
static gpointer gum_code_write_batch_find_page (GumCodeWriteBatch * self,
    const GumStalkerCacheCodePatch * patch);
#endif
static gboolean gum_code_store_ic_table_contains (GumCodeStore * store,
    GumIcEntry ** table, gconstpointer real_start);
static void gum_code_store_insert_ic_entry (GumCodeStore * store,
    GumIcEntry ** table, GumIcEntry * entry);
static void _gum_code_store_await_activation (GumCodeStore * store,
    GumExecCtx * ctx, gconstpointer target);
static void _gum_code_store_forget_activation (GumCodeStore * store,
    GumExecCtx * ctx);
static gboolean _gum_code_store_awaits_activation_at (GumCodeStore * store,
    gconstpointer address);
static void gum_code_store_update_entries_at (GumCodeStore * store,
    gconstpointer address);
#ifdef GUM_HAVE_STALKER_CACHE
static void _gum_block_recorder_note_call_check (GumBlockRecorder * self,
    gconstpointer target, gboolean is_excluded);
static void _gum_block_recorder_note_link (GumBlockRecorder * self,
    GumExecBlock * block, GumAddress field, gconstpointer target);
#endif
static GumIcEntry ** _gum_code_store_new_ic_table (GumCodeStore * store);
#ifdef GUM_HAVE_STALKER_CACHE
static void _gum_block_recorder_note_ic_table (GumBlockRecorder * self,
    GumIcEntry ** table);
#endif

static void _gum_code_store_key_init (GumCodeStoreKey * self,
    GumStalker * stalker, GumStalkerTransformer * transformer,
    GumEventType sink_mask, GumThreadId thread_id);
static void gum_code_store_key_clear (GumCodeStoreKey * self);
static gboolean gum_code_store_key_is_shareable (const GumCodeStoreKey * self,
    GumStalker * stalker);
static gboolean gum_code_store_key_equals (const GumCodeStoreKey * self,
    const GumCodeStoreKey * other);
static gboolean gum_code_store_key_cache_regions_equal (
    const GumStalkerCacheRegion * a, guint n_a, const GumStalkerCacheRegion * b,
    guint n_b);
static gboolean gum_code_store_key_exclusions_equal (const GumMemoryRange * a,
    guint n_a, const GumMemoryRange * b, guint n_b);
static gint gum_code_store_key_classify_trust (gint trust_threshold);

static GumExecBlock * _gum_exec_block_new (GumExecCtx * ctx);
static void _gum_code_store_maybe_create_new_code_slabs (GumCodeStore * store,
    GumExecCtx * ctx);
static void _gum_code_store_maybe_create_new_data_slab (GumCodeStore * store);
static void _gum_exec_block_write_trampoline (GumExecBlock * block);
static gpointer _gum_exec_block_get_trampoline (GumExecBlock * block);
static void _gum_exec_block_clear (GumExecBlock * block);
static void _gum_exec_block_release_callouts (GumExecBlock * block);
static gconstpointer gum_exec_ctx_check_address_for_exclusion (
    GumExecCtx * ctx, gconstpointer address);
static void _gum_exec_block_commit (GumExecBlock * block);
static void _gum_exec_block_invalidate (GumExecBlock * block);
static void _gum_exec_block_update_patch_point (GumExecBlock * block);
static gconstpointer _gum_exec_block_compute_entry_target (
    GumExecBlock * block);
static void _gum_exec_block_route_entry (GumExecBlock * block,
    gconstpointer target, GumFieldWriteMode mode, GumCodeWriteBatch * batch);
static gconstpointer _gum_exec_block_resolve_entry (GumExecBlock * block,
    gconstpointer target);
#ifdef GUM_HAVE_STALKER_CACHE
static gboolean _gum_exec_block_enters_through (GumExecBlock * block,
    gconstpointer target);
#endif
static gpointer _gum_exec_block_get_patch_point (GumExecBlock * block);
static gpointer _gum_exec_block_get_body (GumExecBlock * block);
static gpointer _gum_exec_block_get_snapshot_start (GumExecBlock * block);
static gboolean _gum_exec_block_matches_real_code (GumExecBlock * block);
static void _gum_exec_block_add_flags (GumExecBlock * block,
    GumExecBlockFlags flags);

static void gum_exec_block_backpatch_call (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    gsize code_offset, gpointer ret_real_address);
static void gum_exec_block_backpatch_jmp (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    gsize code_offset);
static void gum_exec_block_backpatch_inline_cache (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_jump_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_call_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_branch_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    GumIcEntry ** targets, GumBackpatchType type);
static GumIcEntry * _gum_exec_block_get_ic_entry (GumExecBlock * block);

static GumVirtualizationRequirements gum_exec_block_virtualize_branch_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
static void _gum_exec_block_add_excluded_call (GumExecBlock * block,
    GumAddress return_address, gsize code_offset,
    gpointer real_return_address);
#endif
static GumVirtualizationRequirements gum_exec_block_virtualize_ret_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
static GumVirtualizationRequirements gum_exec_block_virtualize_sysenter_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
#ifdef HAVE_LINUX
static GumVirtualizationRequirements gum_exec_block_virtualize_linux_sysenter (
    GumExecBlock * block, GumGeneratorContext * gc);
static void gum_exec_block_put_aligned_syscall (GumExecBlock * block,
    GumGeneratorContext * gc, const cs_insn * insn);
#endif

static void gum_exec_block_write_call_invoke_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_ctx_write_begin_call (GumExecCtx * ctx,
    GumArm64Writer * cw, gpointer ret_addr);
static void gum_exec_ctx_write_end_call (GumExecCtx * ctx, GumArm64Writer * cw);
static void gum_write_scratch_regs_to_shadow (GumArm64Writer * cw,
    arm64_reg ctx_reg);
static void gum_exec_block_write_load_branch_target (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc,
    GumArm64Writer * cw);
static void gum_load_real_register_into (arm64_reg target_register,
    arm64_reg source_register, GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_load_real_register_from_minimal_frame_into (
    arm64_reg target_register, arm64_reg source_register,
    GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_load_real_register_from_full_frame_into (
    arm64_reg target_register, arm64_reg source_register,
    GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_exec_block_backpatch_excluded_call (GumExecBlock * block,
    GumExecCtx * ctx, gpointer target, gpointer from_insn);
static void gum_exec_block_write_jmp_transfer_code (GumExecBlock * block,
    const GumBranchTarget * target, GumExecCtxReplaceCurrentBlockFunc func,
    GumGeneratorContext * gc);
static void gum_exec_block_write_ret_transfer_code (GumExecBlock * block,
    GumGeneratorContext * gc, arm64_reg ret_reg);
static void gum_exec_block_write_chaining_return_code (GumExecBlock * block,
    GumGeneratorContext * gc, arm64_reg ret_reg);
static void gum_exec_block_write_slab_transfer_code (GumArm64Writer * from,
    GumArm64Writer * to);
static void gum_exec_block_backpatch_slab (GumExecBlock * block,
    GumExecCtx * ctx, gpointer target);
static GumExecBlockFlags gum_exec_block_query_inherited_flags (
    GumExecBlock * reference, gconstpointer real_address);
static void gum_exec_block_propagate_exclusive_access_state (
    GumExecBlock * block);
static void gum_exec_ctx_write_adjust_depth (GumExecCtx * ctx,
    GumArm64Writer * cw, gssize adj);
static arm64_reg gum_exec_block_write_inline_cache_code (GumExecBlock * block,
    arm64_reg target_reg, GumInlineCacheFallback fallback,
    GumGeneratorContext * gc, GumArm64Writer * cw, GumArm64Writer * cws);
static void gum_write_branch_target_lookup (guint index_bits,
    GumInlineCacheFallback fallback, arm64_reg lookup_reg, gconstpointer hit,
    GumArm64Writer * cw);
static void gum_write_restore_ic_scratch_regs (GumArm64Writer * cw);

static void gum_exec_block_write_call_event_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc,
    GumCodeContext cc);
static void gum_exec_block_write_ret_event_code (GumExecBlock * block,
    GumGeneratorContext * gc, GumCodeContext cc);
static void gum_exec_block_write_exec_event_code (GumExecBlock * block,
    GumGeneratorContext * gc, GumCodeContext cc);
static void gum_exec_block_write_block_event_code (GumExecBlock * block,
    GumGeneratorContext * gc, GumCodeContext cc);
static void gum_exec_block_write_unfollow_check_code (GumExecBlock * block,
    GumGeneratorContext * gc, GumCodeContext cc);

static void gum_exec_block_maybe_write_call_probe_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_call_probe_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_invoke_call_probes (GumExecBlock * block,
    GumExecCtx * ctx, GumCpuContext * cpu_context);

static void gum_exec_block_open_prolog (GumExecBlock * block,
    GumPrologType type, GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_exec_block_close_prolog (GumExecBlock * block,
    GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_exec_block_close_prolog_loading_resume_at (
    GumExecBlock * block, GumGeneratorContext * gc, GumArm64Writer * cw);

static GumCodeSlab * gum_code_slab_new (GumCodeStore * store);
static void gum_code_slab_init (GumCodeSlab * code_slab, gsize slab_size,
    gssize writable_delta, GumDataSlab * pool, GumStalker * stalker);
static void gum_slow_slab_init (GumSlowSlab * slow_slab, gsize slab_size,
    gssize writable_delta, GumDataSlab * pool, GumStalker * stalker);

static GumDataSlab * gum_data_slab_new (GumCodeStore * store, gsize slab_size);
static void gum_data_slab_init (GumDataSlab * data_slab, gsize slab_size);

static void _gum_code_slab_init_scratch (GumCodeSlab * scratch_slab,
    gsize slab_size);

static void gum_slab_init (GumSlab * slab, gsize slab_size, gsize header_size);
static gsize _gum_slab_available (GumSlab * self);
static gpointer gum_slab_start (GumSlab * self);
static gpointer _gum_slab_end (GumSlab * self);
static gpointer _gum_slab_cursor (GumSlab * self);
static gpointer _gum_slab_writable (GumSlab * self, gconstpointer code);
static gpointer _gum_slab_reserve (GumSlab * self, gsize size);
static gpointer gum_slab_try_reserve (GumSlab * self, gsize size);
static gboolean _gum_slab_list_enumerate (GumSlab * head,
    GumFoundRangeFunc func, gpointer user_data);

static void gum_address_map_init (GumAddressMap * self, GumCodeStore * store);
static gpointer _gum_address_map_lookup (GumAddressMap * self,
    gconstpointer key);
static void _gum_address_map_insert (GumAddressMap * self, gconstpointer key,
    gpointer value);
static GumAddressMapEntry * gum_address_map_find (GumAddressMap * self,
    gconstpointer key);
static void gum_address_map_grow (GumAddressMap * self);
static GumAddressMapEntry * gum_address_map_new_entry (GumAddressMap * self);
static gsize gum_address_map_hash (GumAddressMap * self, gconstpointer key);

static GumStoreRange * _gum_store_range_new (GumStalker * stalker,
    gsize code_size);
static void gum_store_range_free (GumStoreRange * self);
static gpointer _gum_store_range_take_code (GumStoreRange * self, gsize size);
static gpointer _gum_store_range_take_data (GumStoreRange * self, gsize size);
static void gum_store_range_commit (gpointer address, gsize size,
    GumPageProtection prot);
static gboolean _gum_store_range_contains_code (GumStoreRange * self,
    gconstpointer address);

static gpointer gum_find_thread_exit_implementation (void);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static GumTlsKey gum_claim_exec_ctx_key (void);
static gboolean gum_try_create_tls_key (GumTlsKey * key);
static gboolean gum_discover_exec_ctx_slot_layout (GumExecCtxSlot * slot);
#endif
#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
static gboolean gum_locate_tls_key_value (GumTlsKey key, GumTlsKey helper,
    GumExecCtxSlotLayout * layout);
static const guint8 * gum_find_tls_key_value (const guint8 * start,
    gsize size, GumTlsKey key, GumTlsKey helper);
#endif
static void gum_reset_code_writer (GumArm64Writer * cw, gpointer code,
    gssize writable_delta, GumDataSlab * pool);
static void gum_sync_literal_pool (GumArm64Writer * cw, GumDataSlab * pool);
static gpointer gum_reserve_literal_pool_data (GumArm64Writer * cw, gsize size,
    GumAddress * address);

static gboolean _gum_code_store_publish_branch_target (GumCodeStore * store,
    GumIcEntry ** targets, GumIcEntry * entry);
static gsize _gum_code_store_branch_target_index (GumCodeStore * store,
    gconstpointer real_address);
static gsize _gum_code_store_compute_branch_targets_size (guint index_bits);

G_DEFINE_TYPE_WITH_CODE (GumStalker, gum_stalker, G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (GUM_TYPE_UNWIND_PC_TRANSLATOR,
                             gum_stalker_unwind_translator_iface_init))

static GumExecCtxSlot _gum_stalker_exec_ctx_slot;

static gpointer gum_unfollow_me_address;
static gpointer gum_deactivate_address;
static gpointer gum_thread_exit_address;

static GumIcEntry ** gum_no_branch_targets;
static gpointer gum_departure_gate;

gboolean
gum_stalker_is_supported (void)
{
  return TRUE;
}

static void
gum_stalker_class_init (GumStalkerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = gum_stalker_dispose;
  object_class->finalize = gum_stalker_finalize;
  object_class->get_property = gum_stalker_get_property;
  object_class->set_property = gum_stalker_set_property;

  g_object_class_install_property (object_class, PROP_IC_ENTRIES,
      g_param_spec_uint ("ic-entries", "IC Entries", "Inline Cache Entries",
      2, 32, 2, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));

  gum_unfollow_me_address = gum_strip_code_pointer (gum_stalker_unfollow_me);
  gum_deactivate_address = gum_strip_code_pointer (gum_stalker_deactivate);
  gum_thread_exit_address = gum_find_thread_exit_implementation ();
  gum_no_branch_targets = gum_memory_allocate (NULL,
      _gum_code_store_compute_branch_targets_size (
        GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS),
      gum_query_page_size (), GUM_PAGE_READ);

  gum_exec_ctx_slot_claim (&_gum_stalker_exec_ctx_slot);
}

static void
gum_stalker_unwind_translator_iface_init (gpointer iface,
                                          gpointer iface_data)
{
  GumUnwindPcTranslatorInterface * pc_iface = iface;

  pc_iface->translate = gum_stalker_translate_unwind_pc;
  pc_iface->install_resume_context = gum_stalker_install_unwind_resume_context;
}

static void
gum_stalker_init (GumStalker * self)
{
  gsize page_size;

  self->exclusions = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  self->trust_threshold = 1;

  gum_spinlock_init (&self->probe_lock);
  self->probe_target_by_id = g_hash_table_new_full (NULL, NULL, NULL, NULL);
  self->probe_array_by_address = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) g_ptr_array_unref);

  page_size = gum_query_page_size ();

  self->thunks_size = page_size;
  self->code_slab_size_initial =
      GUM_ALIGN_SIZE (GUM_CODE_SLAB_SIZE_INITIAL, page_size);
  self->pool_slab_size_initial =
      GUM_ALIGN_SIZE (GUM_POOL_SLAB_SIZE_INITIAL, page_size);
  self->slow_slab_size_initial =
      GUM_ALIGN_SIZE (GUM_SLOW_SLAB_SIZE_INITIAL, page_size);
  self->data_slab_size_initial =
      GUM_ALIGN_SIZE (GUM_DATA_SLAB_SIZE_INITIAL, page_size);
  self->code_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC, page_size);
  self->pool_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC, page_size);
  self->slow_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC, page_size);
  self->data_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_DATA_SLAB_SIZE_DYNAMIC, page_size);
  self->scratch_slab_size = GUM_ALIGN_SIZE (GUM_SCRATCH_SLAB_SIZE, page_size);
  self->unit_size =
      self->code_slab_size_dynamic +
      self->pool_slab_size_dynamic +
      self->slow_slab_size_dynamic;
  self->ctx_header_size = GUM_ALIGN_SIZE (sizeof (GumExecCtx), page_size);
  self->ctx_size =
      self->ctx_header_size +
      self->thunks_size +
      0;
  self->shared_code_range_size = GUM_SHARED_CODE_RANGE_SIZE;
  self->private_code_range_size = GUM_PRIVATE_CODE_RANGE_SIZE;
  self->entry_reach = GUM_DIRECT_BRANCH_REACH;
#ifdef GUM_HAVE_STALKER_CACHE
  self->cache_image_span_size = GUM_DIRECT_BRANCH_REACH;
  self->cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;
#endif
  self->range_header_size = GUM_ALIGN_SIZE (sizeof (GumStoreRange), page_size);
  self->store_header_size = GUM_ALIGN_SIZE (sizeof (GumCodeStore), page_size);
  self->store_size =
      self->store_header_size +
      self->code_slab_size_initial +
      self->pool_slab_size_initial +
      self->slow_slab_size_initial +
      self->scratch_slab_size +
      0;

  self->thunks_offset = self->ctx_header_size;
  self->code_slab_offset = self->store_header_size;
  self->pool_slab_offset =
      self->code_slab_offset + self->code_slab_size_initial;
  self->slow_slab_offset =
      self->pool_slab_offset + self->pool_slab_size_initial;
  self->scratch_slab_offset =
      self->slow_slab_offset + self->slow_slab_size_initial;

  self->page_size = page_size;
  self->cpu_features = gum_query_cpu_features ();
  if (gum_query_rwx_support () != GUM_RWX_NONE)
    self->code_write_mode = GUM_CODE_WRITE_IN_PLACE;
  else if (gum_memory_can_alias_writable ())
    self->code_write_mode = GUM_CODE_WRITE_VIA_ALIAS;
  else
    self->code_write_mode = GUM_CODE_WRITE_WHILE_THAWED;

  g_mutex_init (&self->mutex);
  self->contexts = NULL;

  self->unwind_broker = gum_unwind_broker_obtain ();
  gum_unwind_broker_add_pc_translator (self->unwind_broker,
      GUM_UNWIND_PC_TRANSLATOR (self));
}

static void
gum_stalker_dispose (GObject * object)
{
  GumStalker * self = GUM_STALKER (object);

  if (self->unwind_broker != NULL)
  {
    gum_unwind_broker_remove_pc_translator (self->unwind_broker,
        GUM_UNWIND_PC_TRANSLATOR (self));
    g_object_unref (self->unwind_broker);
    self->unwind_broker = NULL;
  }

  G_OBJECT_CLASS (gum_stalker_parent_class)->dispose (object);
}

static void
gum_stalker_finalize (GObject * object)
{
  GumStalker * self = GUM_STALKER (object);

  g_hash_table_unref (self->probe_array_by_address);
  g_hash_table_unref (self->probe_target_by_id);

  g_array_free (self->exclusions, TRUE);

#ifdef GUM_HAVE_STALKER_CACHE
  if (self->cache != NULL)
  {
    _gum_stalker_cache_flush (self->cache);
    _gum_stalker_cache_unref (self->cache);
  }
#endif
  g_free (self->cache_dir);

  g_assert (self->contexts == NULL);
  g_assert (self->shared_stores == NULL);
  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (gum_stalker_parent_class)->finalize (object);
}

static void
gum_stalker_get_property (GObject * object,
                          guint property_id,
                          GValue * value,
                          GParamSpec * pspec)
{
  GumStalker * self = GUM_STALKER (object);

  switch (property_id)
  {
    case PROP_IC_ENTRIES:
      g_value_set_uint (value, self->ic_entries);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
gum_stalker_set_property (GObject * object,
                          guint property_id,
                          const GValue * value,
                          GParamSpec * pspec)
{
  GumStalker * self = GUM_STALKER (object);

  switch (property_id)
  {
    case PROP_IC_ENTRIES:
      self->ic_entries = g_value_get_uint (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

GumStalker *
gum_stalker_new (void)
{
  return g_object_new (GUM_TYPE_STALKER, NULL);
}

void
gum_stalker_exclude (GumStalker * self,
                     const GumMemoryRange * range)
{
  g_array_append_val (self->exclusions, *range);
}

static gboolean
_gum_stalker_is_excluding (GumStalker * self,
                           gconstpointer address)
{
  GArray * exclusions = self->exclusions;
  guint i;

  for (i = 0; i != exclusions->len; i++)
  {
    GumMemoryRange * r = &g_array_index (exclusions, GumMemoryRange, i);

    if (GUM_MEMORY_RANGE_INCLUDES (r, GUM_ADDRESS (address)))
      return TRUE;
  }

  return FALSE;
}

gint
gum_stalker_get_trust_threshold (GumStalker * self)
{
  return self->trust_threshold;
}

void
gum_stalker_set_trust_threshold (GumStalker * self,
                                 gint trust_threshold)
{
  self->trust_threshold = trust_threshold;
}

const gchar *
gum_stalker_get_cache_dir (GumStalker * self)
{
  return self->cache_dir;
}

gboolean
gum_stalker_set_cache_dir (GumStalker * self,
                           const gchar * path,
                           GError ** error)
{
#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCache * cache = NULL;

  if (path != NULL)
  {
    GumStalkerCacheUnit own_unit;

    if (!gum_stalker_identify_own_cache_unit (self, &own_unit, error))
      return FALSE;

    cache = _gum_stalker_cache_new (path, &own_unit, error);
    if (cache == NULL)
      return FALSE;
  }

  GUM_STALKER_LOCK (self);

  g_free (self->cache_dir);
  self->cache_dir = g_strdup (path);

  if (self->cache != NULL)
  {
    _gum_stalker_cache_flush (self->cache);
    _gum_stalker_cache_unref (self->cache);
  }
  self->cache = cache;
  if (cache != NULL)
  {
    _gum_stalker_cache_set_journal_threshold (cache,
        self->cache_journal_threshold);
  }

  GUM_STALKER_UNLOCK (self);

  return TRUE;
#else
  if (path != NULL)
    return gum_stalker_check_cache_support (self, error);

  g_clear_pointer (&self->cache_dir, g_free);

  return TRUE;
#endif
}

gboolean
gum_stalker_check_cache_support (GumStalker * self,
                                 GError ** error)
{
#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCacheUnit own_unit;

  return gum_stalker_identify_own_cache_unit (self, &own_unit, error);
#else
  g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is not supported on this platform");
  return FALSE;
#endif
}

#ifdef GUM_HAVE_STALKER_CACHE

static gboolean
gum_stalker_identify_own_cache_unit (GumStalker * self,
                                     GumStalkerCacheUnit * unit,
                                     GError ** error)
{
  if (!_gum_stalker_exec_ctx_slot.has_layout ||
      self->cache_obstacle == GUM_STALKER_CACHE_OBSTACLE_EXEC_CTX_SLOT_LAYOUT)
  {
    g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
        "Stalker's code cache is unavailable in this process: unable to "
        "discover the thread-local storage layout");
    return FALSE;
  }

  if (!_gum_stalker_cache_identify_own_unit (unit) ||
      self->cache_obstacle == GUM_STALKER_CACHE_OBSTACLE_OWN_UNIT)
  {
    g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
        "Stalker's code cache is unavailable in this process: unable to "
        "identify the image containing Gum, as it has no unique ID and is "
        "not mapped from a file");
    return FALSE;
  }

  return TRUE;
}

#endif

void
gum_stalker_flush (GumStalker * self)
{
  GSList * sinks, * cur;

  GUM_STALKER_LOCK (self);

#ifdef GUM_HAVE_STALKER_CACHE
  if (self->cache != NULL)
    _gum_stalker_cache_flush (self->cache);
#endif

  sinks = NULL;
  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    sinks = g_slist_prepend (sinks, g_object_ref (ctx->sink));

#ifdef GUM_HAVE_STALKER_CACHE
    if (ctx->store->cache != NULL && ctx->store->cache != self->cache)
      _gum_stalker_cache_flush (ctx->store->cache);
#endif
  }

  GUM_STALKER_UNLOCK (self);

  for (cur = sinks; cur != NULL; cur = cur->next)
  {
    GumEventSink * sink = cur->data;

    gum_event_sink_flush (sink);
  }

  g_slist_free_full (sinks, g_object_unref);
}

void
gum_stalker_stop (GumStalker * self)
{
  GSList * cur;

  gum_spinlock_acquire (&self->probe_lock);
  g_hash_table_remove_all (self->probe_target_by_id);
  g_hash_table_remove_all (self->probe_array_by_address);
  self->any_probes_attached = FALSE;
  gum_spinlock_release (&self->probe_lock);

rescan:
  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    if (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_ACTIVE)
    {
      GumThreadId thread_id = ctx->thread_id;

      GUM_STALKER_UNLOCK (self);

      gum_stalker_unfollow (self, thread_id);

      goto rescan;
    }
  }

  GUM_STALKER_UNLOCK (self);

  gum_stalker_garbage_collect (self);
}

gboolean
gum_stalker_garbage_collect (GumStalker * self)
{
  gboolean have_pending_garbage;
  GSList * cur;

rescan:
  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    if (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_DEPARTED ||
        !gum_process_has_thread (ctx->thread_id))
    {
      GUM_STALKER_UNLOCK (self);

      gum_stalker_destroy_exec_ctx (self, ctx);

      goto rescan;
    }

    if (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_UNFOLLOW_PENDING &&
        ctx->store->owner == NULL)
    {
      _gum_code_store_request_summon (ctx->store);
    }
  }

  have_pending_garbage = self->contexts != NULL;

  GUM_STALKER_UNLOCK (self);

  return have_pending_garbage;
}

GumFollowResult
_gum_stalker_do_follow_me (GumStalker * self,
                           GumStalkerTransformer * transformer,
                           GumEventSink * sink,
                           gpointer ret_addr)
{
  GumExecCtx * ctx;
  gpointer code_address;
  GumFollowResult result;

  ctx = gum_stalker_create_exec_ctx (self, gum_process_get_current_thread_id (),
      transformer, sink);
  gum_stalker_attach_exec_ctx (ctx);

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, ret_addr,
      &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, ret_addr))
  {
    gum_stalker_destroy_exec_ctx (self, ctx);
    result.scratch_shadow = NULL;
    result.resume_at = ret_addr;
    return result;
  }

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  ctx->follow_return_address = ret_addr;
  result.scratch_shadow = ctx->scratch_shadow;
  result.resume_at = (guint8 *) code_address + GUM_RESTORATION_PROLOG_SIZE;
  return result;
}

void
gum_stalker_unfollow_me (GumStalker * self)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return;

  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_UNFOLLOW_PENDING);

  if (!gum_exec_ctx_maybe_unfollow (ctx, NULL))
    return;

  g_assert (ctx->unfollow_called_while_still_following);

  gum_stalker_destroy_exec_ctx (self, ctx);
}

gboolean
gum_stalker_is_following_me (GumStalker * self)
{
  return gum_stalker_get_exec_ctx () != NULL;
}

void
gum_stalker_follow (GumStalker * self,
                    GumThreadId thread_id,
                    GumStalkerTransformer * transformer,
                    GumEventSink * sink)
{
  if (thread_id == gum_process_get_current_thread_id ())
  {
    gum_stalker_follow_me (self, transformer, sink);
  }
  else
  {
    GumInfectContext ctx;

    ctx.stalker = self;
    ctx.exec_ctx = gum_stalker_create_exec_ctx (self, thread_id, transformer,
        sink);

    if (gum_stalker_queue_behind_departing_exec_ctx (self, ctx.exec_ctx))
      return;

    gum_process_modify_thread (thread_id, gum_stalker_infect, &ctx,
        GUM_MODIFY_THREAD_FLAGS_NONE);

    if (ctx.exec_ctx != NULL)
      gum_stalker_destroy_exec_ctx (self, ctx.exec_ctx);
  }
}

void
gum_stalker_unfollow (GumStalker * self,
                      GumThreadId thread_id)
{
  if (thread_id == gum_process_get_current_thread_id ())
  {
    gum_stalker_unfollow_me (self);
  }
  else
  {
    GumExecCtx * ctx;

    ctx = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id);
    if (ctx == NULL)
      return;

    if (!g_atomic_int_compare_and_exchange (&ctx->state, GUM_EXEC_CTX_ACTIVE,
        GUM_EXEC_CTX_UNFOLLOW_PENDING))
      return;

    if (!gum_exec_ctx_has_executed (ctx))
    {
      GumDisinfectContext dc;

      dc.exec_ctx = ctx;
      dc.success = FALSE;

      gum_process_modify_thread (thread_id, gum_stalker_disinfect, &dc,
          GUM_MODIFY_THREAD_FLAGS_NONE);

      if (dc.success)
      {
        gum_stalker_destroy_exec_ctx (self, ctx);
        return;
      }
    }

    _gum_code_store_request_summon (ctx->store);
  }
}

static gboolean
gum_stalker_queue_behind_departing_exec_ctx (GumStalker * self,
                                             GumExecCtx * ctx)
{
  GumSuccession succession;

  while ((succession = gum_stalker_try_queue_exec_ctx (self, ctx)) ==
      GUM_SUCCESSION_AWAITING_DEPARTURE)
  {
    g_thread_yield ();
  }

  return succession == GUM_SUCCESSION_QUEUED;
}

static GumSuccession
gum_stalker_try_queue_exec_ctx (GumStalker * self,
                                GumExecCtx * ctx)
{
  GumSuccession succession;
  GumExecCtx * latest, * predecessor;
  gboolean departing;
  GSList * cur;

  latest = NULL;
  predecessor = NULL;
  departing = FALSE;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;
    gint state;

    if (candidate == ctx || candidate->thread_id != ctx->thread_id)
      continue;

    state = g_atomic_int_get (&candidate->state);
    if (state == GUM_EXEC_CTX_DEPARTED)
      continue;

    if (state == GUM_EXEC_CTX_DESTROY_PENDING)
      departing = TRUE;

    if (latest == NULL)
      latest = candidate;
    else if (g_atomic_pointer_get (&candidate->successor) == latest)
      predecessor = candidate;
  }

  if (departing)
  {
    succession = GUM_SUCCESSION_AWAITING_DEPARTURE;
  }
  else if (latest == NULL)
  {
    succession = GUM_SUCCESSION_NONE;
  }
  else if (g_atomic_int_get (&latest->state) == GUM_EXEC_CTX_UNFOLLOW_PENDING)
  {
    if (g_atomic_pointer_compare_and_exchange (&latest->successor, NULL, ctx))
      succession = GUM_SUCCESSION_QUEUED;
    else
      succession = GUM_SUCCESSION_AWAITING_DEPARTURE;
  }
  else if (predecessor != NULL)
  {
    if (g_atomic_pointer_compare_and_exchange (&predecessor->successor, latest,
        ctx))
    {
      gum_exec_ctx_retire_unentered (latest);
      succession = GUM_SUCCESSION_QUEUED;
    }
    else
    {
      succession = GUM_SUCCESSION_AWAITING_DEPARTURE;
    }
  }
  else
  {
    succession = GUM_SUCCESSION_NONE;
  }

  GUM_STALKER_UNLOCK (self);

  if (succession == GUM_SUCCESSION_AWAITING_DEPARTURE &&
      !gum_process_has_thread (ctx->thread_id))
  {
    succession = GUM_SUCCESSION_NONE;
  }

  return succession;
}

static void
gum_stalker_infect (GumThreadId thread_id,
                    GumCpuContext * cpu_context,
                    gpointer user_data)
{
  GumInfectContext * infect_context = user_data;
  GumStalker * self = infect_context->stalker;
  GumExecCtx * ctx;
  guint8 * pc;
  gpointer code_address;
  const guint potential_svc_size = 4;
  GumPageProtection prot;
  gconstpointer svc;

  ctx = g_steal_pointer (&infect_context->exec_ctx);
  gum_exec_ctx_seed_scratch_shadow (ctx,
      &cpu_context->x[GUM_SCRATCH_REG_BOTTOM - ARM64_REG_X0]);

  pc = GSIZE_TO_POINTER (gum_strip_code_address (cpu_context->pc));

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, pc, &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    infect_context->exec_ctx = ctx;
    return;
  }

  /*
   * In case the thread is in a Linux system call we should allow it to be
   * restarted by bringing along the SVC instruction.
   */
  if (GPOINTER_TO_SIZE (pc) % self->page_size != 0 ||
      (gum_memory_query_protection (pc - potential_svc_size, &prot) &&
       (prot & GUM_PAGE_READ) != 0))
  {
    svc = pc - potential_svc_size;
  }
  else
  {
    svc = NULL;
  }

  gum_exec_ctx_write_infect_thunk (ctx, svc, code_address);

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  cpu_context->pc = ctx->infect_body;
}

static gpointer
gum_exec_ctx_write_infect_thunk (GumExecCtx * ctx,
                                 gconstpointer svc,
                                 gpointer code_address)
{
  GumStalker * stalker = ctx->stalker;
  GumArm64Writer cw;
  gpointer body;

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_arm64_writer_init (&cw, NULL);
  gum_reset_code_writer (&cw, ctx->infect_thunk, ctx->thunks_writable_delta,
      NULL);

  if (svc != NULL)
    gum_arm64_writer_put_bytes (&cw, svc, 4);

  body = GSIZE_TO_POINTER (cw.pc);
  ctx->infect_body = cw.pc;
#ifdef HAVE_PTRAUTH
  ctx->infect_body = GPOINTER_TO_SIZE (ptrauth_sign_unauthenticated (
      GSIZE_TO_POINTER (ctx->infect_body), ptrauth_key_process_independent_code,
      ptrauth_string_discriminator ("pc")));
#endif
  gum_exec_ctx_write_thunk_prolog (ctx, TRUE, &cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_attach_exec_ctx), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_exec_ctx_write_thunk_epilog (ctx, &cw);

  gum_exec_ctx_write_thunk_jmp_to_block (ctx, &cw, code_address);

  gum_arm64_writer_flush (&cw);
  _gum_stalker_freeze (stalker, ctx->infect_thunk,
      gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  return body;
}

static void
gum_stalker_disinfect (GumThreadId thread_id,
                       GumCpuContext * cpu_context,
                       gpointer user_data)
{
  GumDisinfectContext * disinfect_context = user_data;
  GumExecCtx * ctx = disinfect_context->exec_ctx;
  gboolean infection_not_active_yet;

  infection_not_active_yet = cpu_context->pc == ctx->infect_body;
  if (infection_not_active_yet)
  {
    cpu_context->pc = gum_sign_code_address (
        GPOINTER_TO_SIZE (ctx->current_block->real_start));

    disinfect_context->success = TRUE;
  }
}

GumGlueResult
_gum_stalker_do_activate (GumStalker * self,
                          gconstpointer target,
                          gpointer ret_addr,
                          const guint64 * scratch_values)
{
  GumExecCtx * ctx;
  GumGlueResult result;

  result.resume_at = ret_addr;
  result.return_address = ret_addr;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return result;

  gum_exec_ctx_seed_scratch_shadow (ctx, scratch_values);

  ctx->unfollow_called_while_still_following = FALSE;
  ctx->activation_target = gum_strip_code_pointer ((gpointer) target);

  gum_spinlock_acquire (&ctx->store->code_lock);
  _gum_code_store_await_activation (ctx->store, ctx, ctx->activation_target);
  _gum_code_store_unlock (ctx->store);

  if (!_gum_code_store_contains (ctx->store, ret_addr))
  {
    gpointer code_address;

    ctx->current_block =
        gum_exec_ctx_obtain_block_for (ctx, ret_addr, &code_address);

    if (gum_exec_ctx_maybe_unfollow (ctx, ret_addr))
    {
      g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DEPARTED);
      return result;
    }

    result.resume_at = (guint8 *) code_address + GUM_RESTORATION_PROLOG_SIZE;
  }

  return result;
}

GumGlueResult
_gum_stalker_do_deactivate (GumStalker * self,
                            gpointer ret_addr)
{
  GumExecCtx * ctx;
  GumGlueResult result;

  result.resume_at = ret_addr;
  result.return_address = ret_addr;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return result;

  ctx->unfollow_called_while_still_following = TRUE;
  gum_exec_ctx_complete_activation (ctx);

  if (_gum_code_store_contains (ctx->store, ret_addr))
  {
    ctx->pending_calls--;

    result.resume_at = ctx->pending_return_location;
  }

  return result;
}

static void
gum_stalker_maybe_deactivate (GumStalker * self,
                              GumActivation * activation)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  activation->ctx = ctx;

  if (ctx != NULL && ctx->pending_calls == 0)
  {
    activation->pending = TRUE;
    activation->target = ctx->activation_target;

    gum_stalker_deactivate (self);
  }
  else
  {
    activation->pending = FALSE;
    activation->target = NULL;
  }
}

static void
gum_stalker_maybe_reactivate (GumStalker * self,
                              GumActivation * activation)
{
  if (activation->pending)
    gum_stalker_activate (self, activation->target);
}

void
gum_stalker_set_observer (GumStalker * self,
                          GumStalkerObserver * observer)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  if (observer != NULL)
    g_object_ref (observer);
  if (ctx->observer != NULL)
    g_object_unref (ctx->observer);
  ctx->observer = observer;

  gum_exec_ctx_withhold_branch_targets (ctx);
}

void
gum_stalker_prefetch (GumStalker * self,
                      gconstpointer address,
                      gint recycle_count)
{
  GumExecCtx * ctx;
  GumExecBlock * block;
  gpointer code_address;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  block = gum_exec_ctx_obtain_block_for (ctx, (gpointer) address,
      &code_address);

  gum_spinlock_acquire (&ctx->store->code_lock);
  block->recycle_count = recycle_count;
  _gum_code_store_unlock (ctx->store);
}

/*
 * This function is intended to be called in the forkserver parent when fuzzing
 * to apply backpatches which have been learnt by the child process (so that we
 * don't lose and have to regenerate those patches each time a new child is
 * spawned). The child will call a function of the Observer providing the opaque
 * GumBackpatch structure containing the necessary information to allow the
 * patch to be re-created in the parent. The mechanics of how these GumBackpatch
 * structures are communictated from the Observer running in the child back to
 * code running in the parent are left to the integrator.
 */
void
gum_stalker_prefetch_backpatch (GumStalker * self,
                                const GumBackpatch * backpatch)
{
  GumExecCtx * ctx;
  GumExecBlock * block_to, * block_from;
  gpointer code_address_to, code_address_from;
  gpointer from_insn = backpatch->from_insn;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  block_to = gum_exec_ctx_obtain_block_for (ctx, backpatch->to,
      &code_address_to);
  block_from = gum_exec_ctx_obtain_block_for (ctx, backpatch->from,
      &code_address_from);

  gum_spinlock_acquire (&ctx->store->code_lock);
  block_to->recycle_count = self->trust_threshold;
  block_from->recycle_count = self->trust_threshold;
  _gum_code_store_unlock (ctx->store);

  switch (backpatch->type)
  {
    case GUM_BACKPATCH_CALL:
    {
      const GumBackpatchCall * call = &backpatch->call;
      gum_exec_block_backpatch_call (block_to, ctx, block_from, from_insn,
          call->code_offset, call->ret_real_address);
      break;
    }
    case GUM_BACKPATCH_JMP:
    {
      const GumBackpatchJmp * jmp = &backpatch->jmp;
      gum_exec_block_backpatch_jmp (block_to, ctx, block_from, from_insn,
          jmp->code_offset);
      break;
    }
    case GUM_BACKPATCH_INLINE_CACHE:
    {
      gum_exec_block_backpatch_inline_cache (block_to, ctx, block_from,
          from_insn);
      break;
    }
    case GUM_BACKPATCH_EXCLUDED_CALL:
    {
      /*
       * Note that for excluded calls we don't have a target block as our
       * destination. We don't compile a GumExecBlock for an excluded range, but
       * rather allow the target to execute the original real code instead. Thus
       * the arguments here are little asymmetric to those above.
       */
      gum_exec_block_backpatch_excluded_call (block_from, ctx, backpatch->to,
          from_insn);
      break;
    }
    case GUM_BACKPATCH_JUMP_TARGET:
    {
      gum_exec_block_backpatch_jump_target (block_to, ctx, block_from,
          from_insn);
      break;
    }
    case GUM_BACKPATCH_CALL_TARGET:
    {
      gum_exec_block_backpatch_call_target (block_to, ctx, block_from,
          from_insn);
      break;
    }
    default:
      g_assert_not_reached ();
      break;
  }
}

void
gum_stalker_recompile (GumStalker * self,
                       gconstpointer address)
{
  GumExecCtx * ctx;
  GumCodeStore * store;
  GumExecBlock * block;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  store = ctx->store;

  gum_spinlock_acquire (&store->code_lock);
  block = _gum_address_map_lookup (&store->mappings, address);
#ifdef GUM_HAVE_STALKER_CACHE
  if (block == NULL)
    block = _gum_code_store_lookup_image_block (store, address);
#endif
  _gum_code_store_unlock (store);

  if (block == NULL)
    return;

  gum_exec_ctx_recompile_block (ctx, block);
}

gpointer
gum_stalker_backpatch_get_from (const GumBackpatch * backpatch)
{
  return backpatch->from;
}

gpointer
gum_stalker_backpatch_get_to (const GumBackpatch * backpatch)
{
  return backpatch->to;
}

void
gum_stalker_invalidate (GumStalker * self,
                        gconstpointer address)
{
  GumActivation activation;

  gum_stalker_maybe_deactivate (self, &activation);
  if (activation.ctx == NULL)
    return;

  gum_stalker_do_invalidate (activation.ctx, address, &activation);

  gum_stalker_maybe_reactivate (self, &activation);
}

void
gum_stalker_invalidate_for_thread (GumStalker * self,
                                   GumThreadId thread_id,
                                   gconstpointer address)
{
  GumActivation activation;
  GumExecCtx * ctx;

  gum_stalker_maybe_deactivate (self, &activation);

  ctx = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id);
  if (ctx != NULL)
    gum_stalker_do_invalidate (ctx, address, &activation);

  gum_stalker_maybe_reactivate (self, &activation);
}

static void
gum_stalker_invalidate_for_all_threads (GumStalker * self,
                                        gconstpointer address,
                                        GumActivation * activation)
{
  GSList * contexts, * cur;
  GHashTable * visited_stores;

  GUM_STALKER_LOCK (self);
  contexts = g_slist_copy (self->contexts);
  GUM_STALKER_UNLOCK (self);

  visited_stores = g_hash_table_new (NULL, NULL);

  for (cur = contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    if (g_hash_table_add (visited_stores, ctx->store))
      gum_stalker_do_invalidate (ctx, address, activation);
  }

  g_hash_table_unref (visited_stores);
  g_slist_free (contexts);
}

static void
gum_stalker_do_invalidate (GumExecCtx * ctx,
                           gconstpointer address,
                           GumActivation * activation)
{
  GumCodeStore * store = ctx->store;
  GumExecBlock * block;
#ifdef GUM_HAVE_STALKER_CACHE
  GumExecBlock * image_block;
#endif

  address = gum_strip_code_pointer ((gpointer) address);

  gum_spinlock_acquire (&store->code_lock);

  block = _gum_address_map_lookup (&store->mappings, address);
  if (block != NULL)
    gum_stalker_invalidate_block (ctx, block, activation);

#ifdef GUM_HAVE_STALKER_CACHE
  image_block = _gum_code_store_lookup_image_block (store, address);
  if (image_block != NULL && image_block != block)
    gum_stalker_invalidate_block (ctx, image_block, activation);
#endif

  _gum_code_store_unlock (store);
}

static void
gum_stalker_invalidate_block (GumExecCtx * ctx,
                              GumExecBlock * block,
                              GumActivation * activation)
{
  if (ctx->store->owner == NULL || ctx == activation->ctx)
  {
    _gum_exec_block_invalidate (block);
  }
  else if (g_atomic_int_get (&ctx->state) < GUM_EXEC_CTX_DESTROY_PENDING)
  {
    gum_process_modify_thread (ctx->thread_id,
        gum_stalker_invalidate_block_owned_by_thread, block,
        GUM_MODIFY_THREAD_FLAGS_NONE);
  }
}

static void
gum_stalker_invalidate_block_owned_by_thread (GumThreadId thread_id,
                                              GumCpuContext * cpu_context,
                                              gpointer user_data)
{
  GumExecBlock * block = user_data;

  _gum_exec_block_invalidate (block);
}

GumProbeId
gum_stalker_add_call_probe (GumStalker * self,
                            gpointer target_address,
                            GumCallProbeCallback callback,
                            gpointer data,
                            GDestroyNotify notify)
{
  GumActivation activation;
  GumCallProbe * probe;
  GPtrArray * probes;
  gboolean is_first_for_target;

  gum_stalker_maybe_deactivate (self, &activation);

  target_address = gum_strip_code_pointer (target_address);
  is_first_for_target = FALSE;

  probe = g_slice_new (GumCallProbe);
  probe->ref_count = 1;
  probe->id = g_atomic_int_add (&self->last_probe_id, 1) + 1;
  probe->callback = callback;
  probe->user_data = data;
  probe->user_notify = notify;

  gum_spinlock_acquire (&self->probe_lock);

  g_hash_table_insert (self->probe_target_by_id, GSIZE_TO_POINTER (probe->id),
      target_address);

  probes = g_hash_table_lookup (self->probe_array_by_address, target_address);
  if (probes == NULL)
  {
    probes =
        g_ptr_array_new_with_free_func ((GDestroyNotify) gum_call_probe_unref);
    g_hash_table_insert (self->probe_array_by_address, target_address, probes);

    is_first_for_target = TRUE;
  }

  g_ptr_array_add (probes, probe);

  self->any_probes_attached = TRUE;

  gum_spinlock_release (&self->probe_lock);

  if (is_first_for_target)
    gum_stalker_invalidate_for_all_threads (self, target_address, &activation);

  gum_stalker_maybe_reactivate (self, &activation);

  return probe->id;
}

void
gum_stalker_remove_call_probe (GumStalker * self,
                               GumProbeId id)
{
  GumActivation activation;
  gpointer target_address;
  gboolean is_last_for_target;

  gum_stalker_maybe_deactivate (self, &activation);

  gum_spinlock_acquire (&self->probe_lock);

  target_address =
      g_hash_table_lookup (self->probe_target_by_id, GSIZE_TO_POINTER (id));
  is_last_for_target = FALSE;

  if (target_address != NULL)
  {
    GPtrArray * probes;
    gint match_index = -1;
    guint i;

    g_hash_table_remove (self->probe_target_by_id, GSIZE_TO_POINTER (id));

    probes = g_hash_table_lookup (self->probe_array_by_address, target_address);
    g_assert (probes != NULL);

    for (i = 0; i != probes->len; i++)
    {
      GumCallProbe * probe = g_ptr_array_index (probes, i);
      if (probe->id == id)
      {
        match_index = i;
        break;
      }
    }
    g_assert (match_index != -1);

    g_ptr_array_remove_index (probes, match_index);

    if (probes->len == 0)
    {
      g_hash_table_remove (self->probe_array_by_address, target_address);

      is_last_for_target = TRUE;
    }

    self->any_probes_attached =
        g_hash_table_size (self->probe_array_by_address) != 0;
  }

  gum_spinlock_release (&self->probe_lock);

  if (is_last_for_target)
    gum_stalker_invalidate_for_all_threads (self, target_address, &activation);

  gum_stalker_maybe_reactivate (self, &activation);
}

static void
gum_call_probe_finalize (GumCallProbe * probe)
{
  if (probe->user_notify != NULL)
    probe->user_notify (probe->user_data);
}

static GumCallProbe *
gum_call_probe_ref (GumCallProbe * probe)
{
  g_atomic_int_inc (&probe->ref_count);

  return probe;
}

static void
gum_call_probe_unref (GumCallProbe * probe)
{
  if (g_atomic_int_dec_and_test (&probe->ref_count))
  {
    gum_call_probe_finalize (probe);
  }
}

void
_gum_stalker_modify_to_run_on_thread (GumStalker * self,
                                      GumThreadId thread_id,
                                      GumCpuContext * cpu_context,
                                      GumStalkerRunOnThreadFunc func,
                                      gpointer data)
{
  GumExecCtx * ctx;
  GumAddress pc;
  GumArm64Writer cw;
  GumAddress cpu_context_copy;

  ctx = gum_stalker_create_exec_ctx (self, thread_id, NULL, NULL);
  gum_exec_ctx_seed_scratch_shadow (ctx,
      &cpu_context->x[GUM_SCRATCH_REG_BOTTOM - ARM64_REG_X0]);

  pc = gum_strip_code_address (cpu_context->pc);

  _gum_stalker_thaw (self, ctx->thunks, self->thunks_size);
  gum_arm64_writer_init (&cw, NULL);
  gum_reset_code_writer (&cw, ctx->infect_thunk, ctx->thunks_writable_delta,
      NULL);

  cpu_context_copy = cw.pc;
  gum_arm64_writer_put_bytes (&cw, (guint8 *) cpu_context,
      sizeof (GumCpuContext));

  ctx->infect_body = cw.pc;

#ifdef HAVE_PTRAUTH
  ctx->infect_body = GPOINTER_TO_SIZE (ptrauth_sign_unauthenticated (
      GSIZE_TO_POINTER (ctx->infect_body),
      ptrauth_key_process_independent_code,
      ptrauth_string_discriminator ("pc")));
#endif
  gum_exec_ctx_write_thunk_prolog (ctx, FALSE, &cw);

  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (func), 2,
      GUM_ARG_ADDRESS, cpu_context_copy,
      GUM_ARG_ADDRESS, GUM_ADDRESS (data));

  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_exec_ctx_retire), 2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx),
      GUM_ARG_ADDRESS, pc);

  gum_exec_ctx_write_thunk_epilog (ctx, &cw);

  /*
   * Here we spoil x17 since this is a necessity of the AARCH64 architecture
   * when performing long branches. However, the documentation states...
   *
   * "Registers r16 (IP0) and r17 (IP1) may be used by a linker as a scratch
   *  register between a routine and any subroutine it calls."
   *
   * This same approach is used elsewhere in Stalker for arm64.
   */
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X17,
      GUM_ADDRESS (&ctx->resume_at));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X17,
      0);
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X17);

  gum_arm64_writer_flush (&cw);
  _gum_stalker_freeze (self, ctx->infect_thunk, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  cpu_context->pc = ctx->infect_body;
}

static GumExecCtx *
gum_stalker_create_exec_ctx (GumStalker * self,
                             GumThreadId thread_id,
                             GumStalkerTransformer * transformer,
                             GumEventSink * sink)
{
  GumExecCtx * ctx = gum_exec_ctx_new (self, thread_id, transformer, sink);

  GUM_STALKER_LOCK (self);
  self->contexts = g_slist_prepend (self->contexts, ctx);
  GUM_STALKER_UNLOCK (self);

  return ctx;
}

static void
gum_stalker_destroy_exec_ctx (GumStalker * self,
                              GumExecCtx * ctx)
{
  GSList * entry;

  GUM_STALKER_LOCK (self);
  entry = g_slist_find (self->contexts, ctx);
  if (entry != NULL)
    self->contexts = g_slist_delete_link (self->contexts, entry);
  GUM_STALKER_UNLOCK (self);

  /* Racy due to garbage-collection. */
  if (entry == NULL)
    return;

  gum_exec_ctx_dispose (ctx);

  if (ctx->sink_started)
  {
    gum_event_sink_stop (ctx->sink);

    ctx->sink_started = FALSE;
  }

  gum_exec_ctx_free (ctx);
}

static void
_gum_code_store_join (GumStalker * stalker,
                      GumExecCtx * ctx,
                      GumCodeStoreKey * key)
{
  GumCodeStore * store;
  gboolean shareable;

  shareable = gum_code_store_key_is_shareable (key, stalker);

  GUM_STALKER_LOCK (stalker);

  store = shareable ? gum_code_store_find_shared (stalker, key) : NULL;
  if (store != NULL)
  {
    store->ref_count++;
    ctx->store = store;

    gum_code_store_key_clear (key);
  }
  else
  {
    store = gum_code_store_new (stalker, key, shareable ? NULL : ctx);
    ctx->store = store;

    gum_code_store_write_helpers (store, ctx);

    if (shareable)
      stalker->shared_stores = g_slist_prepend (stalker->shared_stores, store);
  }

  GUM_STALKER_UNLOCK (stalker);
}

static GumCodeStore *
gum_code_store_find_shared (GumStalker * stalker,
                            const GumCodeStoreKey * key)
{
  GSList * cur;

  for (cur = stalker->shared_stores; cur != NULL; cur = cur->next)
  {
    GumCodeStore * store = cur->data;

    if (gum_code_store_key_equals (&store->key, key))
      return store;
  }

  return NULL;
}

static void
_gum_code_store_leave (GumStalker * stalker,
                       GumExecCtx * ctx)
{
  GumCodeStore * store = ctx->store;
  gboolean was_last_user;

  GUM_STALKER_LOCK (stalker);

  was_last_user = --store->ref_count == 0;
  if (was_last_user && store->owner == NULL)
    stalker->shared_stores = g_slist_remove (stalker->shared_stores, store);

  GUM_STALKER_UNLOCK (stalker);

  if (!was_last_user)
    return;

  gum_code_store_dispose (store);
  gum_code_store_free (store);
}

static void
gum_stalker_attach_exec_ctx (GumExecCtx * ctx)
{
  const GumExecCtxSlot * slot = ctx->store->ctx_slot;

  gum_exec_ctx_slot_set_value (&_gum_stalker_exec_ctx_slot, ctx);
  if (slot != &_gum_stalker_exec_ctx_slot)
    gum_exec_ctx_slot_set_value (slot, ctx);
}

static void
gum_stalker_detach_exec_ctx (GumExecCtx * ctx)
{
  const GumExecCtxSlot * slot = ctx->store->ctx_slot;

  if (slot != &_gum_stalker_exec_ctx_slot)
    gum_exec_ctx_slot_set_value (slot, NULL);
  gum_exec_ctx_slot_set_value (&_gum_stalker_exec_ctx_slot, NULL);
}

static GumExecCtx *
gum_stalker_get_exec_ctx (void)
{
  return gum_exec_ctx_slot_get_value (&_gum_stalker_exec_ctx_slot);
}

static void
gum_exec_ctx_slot_claim (GumExecCtxSlot * self)
{
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  self->key = gum_claim_exec_ctx_key ();
  self->layout.cookie = GUM_EXEC_CTX_COOKIE;
  self->has_layout =
      GUM_TLS_KEY_INDEX (self->key) < GUM_EXEC_CTX_KEY_LIMIT &&
      gum_discover_exec_ctx_slot_layout (self);
#else
  self->key = gum_tls_key_new ();
#endif
}

static void
gum_exec_ctx_slot_set_value (const GumExecCtxSlot * self,
                             GumExecCtx * ctx)
{
  gpointer masked_ctx;

  masked_ctx = (ctx != NULL) ? gum_mask_exec_ctx (ctx) : NULL;

  gum_tls_key_set_value (self->key, masked_ctx);
}

static GumExecCtx *
gum_exec_ctx_slot_get_value (const GumExecCtxSlot * self)
{
  gpointer masked_ctx;

  masked_ctx = gum_exec_ctx_slot_get_masked_value (self);
  if (masked_ctx == NULL)
    return NULL;

  return gum_mask_exec_ctx (masked_ctx);
}

static gpointer
gum_exec_ctx_slot_get_masked_value (const GumExecCtxSlot * self)
{
#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
  if (self->has_layout)
  {
    const GumTlsKeyData * data = gum_tls_key_data_from_layout (&self->layout);

    return (data->sequence == self->key_sequence) ? data->value : NULL;
  }
#endif

  return gum_tls_key_get_value (self->key);
}

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)

static const GumTlsKeyData *
gum_tls_key_data_from_layout (const GumExecCtxSlotLayout * layout)
{
  const guint8 * thread_pointer, * value;

  thread_pointer = __builtin_thread_pointer ();
#if defined (HAVE_GLIBC)
  value = thread_pointer - layout->base_offset + layout->value_offset;
#else
  value = *((const guint8 * const *)
      (thread_pointer + GUM_BIONIC_TLS_SLOT_OFFSET)) + layout->value_offset;
#endif

  return (const GumTlsKeyData *) (value - G_STRUCT_OFFSET (GumTlsKeyData,
      value));
}

#endif

static gpointer
gum_mask_exec_ctx (gpointer ctx)
{
  return GSIZE_TO_POINTER (GPOINTER_TO_SIZE (ctx) ^ GUM_EXEC_CTX_COOKIE);
}

gboolean
gum_stalker_get_current_stack_range (GumStalker * self,
                                     gpointer * base,
                                     gpointer * top)
{
  GumExecCtx * ctx;
  volatile guint8 marker = 0;
  gsize here;

  if (g_type_class_peek (GUM_TYPE_STALKER) == NULL)
    return FALSE;

  here = GPOINTER_TO_SIZE (&marker);

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL && self != NULL)
  {
    ctx = gum_stalker_find_exec_ctx_by_stack_address (self,
        gum_process_get_current_thread_id (), here);
  }
  if (ctx == NULL)
    return FALSE;

  if (here < GPOINTER_TO_SIZE (ctx->stack_base) ||
      here >= GPOINTER_TO_SIZE (ctx->stack_top))
    return FALSE;

  *base = ctx->stack_base;
  *top = ctx->stack_top;

  return TRUE;
}

void
_gum_stalker_enumerate_current_code (GumFoundRangeFunc func,
                                     gpointer user_data)
{
  GumCodeStore * store = gum_stalker_get_exec_ctx ()->store;

  gum_spinlock_acquire (&store->code_lock);

  if (_gum_slab_list_enumerate (&store->code_slab->slab, func, user_data))
    _gum_slab_list_enumerate (&store->slow_slab->slab, func, user_data);

  _gum_code_store_unlock (store);
}

guint
_gum_stalker_get_current_branch_target_index_bits (void)
{
  return gum_stalker_get_exec_ctx ()->store->branch_target_index_bits;
}

void
_gum_stalker_set_code_range_size (GumStalker * self,
                                  gsize size)
{
  self->shared_code_range_size = size;
  self->private_code_range_size = size;
}

void
_gum_stalker_set_entry_reach (GumStalker * self,
                              gsize reach)
{
  self->entry_reach = reach;
}

guint
_gum_stalker_get_entry_gate_visits (GumStalker * self)
{
  return g_atomic_int_get (&self->entry_gate_visits);
}

#ifdef GUM_HAVE_STALKER_CACHE

void
_gum_stalker_set_cache_image_span_size (GumStalker * self,
                                        gsize size)
{
  self->cache_image_span_size = size;
}

void
_gum_stalker_set_cache_journal_threshold (GumStalker * self,
                                          gsize size)
{
  GUM_STALKER_LOCK (self);

  self->cache_journal_threshold = size;
  if (self->cache != NULL)
    _gum_stalker_cache_set_journal_threshold (self->cache, size);

  GUM_STALKER_UNLOCK (self);
}

void
_gum_stalker_set_cache_load_mode (GumStalker * self,
                                  GumStalkerCacheLoadMode mode)
{
  self->cache_load_mode = mode;
}

void
_gum_stalker_set_cache_obstacle (GumStalker * self,
                                 GumStalkerCacheObstacle obstacle)
{
  self->cache_obstacle = obstacle;
}

guint
_gum_stalker_get_cached_block_loads (GumStalker * self)
{
  return g_atomic_int_get (&self->cached_block_loads);
}

guint
_gum_stalker_count_summoned_image_blocks (GumStalker * self,
                                          GumThreadId thread_id,
                                          guint * n_blocks)
{
  guint n_summoned = 0;
  GSList * cur;

  *n_blocks = 0;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;
    GumCodeStore * store = ctx->store;
    GumMetalHashTableIter iter;
    GumStoreImage * image;

    if (ctx->thread_id != thread_id)
      continue;

    gum_spinlock_acquire (&store->code_lock);

    gum_metal_hash_table_iter_init (&iter, store->images);
    while (gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
    {
      guint i;

      if (image->spans == NULL)
        continue;

      for (i = 0; i != image->n_blocks; i++)
      {
        GumExecBlock * block = _gum_store_image_get_block (image, i);

        if (_gum_exec_block_enters_through (block,
              _gum_exec_block_get_trampoline (block)))
        {
          n_summoned++;
        }
      }

      *n_blocks += image->n_blocks;
    }

    gum_spinlock_release (&store->code_lock);
  }

  GUM_STALKER_UNLOCK (self);

  return n_summoned;
}

void
_gum_stalker_enumerate_current_cache_spans (GumFoundStalkerCacheSpanFunc func,
                                            gpointer user_data)
{
  GumCodeStore * store = gum_stalker_get_exec_ctx ()->store;
  GumMetalHashTableIter iter;
  GumStoreImage * image;
  gboolean carry_on = TRUE;

  gum_spinlock_acquire (&store->code_lock);

  gum_metal_hash_table_iter_init (&iter, store->images);
  while (carry_on &&
      gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; carry_on && i != image->n_spans; i++)
    {
      const GumStoreImageSpan * span = &image->spans[i];
      GumStalkerCacheSpanDetails details;

      details.unit_base = image->unit_base;
      details.code = span->code;
      details.code_offset = span->code - span->origin;
      details.size = span->size;
      details.mapped = span->code_slab.slab.is_mapped;

      carry_on = func (&details, user_data);
    }
  }

  _gum_code_store_unlock (store);
}

#endif

static GumExecCtx *
gum_stalker_find_exec_ctx_by_thread_id (GumStalker * self,
                                        GumThreadId thread_id)
{
  GumExecCtx * ctx = NULL;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id &&
        g_atomic_int_get (&candidate->state) < GUM_EXEC_CTX_DESTROY_PENDING)
    {
      ctx = candidate;
      break;
    }
  }

  GUM_STALKER_UNLOCK (self);

  return ctx;
}

static GumExecCtx *
gum_stalker_find_exec_ctx_by_stack_address (GumStalker * self,
                                            GumThreadId thread_id,
                                            gsize address)
{
  GumExecCtx * ctx = NULL;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id &&
        address >= GPOINTER_TO_SIZE (candidate->stack_base) &&
        address < GPOINTER_TO_SIZE (candidate->stack_top))
    {
      ctx = candidate;
      break;
    }
  }

  GUM_STALKER_UNLOCK (self);

  return ctx;
}

static gsize
_gum_stalker_snapshot_space_needed_for (GumStalker * self,
                                        gsize real_size)
{
  return (self->trust_threshold != 0) ? real_size : 0;
}

static gsize
_gum_stalker_get_ic_entry_size (GumStalker * self)
{
  return self->ic_entries * sizeof (GumIcEntry *);
}

static gpointer
gum_stalker_obtain_departure_gate (GumStalker * self)
{
  static gsize gonce_value;

  if (g_once_init_enter (&gonce_value))
  {
    gum_departure_gate = gum_stalker_create_departure_gate (self);

    _gum_register_destructor (gum_stalker_deinit_departure_gate);

    g_once_init_leave (&gonce_value, TRUE);
  }

  return gum_departure_gate;
}

static gpointer
gum_stalker_create_departure_gate (GumStalker * self)
{
  gpointer gate;
  gssize writable_delta;
  GumArm64Writer cw;

  gate = gum_memory_allocate (NULL, self->page_size, self->page_size,
      (self->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
          ? GUM_PAGE_RWX
          : GUM_PAGE_RW);
  _gum_stalker_seal_code (self, gate, self->page_size);
  writable_delta = _gum_stalker_alias_code (self, gate, self->page_size);

  _gum_stalker_thaw (self, gate, self->page_size);
  gum_arm64_writer_init (&cw, NULL);
  gum_reset_code_writer (&cw, gate, writable_delta, NULL);

  gum_arm64_writer_put_ldr_reg_u32 (&cw, ARM64_REG_W17, GUM_EXEC_CTX_DEPARTED);
  gum_arm64_writer_put_instruction (&cw, GUM_STLR_W17_X16);
  gum_arm64_writer_put_ldp_reg_reg_reg_offset (&cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_SP, ARM64_REG_SP,
      GUM_RED_ZONE_SIZE + 16);
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X17);

  gum_arm64_writer_flush (&cw);
  _gum_stalker_freeze (self, gate, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  _gum_stalker_unalias_code (gate, self->page_size, writable_delta);

  return gate;
}

static void
gum_stalker_deinit_departure_gate (void)
{
  gum_memory_free (gum_departure_gate, gum_query_page_size ());
}

static void
_gum_stalker_thaw (GumStalker * self,
                   gpointer code,
                   gsize size)
{
  if (size == 0)
    return;

  if (self->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED)
    gum_mprotect (code, size, GUM_PAGE_RW);
}

static void
_gum_stalker_freeze (GumStalker * self,
                     gpointer code,
                     gsize size)
{
  if (size == 0)
  {
    if (self->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED)
    {
      guint page_offset = GPOINTER_TO_SIZE (code) & (self->page_size - 1);
      if (page_offset != 0)
      {
        gum_memory_mark_code ((guint8 *) code - page_offset,
            self->page_size - page_offset);
      }
    }

    return;
  }

  if (self->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED)
    gum_memory_mark_code (code, size);

  gum_clear_cache (code, size);
}

static void
_gum_stalker_seal_code (GumStalker * self,
                        gpointer code,
                        gsize size)
{
  if (self->code_write_mode == GUM_CODE_WRITE_VIA_ALIAS)
    gum_mprotect (code, size, GUM_PAGE_RX);
}

static gssize
_gum_stalker_alias_code (GumStalker * self,
                         gpointer code,
                         gsize size)
{
  gpointer writable;

  if (self->code_write_mode != GUM_CODE_WRITE_VIA_ALIAS)
    return 0;

  writable = gum_memory_try_remap_writable_pages (code,
      size / self->page_size);

  return (guint8 *) writable - (guint8 *) code;
}

static void
_gum_stalker_unalias_code (gpointer code,
                           gsize size,
                           gssize writable_delta)
{
  if (writable_delta == 0)
    return;

  gum_memory_dispose_writable_pages ((guint8 *) code + writable_delta,
      size / gum_query_page_size ());
}

static GumAddress
gum_stalker_translate_unwind_pc (GumUnwindPcTranslator * translator,
                                 GumAddress code_address)
{
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  GumExecCtx * ctx;
  GumCodeStore * store;
  gpointer real_address;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return 0;

  store = ctx->store;

  gum_spinlock_acquire (&store->code_lock);
  real_address = _gum_address_map_lookup (&store->excluded_calls,
      GSIZE_TO_POINTER (code_address));
  _gum_code_store_unlock (store);

  if (real_address == NULL)
    return 0;

  return GUM_ADDRESS (real_address);
#else
  return 0;
#endif
}

static gboolean
gum_stalker_install_unwind_resume_context (GumUnwindPcTranslator * translator,
                                           gpointer unwind_context,
                                           GumAddress real_resume_ip)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx;
  gpointer resume_ip;
  guint i;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return FALSE;

  resume_ip = (guint8 *) gum_exec_ctx_switch_block (ctx, NULL,
      GSIZE_TO_POINTER (real_resume_ip), NULL) + GUM_RESTORATION_PROLOG_SIZE;
  _Unwind_SetIP ((struct _Unwind_Context *) unwind_context,
      GPOINTER_TO_SIZE (resume_ip));

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    ctx->scratch_shadow[i] = _Unwind_GetGR (unwind_context,
        GUM_SCRATCH_REG_BOTTOM - ARM64_REG_X0 + i);
  }

  ctx->pending_calls--;

  return TRUE;
#else
  return FALSE;
#endif
}

static GumExecCtx *
gum_exec_ctx_new (GumStalker * stalker,
                  GumThreadId thread_id,
                  GumStalkerTransformer * transformer,
                  GumEventSink * sink)
{
  GumExecCtx * ctx;
  GumCodeStoreKey key;

  ctx = gum_memory_allocate (NULL, stalker->ctx_size, stalker->page_size,
      (stalker->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
          ? GUM_PAGE_RWX
          : GUM_PAGE_RW);

  ctx->state = GUM_EXEC_CTX_ACTIVE;

  ctx->stalker = g_object_ref (stalker);
  ctx->thread_id = thread_id;

  ctx->stack_base = gum_memory_allocate (NULL, GUM_STALKER_STACK_SIZE,
      stalker->page_size, GUM_PAGE_RW);
  ctx->stack_top = (guint8 *) ctx->stack_base + GUM_STALKER_STACK_SIZE;

  ctx->sink = (sink != NULL)
      ? g_object_ref (sink)
      : gum_event_sink_make_default ();
  ctx->sink_mask = gum_event_sink_query_mask (ctx->sink);
  ctx->sink_process_impl = GUM_EVENT_SINK_GET_IFACE (ctx->sink)->process;

  ctx->observer = NULL;

  ctx->thunks = (guint8 *) ctx + stalker->thunks_offset;
  _gum_stalker_seal_code (stalker, ctx->thunks, stalker->thunks_size);
  ctx->thunks_writable_delta = _gum_stalker_alias_code (stalker, ctx->thunks,
      stalker->thunks_size);
  gum_exec_ctx_write_thunk_helpers (ctx);

  _gum_code_store_key_init (&key, stalker, transformer, ctx->sink_mask,
      thread_id);
  ctx->transformer = g_object_ref (key.transformer);
  ctx->user_data = key.user_data;
  _gum_code_store_join (stalker, ctx, &key);
  gum_exec_ctx_select_branch_targets (ctx);

  ctx->depth = 0;

  return ctx;
}

static void
gum_exec_ctx_dispose (GumExecCtx * ctx)
{
  gum_exec_ctx_complete_activation (ctx);

  _gum_code_store_leave (ctx->stalker, ctx);
}

static void
gum_exec_ctx_complete_activation (GumExecCtx * ctx)
{
  GumCodeStore * store = ctx->store;

  gum_spinlock_acquire (&store->code_lock);
  ctx->activation_target = NULL;
  _gum_code_store_forget_activation (store, ctx);
  _gum_code_store_unlock (store);
}

static void
gum_exec_ctx_free (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;

  g_object_unref (ctx->transformer);
  g_object_unref (ctx->sink);
  g_clear_object (&ctx->observer);

  gum_memory_free (ctx->stack_base, GUM_STALKER_STACK_SIZE);

  _gum_stalker_unalias_code (ctx->thunks, stalker->thunks_size,
      ctx->thunks_writable_delta);
  gum_memory_free (ctx, stalker->ctx_size);

  g_object_unref (stalker);
}

static void
gum_exec_ctx_select_branch_targets (GumExecCtx * ctx)
{
  GumIcEntry ** targets;

  targets = gum_exec_ctx_consults_switch_callback (ctx)
      ? gum_no_branch_targets
      : ctx->store->branch_targets;

  ctx->jump_targets = targets;
  ctx->call_targets = targets + 1;
  ctx->branch_targets_pending = FALSE;
}

static gboolean
gum_exec_ctx_consults_switch_callback (GumExecCtx * ctx)
{
  return ctx->observer != NULL &&
      GUM_STALKER_OBSERVER_GET_IFACE (ctx->observer)->switch_callback != NULL;
}

static void
gum_exec_ctx_withhold_branch_targets (GumExecCtx * ctx)
{
  ctx->jump_targets = gum_no_branch_targets;
  ctx->call_targets = gum_no_branch_targets + 1;
  ctx->branch_targets_pending = TRUE;
}

static gboolean
gum_exec_ctx_uses_branch_targets (GumExecCtx * ctx)
{
  return ctx->jump_targets != gum_no_branch_targets;
}

static void
gum_exec_ctx_write_thunk_helpers (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GumArm64Writer cw;

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_arm64_writer_init (&cw, NULL);
  gum_reset_code_writer (&cw, ctx->thunks, ctx->thunks_writable_delta, NULL);

  ctx->thunk_prolog = GSIZE_TO_POINTER (cw.pc);
  gum_write_prolog_helper (GUM_PROLOG_MINIMAL, &cw);

  ctx->thunk_epilog = GSIZE_TO_POINTER (cw.pc);
  gum_write_epilog_helper (GUM_PROLOG_MINIMAL, &cw);

  gum_exec_ctx_write_departure_thunk (ctx, &cw);

  gum_arm64_writer_flush (&cw);
  ctx->infect_thunk = GSIZE_TO_POINTER (cw.pc);

  _gum_stalker_freeze (stalker, ctx->thunks, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);
}

static void
gum_exec_ctx_write_departure_thunk (GumExecCtx * ctx,
                                    GumArm64Writer * cw)
{
  ctx->departure_thunk = GSIZE_TO_POINTER (cw->pc);

  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      GUM_RED_ZONE_SIZE + 16);
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (&ctx->departure_target));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X17,
      0);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_SP,
      8);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
      GUM_ADDRESS (&ctx->state));
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (gum_stalker_obtain_departure_gate (ctx->stalker)));
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_exec_ctx_seed_scratch_shadow (GumExecCtx * ctx,
                                  const guint64 * scratch_values)
{
  memcpy (ctx->scratch_shadow, scratch_values, sizeof (ctx->scratch_shadow));
}

static gboolean
gum_exec_ctx_maybe_unfollow (GumExecCtx * ctx,
                             gpointer resume_at)
{
  if (g_atomic_int_get (&ctx->state) != GUM_EXEC_CTX_UNFOLLOW_PENDING)
    return FALSE;

  if (ctx->pending_calls > 0)
    return FALSE;

  gum_exec_ctx_unfollow (ctx, resume_at);

  return TRUE;
}

static void
gum_exec_ctx_unfollow (GumExecCtx * ctx,
                       gpointer resume_at)
{
  gum_stalker_detach_exec_ctx (ctx);

  gum_exec_ctx_retire (ctx, resume_at);
}

static void
gum_exec_ctx_retire (GumExecCtx * ctx,
                     gpointer resume_at)
{
  GumExecCtx * successor;

  ctx->current_block = NULL;

  successor = gum_exec_ctx_close_succession (ctx);
  ctx->departure_target = (successor != NULL)
      ? gum_exec_ctx_take_over (successor, ctx, resume_at)
      : resume_at;
  ctx->resume_at = ctx->departure_thunk;

  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DESTROY_PENDING);
}

static GumExecCtx *
gum_exec_ctx_close_succession (GumExecCtx * ctx)
{
  return g_atomic_pointer_exchange (&ctx->successor, ctx);
}

static gpointer
gum_exec_ctx_take_over (GumExecCtx * ctx,
                        GumExecCtx * predecessor,
                        gpointer real_address)
{
  gpointer code_address;

  if (real_address == NULL)
  {
    gum_exec_ctx_retire_unentered (ctx);
    return NULL;
  }

  if (real_address == gum_thread_exit_address)
  {
    gum_exec_ctx_retire (ctx, real_address);
    return ctx->resume_at;
  }

  gum_exec_ctx_seed_scratch_shadow (ctx, predecessor->scratch_shadow);

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, real_address,
      &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, real_address))
    return ctx->resume_at;

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  return gum_exec_ctx_write_infect_thunk (ctx, NULL, code_address);
}

static void
gum_exec_ctx_retire_unentered (GumExecCtx * ctx)
{
  gum_exec_ctx_retire (ctx, NULL);
  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DEPARTED);
}

static gboolean
gum_exec_ctx_has_executed (GumExecCtx * ctx)
{
  return ctx->resume_at != NULL;
}

static gboolean
gum_exec_ctx_may_now_backpatch (GumExecCtx * ctx,
                                GumExecBlock * target_block)
{
  const GumExecBlockFlags unlinkable_flags =
      GUM_EXEC_BLOCK_ACTIVATION_TARGET | GUM_EXEC_BLOCK_DETACHED;

  if (g_atomic_int_get (&ctx->state) != GUM_EXEC_CTX_ACTIVE)
    return FALSE;

  if ((g_atomic_int_get (&target_block->flags) & unlinkable_flags) != 0)
    return FALSE;

  if (g_atomic_int_get (&target_block->recycle_count) <
      ctx->stalker->trust_threshold)
  {
    return FALSE;
  }

  return TRUE;
}

#define GUM_ENTRYGATE(name) \
    gum_exec_ctx_replace_current_block_from_##name
#define GUM_DEFINE_ENTRYGATE(name) \
    static gpointer \
    GUM_ENTRYGATE (name) ( \
        GumExecCtx * ctx, \
        GumExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      if (ctx->observer != NULL) \
        gum_stalker_observer_increment_##name (ctx->observer); \
      \
      return gum_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

GUM_DEFINE_ENTRYGATE (call_imm)
GUM_DEFINE_ENTRYGATE (call_reg)
GUM_DEFINE_ENTRYGATE (excluded_call_imm)
GUM_DEFINE_ENTRYGATE (excluded_call_reg)
GUM_DEFINE_ENTRYGATE (ret)

GUM_DEFINE_ENTRYGATE (jmp_imm)
GUM_DEFINE_ENTRYGATE (jmp_reg)

GUM_DEFINE_ENTRYGATE (jmp_cond_cc)
GUM_DEFINE_ENTRYGATE (jmp_cond_cbz)
GUM_DEFINE_ENTRYGATE (jmp_cond_cbnz)
GUM_DEFINE_ENTRYGATE (jmp_cond_tbz)
GUM_DEFINE_ENTRYGATE (jmp_cond_tbnz)

GUM_DEFINE_ENTRYGATE (jmp_continuation)

static gpointer
gum_exec_ctx_switch_block (GumExecCtx * ctx,
                           GumExecBlock * block,
                           gpointer start_address,
                           gpointer from_insn)
{
  gpointer * target;

  if (ctx->branch_targets_pending)
    gum_exec_ctx_select_branch_targets (ctx);

  if (ctx->observer != NULL)
    gum_stalker_observer_increment_total (ctx->observer);

  if (start_address == gum_unfollow_me_address ||
      start_address == gum_deactivate_address)
  {
    ctx->unfollow_called_while_still_following = TRUE;
    ctx->current_block = NULL;
    ctx->resume_at = start_address;
  }
  else if (start_address == gum_thread_exit_address)
  {
    gum_exec_ctx_unfollow (ctx, start_address);
  }
  else if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
  {
  }
  else if (_gum_code_store_contains (ctx->store, start_address))
  {
    ctx->current_block = NULL;
    ctx->resume_at = start_address;
  }
  else
  {
    ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, start_address,
        &ctx->resume_at);

    if (start_address == ctx->activation_target)
    {
      _gum_exec_block_add_flags (ctx->current_block,
          GUM_EXEC_BLOCK_ACTIVATION_TARGET);
      gum_exec_ctx_complete_activation (ctx);
    }

    gum_exec_ctx_maybe_unfollow (ctx, start_address);
  }

  /*
   * When we fetch a block to be executed, before we make use of the
   * code_address, we first call-back to the observer to allow the user to make
   * any modifications to it. We also pass the user the instruction which was
   * executed immediately before the transition as well as the real address of
   * the target for the branch which resulted in this transition.
   *
   * The user can observe or modify the code being written to a given
   * instrumented address by making use of a transformer. This callback gives
   * the user the ability to modify control-flow rather than just the
   * instructions being executed.
   *
   * It should be noted that as well as making an instantaneous change to the
   * control flow, in the event that backpatching is enabled, this will result
   * in any backpatches being modified accordingly. It is therefore expected
   * that if the user is making use of backpatching that any callback should
   * provide a consistent result when called multiple times with the same
   * inputs.
   *
   *
   *
   * This is necessary since if we must reach the block with an indirect branch
   * (e.g. it is too far away for an immediate branch) then we must clobber a
   * register since AArch64 only has limited range for direct calls. If however,
   *
   * This peculiarity may cause issues for integrators which wish to optionally
   * skip a preamble emitted at the start of a block.
   */
  target = (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_DESTROY_PENDING)
      ? &ctx->departure_target
      : &ctx->resume_at;
  gum_exec_ctx_query_block_switch_callback (ctx, block, start_address,
      from_insn, target);

  return ctx->resume_at;
}

static gboolean
gum_exec_ctx_query_link_target (GumExecCtx * ctx,
                                GumExecBlock * block,
                                gpointer from_insn,
                                gpointer * target)
{
  *target = block->code_start;
  gum_exec_ctx_query_block_switch_callback (ctx, block, block->real_start,
      from_insn, target);

  return *target == block->code_start ||
      !_gum_code_store_is_shareable (ctx->store);
}

static void
gum_exec_ctx_query_block_switch_callback (GumExecCtx * ctx,
                                          GumExecBlock * block,
                                          gpointer start_address,
                                          gpointer from_insn,
                                          gpointer * target)
{
  gpointer from;

  if (ctx->observer == NULL)
    return;

  from = (block != NULL) ? block->real_start : NULL;

  gum_stalker_observer_switch_callback (ctx->observer, from, start_address,
      from_insn, target);
}

static void
gum_exec_ctx_recompile_and_switch_block (GumExecCtx * ctx,
                                         GumExecBlock * block)
{
  GumCodeStore * store = block->store;
  const gpointer start_address = block->real_start;
  gboolean compiled;

  g_atomic_int_inc (&ctx->stalker->entry_gate_visits);

  if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
    return;

  gum_spinlock_acquire (&store->code_lock);

  if (block->invalidated)
  {
    compiled = gum_exec_ctx_revive_block (ctx, block);
  }
  else
  {
    _gum_exec_block_update_patch_point (block);
    compiled = FALSE;
  }

  ctx->current_block = block;
  ctx->resume_at = (block->storage_block != NULL)
      ? block->storage_block->code_start
      : block->code_start;

  if (start_address == ctx->activation_target)
  {
    ctx->activation_target = NULL;
    _gum_exec_block_add_flags (block, GUM_EXEC_BLOCK_ACTIVATION_TARGET);
    _gum_code_store_forget_activation (store, ctx);
  }

  _gum_code_store_unlock (store);

  if (compiled)
    gum_exec_ctx_maybe_emit_compile_event (ctx, block);

  gum_exec_ctx_maybe_unfollow (ctx, start_address);
}

static gboolean
gum_exec_ctx_revive_block (GumExecCtx * ctx,
                           GumExecBlock * block)
{
#ifdef GUM_HAVE_STALKER_CACHE
  GumStoreImage * image;
  guint index;

  image = _gum_code_store_find_image_block (block->store, block->real_start,
      &index);
  if (image != NULL &&
      _gum_store_image_get_block (image, index) == block &&
      (image->block_flags[index] & GUM_IMAGE_BLOCK_DEFERRED) != 0)
  {
    return _gum_store_image_reconsider_block (image, index, ctx);
  }
#endif

  gum_exec_ctx_do_recompile_block (ctx, block);

  return TRUE;
}

static GumExecBlock *
gum_exec_ctx_obtain_block_for (GumExecCtx * ctx,
                               gpointer real_address,
                               gpointer * code_address)
{
  GumCodeStore * store = ctx->store;
  GumExecBlock * block;

  gum_spinlock_acquire (&store->code_lock);

  block = _gum_address_map_lookup (&store->mappings, real_address);
  if (block != NULL)
  {
    const gint trust_threshold = ctx->stalker->trust_threshold;
    gboolean still_up_to_date;

    still_up_to_date =
        (trust_threshold >= 0 && block->recycle_count >= trust_threshold) ||
        _gum_exec_block_matches_real_code (block);
    if (still_up_to_date && trust_threshold > 0)
      g_atomic_int_inc (&block->recycle_count);

    _gum_code_store_unlock (store);

    if (!still_up_to_date)
      gum_exec_ctx_recompile_block (ctx, block);
  }
  else
  {
    block = gum_exec_ctx_build_block (ctx, real_address);

    if (_gum_code_store_is_shareable (store) &&
        (block->flags & GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL) != 0)
    {
      _gum_exec_block_add_flags (block, GUM_EXEC_BLOCK_DETACHED);
    }
    else
    {
      _gum_address_map_insert (&store->mappings, real_address, block);
    }

    if (_gum_code_store_awaits_activation_at (store, real_address))
      _gum_exec_block_update_patch_point (block);

#ifdef GUM_HAVE_STALKER_CACHE
    _gum_block_recorder_maybe_store (&store->recorder, block);
#endif

    _gum_code_store_unlock (store);

    gum_exec_ctx_maybe_emit_compile_event (ctx, block);
  }

  *code_address = block->code_start;

  return block;
}

static void
gum_exec_ctx_recompile_block (GumExecCtx * ctx,
                              GumExecBlock * block)
{
  GumCodeStore * store = block->store;

  gum_spinlock_acquire (&store->code_lock);
  gum_exec_ctx_do_recompile_block (ctx, block);
  _gum_code_store_unlock (store);

  gum_exec_ctx_maybe_emit_compile_event (ctx, block);
}

static void
gum_exec_ctx_do_recompile_block (GumExecCtx * ctx,
                                 GumExecBlock * block)
{
  if (_gum_code_store_is_shareable (block->store))
    _gum_exec_block_replace (block, ctx);
  else
    gum_exec_ctx_rewrite_block (ctx, block);
}

static void
_gum_exec_block_replace (GumExecBlock * block,
                         GumExecCtx * ctx)
{
  block->storage_block = _gum_exec_ctx_compile_storage_block (ctx, block);
  block->invalidated = FALSE;
  _gum_exec_block_update_patch_point (block);
}

static GumExecBlock *
_gum_exec_ctx_compile_storage_block (GumExecCtx * ctx,
                                     GumExecBlock * block)
{
  GumExecBlock * storage_block;

  storage_block = _gum_exec_block_new (ctx);
  storage_block->real_start = block->real_start;
  storage_block->flags =
      block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS;
  gum_exec_ctx_compile_block (ctx, storage_block, block, block->real_start,
      _gum_slab_writable (&storage_block->code_slab->slab,
        storage_block->code_start),
      GUM_ADDRESS (storage_block->code_start),
      &storage_block->real_size, &storage_block->code_size,
      &storage_block->slow_size);
  _gum_exec_block_commit (storage_block);

  return storage_block;
}

static void
gum_exec_ctx_rewrite_block (GumExecCtx * ctx,
                            GumExecBlock * block)
{
  GumStalker * stalker = ctx->stalker;
  guint8 * internal_code = block->code_start;
  GumSlab * code_slab = &block->code_slab->slab;
  guint8 * scratch_base = ctx->store->scratch_slab->slab.data;
  gboolean helpers_in_reach, pool_has_room;
  guint input_size, output_size, slow_size;
  gsize new_snapshot_size, new_block_size;

  helpers_in_reach =
      _gum_store_range_contains_code (ctx->store->range, internal_code);
  pool_has_room = _gum_slab_available (&block->code_slab->pool->slab) >=
      GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY;
  if (!helpers_in_reach || !pool_has_room)
  {
    _gum_exec_block_replace (block, ctx);
    return;
  }

  gum_exec_ctx_write_scratch_slab (ctx, block, &input_size, &output_size,
      &slow_size);
  block->invalidated = FALSE;

  new_snapshot_size =
      _gum_stalker_snapshot_space_needed_for (stalker, input_size);

  new_block_size = output_size + new_snapshot_size;

  if (new_block_size <= block->capacity)
  {
    block->real_size = input_size;
    block->code_size = output_size;

    _gum_stalker_thaw (stalker, internal_code, block->capacity);
    memcpy (_gum_slab_writable (code_slab, internal_code), scratch_base,
        output_size);
    memcpy (_gum_slab_writable (code_slab,
          _gum_exec_block_get_snapshot_start (block)),
        block->real_start, new_snapshot_size);
    _gum_stalker_freeze (stalker, internal_code, new_block_size);
  }
  else
  {
    _gum_exec_block_release_callouts (block);

    _gum_exec_block_replace (block, ctx);
  }
}

static void
gum_exec_ctx_write_scratch_slab (GumExecCtx * ctx,
                                 GumExecBlock * block,
                                 guint * input_size,
                                 guint * output_size,
                                 guint * slow_size)
{
  GumCodeStore * store = ctx->store;
  GumStalker * stalker = ctx->stalker;
  guint8 * internal_code = block->code_start;
  GumSlowSlab * slow_slab;
  gsize slow_available;
  gpointer slow_start;
  GumCodeSlab * prev_code_slab;
  GumSlowSlab * prev_slow_slab;
  guint8 * scratch_base;

  _gum_code_store_maybe_create_new_code_slabs (store, ctx);
  _gum_code_store_maybe_create_new_data_slab (store);

  slow_slab = store->slow_slab;

  slow_available = _gum_slab_available (&slow_slab->slab);

  _gum_code_slab_init_scratch (store->scratch_slab, GUM_SCRATCH_SLAB_SIZE);

  slow_start = _gum_slab_cursor (&slow_slab->slab);
  slow_available = _gum_slab_available (&slow_slab->slab);
  _gum_stalker_thaw (stalker, slow_start, slow_available);

  if (block->storage_block != NULL)
    _gum_exec_block_clear (block->storage_block);
  _gum_exec_block_clear (block);

  prev_code_slab = block->code_slab;
  prev_slow_slab = block->slow_slab;

  block->code_slab = store->scratch_slab;
  block->slow_slab = store->slow_slab;
  block->slow_start = _gum_slab_cursor (&slow_slab->slab);
  scratch_base = store->scratch_slab->slab.data;
  store->scratch_slab->pool = prev_code_slab->pool;
  memcpy (store->scratch_slab->invalidators, prev_code_slab->invalidators,
      sizeof (prev_code_slab->invalidators));

  gum_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      scratch_base,
      GUM_ADDRESS (internal_code), input_size, output_size, slow_size);
  _gum_slab_reserve (&slow_slab->slab, *slow_size);
  _gum_stalker_freeze (stalker, slow_start, *slow_size);

  block->code_slab = prev_code_slab;
  block->slow_slab = prev_slow_slab;
}

static GumExecBlock *
gum_exec_ctx_build_block (GumExecCtx * ctx,
                          gpointer real_address)
{
  GumExecBlock * block;
  GumExecBlockFlags inherited_flags;
#ifdef GUM_HAVE_STALKER_CACHE
  const GumStalkerCacheUnit * unit;
  GumImageAdoption adoption;
  GumExecBlock * image_block;
  GumCachedBlockLookup lookup;
#endif

  inherited_flags = gum_exec_block_query_inherited_flags (
      ctx->store->block_list, real_address);

#ifdef GUM_HAVE_STALKER_CACHE
  unit = _gum_code_store_find_cache_unit (ctx->store, ctx, real_address,
      inherited_flags);
  adoption = (unit != NULL)
      ? _gum_code_store_adopt_image_block (ctx->store, ctx, unit, real_address,
          &image_block)
      : GUM_IMAGE_ADOPTION_UNAVAILABLE;
  if (adoption == GUM_IMAGE_ADOPTION_DONE)
  {
    block = image_block;
    g_atomic_int_inc (&ctx->stalker->cached_block_loads);
  }
  else if (adoption == GUM_IMAGE_ADOPTION_DEFERRED)
  {
    block = image_block;
  }
  else
  {
    block = _gum_exec_block_new (ctx);
    block->real_start = real_address;
    block->flags |= inherited_flags;

    lookup = (unit != NULL && adoption != GUM_IMAGE_ADOPTION_REJECTED)
        ? _gum_cached_block_load (ctx, block, unit)
        : GUM_CACHED_BLOCK_MISSING;
    if (unit == NULL ||
        lookup == GUM_CACHED_BLOCK_WITHHOLDING ||
        lookup == GUM_CACHED_BLOCK_DEFERRED)
    {
      gum_exec_ctx_compile_new_block (ctx, block);
    }
    else if (lookup == GUM_CACHED_BLOCK_MISSING)
    {
      _gum_block_recorder_start (&ctx->store->recorder, unit);
      gum_exec_ctx_compile_new_block (ctx, block);
      _gum_block_recorder_finish (&ctx->store->recorder, block);
    }
    else
    {
      g_atomic_int_inc (&ctx->stalker->cached_block_loads);
    }

    _gum_exec_block_commit (block);

    if (adoption != GUM_IMAGE_ADOPTION_UNAVAILABLE)
      _gum_exec_block_forward (image_block, block);
  }
#else
  block = _gum_exec_block_new (ctx);
  block->real_start = real_address;
  block->flags |= inherited_flags;
  gum_exec_ctx_compile_new_block (ctx, block);
  _gum_exec_block_commit (block);
#endif

  gum_exec_block_propagate_exclusive_access_state (block);

  return block;
}

#ifdef GUM_HAVE_STALKER_CACHE

static const GumStalkerCacheUnit *
_gum_code_store_find_cache_unit (GumCodeStore * store,
                                 GumExecCtx * ctx,
                                 gconstpointer real_start,
                                 GumExecBlockFlags flags)
{
  GumStalker * stalker = store->stalker;
  const GumStalkerCacheUnit * unit;

  if (store->cache == NULL ||
      ctx->activation_target != NULL ||
      flags != 0 ||
      gum_code_store_key_classify_trust (stalker->trust_threshold) !=
          store->key.trust_class)
  {
    return NULL;
  }

  if (_gum_stalker_has_call_probes_at (stalker, real_start))
    return NULL;

  unit = _gum_stalker_cache_find_unit (store->cache, GUM_ADDRESS (real_start));
  if (unit == NULL || gum_code_store_is_foreign_libgum (store, unit))
    return NULL;

  return unit;
}

static gboolean
gum_code_store_is_foreign_libgum (GumCodeStore * store,
                                  const GumStalkerCacheUnit * unit)
{
  const GumStalkerCacheUnit * libgum =
      _gum_stalker_cache_get_own_unit (store->cache);

  return unit != libgum &&
      memcmp (unit->id, libgum->id, sizeof (unit->id)) == 0;
}

static gboolean
_gum_stalker_has_call_probes_at (GumStalker * self,
                                 gconstpointer address)
{
  gboolean has_probes;

  if (!self->any_probes_attached)
    return FALSE;

  gum_spinlock_acquire (&self->probe_lock);
  has_probes = g_hash_table_contains (self->probe_array_by_address, address);
  gum_spinlock_release (&self->probe_lock);

  return has_probes;
}

static GumImageAdoption
_gum_code_store_adopt_image_block (GumCodeStore * store,
                                   GumExecCtx * ctx,
                                   const GumStalkerCacheUnit * unit,
                                   gpointer real_address,
                                   GumExecBlock ** block)
{
  GumStoreImage * image;
  guint index;
  GumExecBlock * candidate;
  guint8 flags;

  image = gum_code_store_obtain_image (store, ctx, unit, real_address);
  if (image == NULL || unit->base != image->unit_base)
    return GUM_IMAGE_ADOPTION_UNAVAILABLE;

  _gum_store_image_verify_units (image, store->cache);

  if (!_gum_store_image_find_block (image,
      GUM_ADDRESS (real_address) - unit->base, &index))
  {
    return GUM_IMAGE_ADOPTION_UNAVAILABLE;
  }

  candidate = _gum_store_image_get_block (image, index);
  flags = image->block_flags[index];

  *block = candidate;

  if ((flags & (GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_DEFERRED)) ==
      GUM_IMAGE_BLOCK_FAILED &&
      candidate->storage_block == NULL)
  {
    return ((flags & GUM_IMAGE_BLOCK_REJECTED) != 0)
        ? GUM_IMAGE_ADOPTION_REJECTED
        : GUM_IMAGE_ADOPTION_FAILED;
  }

  _gum_store_image_list_block (image, index, store);

  return ((flags & GUM_IMAGE_BLOCK_DEFERRED) != 0)
      ? GUM_IMAGE_ADOPTION_DEFERRED
      : GUM_IMAGE_ADOPTION_DONE;
}

static void
_gum_exec_block_forward (GumExecBlock * block,
                         GumExecBlock * target)
{
  block->storage_block = target;
  block->invalidated = FALSE;
  _gum_exec_block_update_patch_point (block);
}

static gboolean
_gum_store_image_reconsider_block (GumStoreImage * self,
                                   guint index,
                                   GumExecCtx * ctx)
{
  GumCodeStore * store = ctx->store;
  const GumCacheImageBlock * entry = &self->blocks[index];
  GumExecBlock * block = _gum_store_image_get_block (self, index);
  GumExecBlock * stand_in = block->storage_block;
  GumStalkerRestoreResult result;

  _gum_store_image_verify_units (self, store->cache);

  if (!gum_store_image_block_is_valid (self,
        gum_store_image_find_span (self, entry->code_offset), entry, store,
        block->real_start) ||
      (stand_in != NULL &&
       (stand_in->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0))
  {
    return gum_store_image_retire_block (self, index, ctx);
  }

  result = _gum_exec_block_restore (block, ctx,
      self->cache_data + entry->cache_data_offset, entry->cache_data_size);

  if (result == GUM_STALKER_RESTORE_ACCEPTED)
  {
    gum_store_image_admit_block (self, index, store);
    g_atomic_int_inc (&ctx->stalker->cached_block_loads);
    return FALSE;
  }

  if (result == GUM_STALKER_RESTORE_REJECTED)
  {
    self->block_flags[index] |= GUM_IMAGE_BLOCK_REJECTED;
    return gum_store_image_retire_block (self, index, ctx);
  }

  if (stand_in != NULL)
    return FALSE;

  block->storage_block = _gum_exec_ctx_compile_storage_block (ctx, block);

  return TRUE;
}

static gboolean
gum_store_image_retire_block (GumStoreImage * self,
                              guint index,
                              GumExecCtx * ctx)
{
  GumExecBlock * block = _gum_store_image_get_block (self, index);

  self->block_flags[index] &= ~GUM_IMAGE_BLOCK_DEFERRED;
  block->last_callout = NULL;

  if (block->storage_block != NULL)
  {
    _gum_exec_block_forward (block, block->storage_block);
    return FALSE;
  }

  _gum_exec_block_replace (block, ctx);

  return TRUE;
}

static GumCachedBlockLookup
_gum_cached_block_load (GumExecCtx * ctx,
                        GumExecBlock * block,
                        const GumStalkerCacheUnit * unit)
{
  GumCachedBlockLookup lookup;
  GumCodeStore * store = ctx->store;
  GumStalkerCacheRecord record;
  GumCachedBlock cached;

  if (!_gum_stalker_cache_lookup (store->cache, store->cache_recipe, unit,
      GUM_ADDRESS (block->real_start) - unit->base, &record))
  {
    return GUM_CACHED_BLOCK_MISSING;
  }

  if (!_gum_cached_block_parse (&cached, record.data, record.size))
    lookup = GUM_CACHED_BLOCK_MISSING;
  else if ((cached.header->flags & GUM_CACHED_BLOCK_WITHHELD) != 0)
    lookup = GUM_CACHED_BLOCK_WITHHOLDING;
  else
    lookup = gum_cached_block_place (&cached, ctx, block, unit);

  _gum_stalker_cache_record_release (&record);

  return lookup;
}

static gboolean
_gum_cached_block_parse (GumCachedBlock * self,
                         gconstpointer data,
                         gsize size)
{
  const GumCachedBlockHeader * header = data;
  const guint8 * cursor;

  if (size < sizeof (GumCachedBlockHeader) ||
      _gum_cached_block_measure (header) != size)
  {
    return FALSE;
  }

  cursor = (const guint8 *) (header + 1);

  self->header = header;

  self->unit_ids = cursor;
  cursor += header->n_units * GUM_STALKER_CACHE_UNIT_ID_SIZE;

  self->region_names = (const gchar *) cursor;
  cursor += GUM_ALIGN_SIZE (header->region_names_size, 8);

  self->fixups = (const GumCachedFixup *) cursor;
  cursor += header->n_fixups * sizeof (GumCachedFixup);

  self->excluded_calls = (const GumCachedExcludedCall *) cursor;
  cursor += header->n_excluded_calls * sizeof (GumCachedExcludedCall);

  self->links = (const GumCachedLink *) cursor;
  cursor += header->n_links * sizeof (GumCachedLink);

  self->cache_data = cursor;
  cursor += GUM_ALIGN_SIZE (header->cache_data_size, 8);

  self->real_code = cursor;
  cursor += GUM_ALIGN_SIZE (header->real_size, 8);

  self->code = cursor;
  cursor += GUM_ALIGN_SIZE (header->code_size, 8);

  self->slow_code = cursor;
  cursor += GUM_ALIGN_SIZE (header->slow_size, 8);

  self->pool = cursor;

  return TRUE;
}

static guint64
_gum_cached_block_measure (const GumCachedBlockHeader * header)
{
  return sizeof (GumCachedBlockHeader) +
      ((guint64) header->n_units * GUM_STALKER_CACHE_UNIT_ID_SIZE) +
      GUM_ALIGN_SIZE ((guint64) header->region_names_size, 8) +
      ((guint64) header->n_fixups * sizeof (GumCachedFixup)) +
      ((guint64) header->n_excluded_calls * sizeof (GumCachedExcludedCall)) +
      ((guint64) header->n_links * sizeof (GumCachedLink)) +
      GUM_ALIGN_SIZE ((guint64) header->cache_data_size, 8) +
      GUM_ALIGN_SIZE ((guint64) header->real_size, 8) +
      GUM_ALIGN_SIZE ((guint64) header->code_size, 8) +
      GUM_ALIGN_SIZE ((guint64) header->slow_size, 8) +
      header->pool_size;
}

static gboolean
_gum_cached_block_is_well_formed (const GumCachedBlock * self)
{
  const GumCachedBlockHeader * header = self->header;
  guint i;

  if (header->real_size == 0 ||
      header->code_size % GUM_STALKER_CODE_ALIGNMENT != 0 ||
      header->slow_size % GUM_STALKER_CODE_ALIGNMENT != 0 ||
      header->pool_size % GUM_STALKER_SLOT_ALIGNMENT != 0)
  {
    return FALSE;
  }

  if (header->last_callout_offset != GUM_CACHED_BLOCK_NO_CALLOUT &&
      (header->last_callout_offset % 8 != 0 ||
       header->last_callout_offset > header->pool_size ||
       header->pool_size - header->last_callout_offset <
          sizeof (GumCalloutEntry)))
  {
    return FALSE;
  }

  if (header->n_units > GUM_CACHED_BLOCK_MAX_UNITS ||
      header->n_regions > GUM_CACHED_BLOCK_MAX_REGIONS)
  {
    return FALSE;
  }

  if ((header->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0 &&
      header->call_target_unit >= header->n_units)
  {
    return FALSE;
  }

  for (i = 0; i != header->n_excluded_calls; i++)
  {
    const GumCachedExcludedCall * call = &self->excluded_calls[i];

    if (call->code_offset > header->code_size ||
        call->real_offset > header->real_size)
    {
      return FALSE;
    }
  }

  for (i = 0; i != header->n_links; i++)
  {
    const GumCachedLink * link = &self->links[i];

    if (link->code_offset % sizeof (guint32) != 0 ||
        link->code_offset >= header->code_size ||
        link->target_unit >= header->n_units)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
_gum_cached_block_owns_slot (const GumCachedBlock * self,
                             guint fixup_index)
{
  const GumCachedFixup * fixup = &self->fixups[fixup_index];
  guint i;

  if (!_gum_cached_fixup_is_slot (fixup))
    return FALSE;

  for (i = 0; i != fixup_index; i++)
  {
    const GumCachedFixup * other = &self->fixups[i];

    if (other->part == fixup->part && other->offset == fixup->offset)
      return FALSE;
  }

  return TRUE;
}

static GumCachedBlockLookup
gum_cached_block_place (const GumCachedBlock * self,
                        GumExecCtx * ctx,
                        GumExecBlock * block,
                        const GumStalkerCacheUnit * unit)
{
  const GumCachedBlockHeader * header = self->header;
  GumCacheLoad load;
  guint i;
  GumStalkerRestoreResult result;

  if (!gum_cache_load_init (&load, block, unit, self))
    return GUM_CACHED_BLOCK_MISSING;

  memcpy (block->code_start + load.writable_deltas[GUM_CODE_PART_FAST],
      self->code, header->code_size);
  memcpy (block->slow_start + load.writable_deltas[GUM_CODE_PART_SLOW],
      self->slow_code, header->slow_size);
  memcpy (load.parts[GUM_CODE_PART_POOL], self->pool, header->pool_size);

  for (i = 0; i != header->n_fixups; i++)
  {
    if (!gum_cache_load_apply_fixup (&load, &self->fixups[i]))
      return GUM_CACHED_BLOCK_MISSING;
  }

  block->real_size = header->real_size;
  block->code_size = header->code_size;
  block->slow_size = header->slow_size;

  result = _gum_exec_block_restore (block, ctx, self->cache_data,
      header->cache_data_size);
  if (result == GUM_STALKER_RESTORE_REJECTED)
    return GUM_CACHED_BLOCK_MISSING;
  if (result == GUM_STALKER_RESTORE_DEFERRED)
    return GUM_CACHED_BLOCK_DEFERRED;

  block->last_callout =
      (header->last_callout_offset != GUM_CACHED_BLOCK_NO_CALLOUT)
      ? (GumCalloutEntry *) (load.parts[GUM_CODE_PART_POOL] +
          header->last_callout_offset)
      : NULL;
  _gum_slab_reserve (&block->code_slab->pool->slab, header->pool_size);

  for (i = 0; i != header->n_ic_tables; i++)
    block->ic_entries = _gum_code_store_new_ic_table (block->store);

  _gum_exec_block_restore_excluded_calls (block, self->excluded_calls,
      header->n_excluded_calls);

  return GUM_CACHED_BLOCK_LOADED;
}

static gboolean
gum_cache_load_init (GumCacheLoad * self,
                     GumExecBlock * block,
                     const GumStalkerCacheUnit * unit,
                     const GumCachedBlock * cached)
{
  GumCodeStore * store = block->store;
  GumStalker * stalker = store->stalker;
  const GumCachedBlockHeader * header = cached->header;
  const gsize ic_size = _gum_stalker_get_ic_entry_size (stalker);
  GumAddress real_offset;

  self->store = store;
  self->block = block;
  self->unit = unit;
  self->cached = cached;

  real_offset = GUM_ADDRESS (block->real_start) - unit->base;
  if (!_gum_cached_block_is_well_formed (cached) ||
      header->real_size > unit->size - real_offset)
  {
    return FALSE;
  }

  if ((guint64) header->code_size +
      _gum_stalker_snapshot_space_needed_for (stalker, header->real_size) >
      _gum_slab_available (&block->code_slab->slab))
  {
    return FALSE;
  }

  if (header->slow_size > _gum_slab_available (&block->slow_slab->slab))
    return FALSE;

  if (block->slow_slab->pool != block->code_slab->pool ||
      header->pool_size > _gum_slab_available (&block->code_slab->pool->slab))
  {
    return FALSE;
  }

  if ((guint64) header->n_ic_tables * ic_size >
      _gum_slab_available (&store->data_slab->slab))
  {
    return FALSE;
  }

  gum_ensure_code_readable (block->real_start, stalker->page_size);
  if (memcmp (block->real_start, cached->real_code, header->real_size) != 0)
    return FALSE;

  if (!gum_cache_load_resolve_units (self) ||
      !gum_cache_load_resolve_regions (self))
  {
    return FALSE;
  }

  if ((header->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    const GumStalkerCacheUnit * target_unit;

    target_unit = self->units[header->call_target_unit];
    if (header->call_target_offset >= target_unit->size ||
        !_gum_store_image_call_verdict_holds (store, header->flags,
          target_unit->base + header->call_target_offset))
    {
      return FALSE;
    }
  }

  self->ic_tables = _gum_slab_cursor (&store->data_slab->slab);

  self->parts[GUM_CODE_PART_FAST] = block->code_start;
  self->part_sizes[GUM_CODE_PART_FAST] = header->code_size;
  self->writable_deltas[GUM_CODE_PART_FAST] =
      block->code_slab->slab.writable_delta;
  self->parts[GUM_CODE_PART_SLOW] = block->slow_start;
  self->part_sizes[GUM_CODE_PART_SLOW] = header->slow_size;
  self->writable_deltas[GUM_CODE_PART_SLOW] =
      block->slow_slab->slab.writable_delta;
  self->parts[GUM_CODE_PART_POOL] =
      _gum_slab_cursor (&block->code_slab->pool->slab);
  self->part_sizes[GUM_CODE_PART_POOL] = header->pool_size;
  self->writable_deltas[GUM_CODE_PART_POOL] = 0;

  return TRUE;
}

static gboolean
gum_cache_load_resolve_units (GumCacheLoad * self)
{
  const GumCachedBlock * cached = self->cached;
  guint n_units = cached->header->n_units;
  guint i;

  for (i = 0; i != n_units; i++)
  {
    self->units[i] = _gum_stalker_cache_resolve_unit (self->store->cache,
        self->unit, cached->unit_ids + (i * GUM_STALKER_CACHE_UNIT_ID_SIZE));
    if (self->units[i] == NULL)
      return FALSE;
  }

  return TRUE;
}

static gboolean
gum_cache_load_resolve_regions (GumCacheLoad * self)
{
  GumCodeStore * store = self->store;
  const GumCachedBlockHeader * header = self->cached->header;
  const gchar * name = self->cached->region_names;
  const gchar * end = name + header->region_names_size;
  guint i;

  for (i = 0; i != header->n_regions; i++)
  {
    gsize length;
    guint j;

    length = strnlen (name, end - name);
    if (length == (gsize) (end - name))
      return FALSE;

    self->regions[i] = NULL;
    for (j = 0; j != store->key.n_cache_regions; j++)
    {
      const GumStalkerCacheRegion * region = &store->key.cache_regions[j];

      if (strcmp (region->name, name) == 0)
      {
        self->regions[i] = region;
        break;
      }
    }
    if (self->regions[i] == NULL)
      return FALSE;

    name += length + 1;
  }

  return TRUE;
}

static gboolean
gum_cache_load_apply_fixup (GumCacheLoad * self,
                            const GumCachedFixup * fixup)
{
  guint8 * part;
  gsize part_size;
  gssize writable_delta;
  guint field_size;
  GumAddress value;
  guint8 * field;

  if (fixup->part >= GUM_N_CODE_PARTS ||
      !_gum_cached_fixup_form_suits_target (fixup))
  {
    return FALSE;
  }

  part = self->parts[fixup->part];
  part_size = self->part_sizes[fixup->part];
  writable_delta = self->writable_deltas[fixup->part];

  field_size = _gum_cached_fixup_measure (fixup);
  if (field_size == 0 ||
      (!_gum_cached_fixup_is_slot (fixup) &&
       fixup->offset % GUM_STALKER_CODE_ALIGNMENT != 0) ||
      fixup->offset > part_size ||
      part_size - fixup->offset < field_size ||
      !gum_cache_load_resolve (self, fixup, &value))
  {
    return FALSE;
  }

  field = part + writable_delta + fixup->offset;

  if (_gum_cached_fixup_is_slot (fixup))
  {
    GumCacheSlot slot;

    if (fixup->form == GUM_CACHED_FIXUP_FORM_SIGNED_SLOT)
      value = gum_sign_code_address (value);
    slot = GSIZE_TO_LE (value);
    memcpy (field, &slot, sizeof (slot));

    return TRUE;
  }

  return _gum_stalker_apply_fixup_form (fixup->form, field,
      GUM_ADDRESS (part + fixup->offset), value);
}

static gboolean
gum_cache_load_resolve (GumCacheLoad * self,
                        const GumCachedFixup * fixup,
                        GumAddress * value)
{
  const GumCachedBlockHeader * header = self->cached->header;
  const gsize ic_size = _gum_stalker_get_ic_entry_size (self->store->stalker);

  switch (fixup->target)
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
      if (fixup->value > sizeof (GumExecBlock))
        return FALSE;
      *value = GUM_ADDRESS (self->block) + fixup->value;
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_IC:
      if (fixup->arg >= header->n_ic_tables || fixup->value > ic_size)
        return FALSE;
      *value = GUM_ADDRESS (self->ic_tables) + (fixup->arg * ic_size) +
          fixup->value;
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_CODE:
      if (fixup->arg >= GUM_N_CODE_PARTS ||
          fixup->value > self->part_sizes[fixup->arg])
      {
        return FALSE;
      }
      *value = GUM_ADDRESS (self->parts[fixup->arg]) + fixup->value;
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
    {
      const GumStalkerCacheUnit * unit;

      if (fixup->arg >= header->n_units)
        return FALSE;
      unit = self->units[fixup->arg];
      if (fixup->value >= unit->size)
        return FALSE;
      *value = unit->base + fixup->value;
      return TRUE;
    }
    case GUM_CACHED_FIXUP_TARGET_REGION:
    {
      const GumStalkerCacheRegion * region;

      if (fixup->arg >= header->n_regions)
        return FALSE;
      region = self->regions[fixup->arg];
      if (fixup->value > region->range.size)
        return FALSE;
      *value = region->range.base_address + fixup->value;
      return TRUE;
    }
    case GUM_CACHED_FIXUP_TARGET_USER_DATA:
      *value = GUM_ADDRESS (self->store->key.user_data);
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_HELPER:
      if (fixup->arg >= GUM_STALKER_N_HELPERS)
        return FALSE;
      *value = GUM_ADDRESS (self->store->helpers[fixup->arg]);
      return TRUE;
    default:
      return FALSE;
  }
}

static gboolean
_gum_cached_fixup_form_suits_target (const GumCachedFixup * self)
{
  switch (self->target)
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
    case GUM_CACHED_FIXUP_TARGET_IC:
    case GUM_CACHED_FIXUP_TARGET_USER_DATA:
      return self->form == GUM_CACHED_FIXUP_FORM_SLOT;
    case GUM_CACHED_FIXUP_TARGET_CODE:
      return self->form != GUM_CACHED_FIXUP_FORM_SIGNED_SLOT;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
    case GUM_CACHED_FIXUP_TARGET_REGION:
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_HELPER:
      return !_gum_cached_fixup_is_slot (self);
    default:
      return FALSE;
  }
}

static gboolean
_gum_cached_fixup_is_slot (const GumCachedFixup * self)
{
  return self->form == GUM_CACHED_FIXUP_FORM_SLOT ||
      self->form == GUM_CACHED_FIXUP_FORM_SIGNED_SLOT;
}

static guint
_gum_cached_fixup_measure (const GumCachedFixup * self)
{
  if (_gum_cached_fixup_is_slot (self))
    return GUM_CACHE_SLOT_SIZE;

  return _gum_stalker_measure_fixup_form (self->form);
}

static guint
_gum_stalker_measure_fixup_form (GumCachedFixupForm form)
{
  switch (form)
  {
    case GUM_ARM64_FIXUP_FORM_INSN:
    case GUM_ARM64_FIXUP_FORM_PAGE_OFFSET:
      return sizeof (guint32);
    default:
      return 0;
  }
}

static gboolean
_gum_stalker_apply_fixup_form (GumCachedFixupForm form,
                               guint8 * field,
                               GumAddress field_address,
                               GumAddress target)
{
  switch (form)
  {
    case GUM_ARM64_FIXUP_FORM_INSN:
      return gum_encode_pc_relative ((guint32 *) field, field_address,
          target);
    case GUM_ARM64_FIXUP_FORM_PAGE_OFFSET:
      gum_encode_page_offset ((guint32 *) field, target);
      return TRUE;
    default:
      return FALSE;
  }
}

static gboolean
gum_encode_pc_relative (guint32 * location,
                        GumAddress pc,
                        GumAddress target)
{
  guint32 insn;
  gint64 distance, imm;

  insn = GUINT32_FROM_LE (*location);
  distance = (gint64) target - (gint64) pc;

  if ((insn & 0x7c000000) == 0x14000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !GUM_IS_WITHIN_INT26_RANGE (imm))
      return FALSE;
    insn = (insn & 0xfc000000) | (imm & GUM_INT26_MASK);
  }
  else if ((insn & 0xff000010) == 0x54000000 ||
      (insn & 0x7e000000) == 0x34000000 ||
      (insn & 0x3b000000) == 0x18000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !GUM_IS_WITHIN_INT19_RANGE (imm))
      return FALSE;
    insn = (insn & 0xff00001f) | ((imm & GUM_INT19_MASK) << 5);
  }
  else if ((insn & 0x7e000000) == 0x36000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !GUM_IS_WITHIN_INT14_RANGE (imm))
      return FALSE;
    insn = (insn & 0xfff8001f) | ((imm & GUM_INT14_MASK) << 5);
  }
  else if ((insn & 0x9f000000) == 0x10000000 ||
      (insn & 0x9f000000) == 0x90000000)
  {
    imm = ((insn & 0x80000000) != 0)
        ? (gint64) (target & ~G_GUINT64_CONSTANT (0xfff)) / 4096 -
          (gint64) (pc & ~G_GUINT64_CONSTANT (0xfff)) / 4096
        : distance;
    if (!GUM_IS_WITHIN_INT21_RANGE (imm))
      return FALSE;
    insn = (insn & 0x9f00001f) | ((imm & 0x3) << 29) |
        (((imm >> 2) & GUM_INT19_MASK) << 5);
  }
  else
  {
    return FALSE;
  }

  *location = GUINT32_TO_LE (insn);

  return TRUE;
}

static void
gum_encode_page_offset (guint32 * location,
                        GumAddress target)
{
  guint32 insn = GUINT32_FROM_LE (*location);

  insn = (insn & 0xffc003ff) | (((target & 0xfff) / 8) << 10);

  *location = GUINT32_TO_LE (insn);
}

static GumStalkerRestoreResult
_gum_exec_block_restore (GumExecBlock * block,
                         GumExecCtx * ctx,
                         gconstpointer cache_data,
                         gsize cache_data_size)
{
  GumStalkerRestoreResult result;
  GumStalkerCachedBlock details;

  _gum_exec_block_describe_cached (block, cache_data, cache_data_size,
      &details);
  result = GUM_STALKER_RESTORE_ACCEPTED;

  _gum_exec_ctx_restore_blocks (ctx, &details, 1, &details, &result);

  return result;
}

static void
_gum_exec_block_describe_cached (GumExecBlock * block,
                                 gconstpointer cache_data,
                                 gsize cache_data_size,
                                 GumStalkerCachedBlock * details)
{
  details->real_start = block->real_start;
  details->real_size = block->real_size;
  details->code_start = block->code_start;
  details->code_size = block->code_size;
  details->cache_data = (cache_data_size != 0) ? cache_data : NULL;
  details->cache_data_size = cache_data_size;
}

static void
_gum_exec_ctx_restore_blocks (GumExecCtx * ctx,
                              const GumStalkerCachedBlock * available_blocks,
                              guint n_blocks,
                              const GumStalkerCachedBlock * requested_block,
                              GumStalkerRestoreResult * results)
{
  GumStalkerTransformer * transformer = ctx->store->key.transformer;
  GumStalkerTransformerInterface * iface;

  iface = GUM_STALKER_TRANSFORMER_GET_IFACE (transformer);
  if (iface->restore_blocks == NULL || n_blocks == 0)
    return;

  ctx->pending_calls++;
  iface->restore_blocks (transformer, available_blocks, n_blocks,
      requested_block, results);
  ctx->pending_calls--;
}

static void
_gum_exec_block_restore_excluded_calls (GumExecBlock * block,
                                        const GumCachedExcludedCall * calls,
                                        guint n_calls)
{
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  guint i;

  for (i = 0; i != n_calls; i++)
  {
    const GumCachedExcludedCall * call = &calls[i];

    _gum_address_map_insert (&block->store->excluded_calls,
        block->code_start + call->code_offset,
        block->real_start + call->real_offset);
  }
#endif
}

#endif

static void
gum_exec_ctx_compile_new_block (GumExecCtx * ctx,
                                GumExecBlock * block)
{
  gum_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      _gum_slab_writable (&block->code_slab->slab, block->code_start),
      GUM_ADDRESS (block->code_start), &block->real_size, &block->code_size,
      &block->slow_size);
}

static void
gum_exec_ctx_compile_block (GumExecCtx * ctx,
                            GumExecBlock * block,
                            GumExecBlock * replaced,
                            gconstpointer input_code,
                            gpointer output_code,
                            GumAddress output_pc,
                            guint * input_size,
                            guint * output_size,
                            guint * slow_size)
{
  GumCodeStore * store = block->store;
  GumArm64Writer * cw = &store->writers.code_writer;
  GumArm64Writer * cws = &store->writers.slow_writer;
  GumArm64Relocator * rl = &store->writers.relocator;
  GumDataSlab * code_pool = block->code_slab->pool;
  GumDataSlab * slow_pool = block->slow_slab->pool;
  GumGeneratorContext gc;
  GumStalkerIterator iterator;
  GumStalkerOutput output;
  gboolean all_labels_resolved;
  gboolean all_slow_labels_resolved;

  gum_reset_code_writer (cw, output_code, 0, code_pool);
  cw->pc = output_pc;

  gum_reset_code_writer (cws, block->slow_start,
      block->slow_slab->slab.writable_delta, slow_pool);

  gum_arm64_relocator_reset (rl, input_code, cw);
  rl->addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;

  gum_ensure_code_readable (input_code, store->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.relocator = rl;
  gc.code_writer = cw;
  gc.slow_writer = cws;
  gc.continuation_real_address = NULL;
  gc.opened_prolog = GUM_PROLOG_NONE;
  gc.user_data_reg = ARM64_REG_INVALID;
  gc.activation_target =
      gum_exec_ctx_query_activation_target (ctx, block, replaced);

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.requirements = GUM_REQUIRE_NOTHING;
  iterator.state = GUM_ITERATOR_OPEN;

  output.writer.arm64 = cw;
  output.encoding = GUM_INSTRUCTION_DEFAULT;

  gum_exec_ctx_write_block_prefix (ctx, cw);
  gum_exec_block_write_patch_point (cw);

  gum_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;
  store->transform_block_impl (store->key.transformer, &iterator, &output);
  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    GumBranchTarget continue_target = { 0, };

#ifdef GUM_HAVE_STALKER_CACHE
    store->recorder.cacheable = FALSE;
#endif

    continue_target.absolute_address = gc.continuation_real_address;
    continue_target.reg = ARM64_REG_INVALID;
    gum_exec_block_write_jmp_transfer_code (block, &continue_target,
        GUM_ENTRYGATE (jmp_continuation), &gc);
  }

  gum_arm64_writer_put_brk_imm (cw, 14);

  all_labels_resolved = gum_arm64_writer_flush (cw);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve labels");
  gum_sync_literal_pool (cw, code_pool);

  cws->literal_pool = _gum_slab_cursor (&slow_pool->slab);
  cws->literal_pool_pc = GUM_ADDRESS (cws->literal_pool);
  all_slow_labels_resolved = gum_arm64_writer_flush (cws);
  if (!all_slow_labels_resolved)
    gum_panic ("Failed to resolve slow labels");
  gum_sync_literal_pool (cws, slow_pool);

  *input_size = rl->input_cur - rl->input_start;
  *output_size = gum_arm64_writer_offset (cw);
  *slow_size = gum_arm64_writer_offset (cws);
}

static gconstpointer
gum_exec_ctx_query_activation_target (GumExecCtx * ctx,
                                      GumExecBlock * block,
                                      GumExecBlock * replaced)
{
  GumCodeStore * store = block->store;
  gboolean compiling_replacement;

  if (ctx->activation_target == NULL)
    return NULL;

  compiling_replacement =
      _gum_address_map_lookup (&store->mappings, block->real_start) != NULL;
#ifdef GUM_HAVE_STALKER_CACHE
  compiling_replacement = compiling_replacement ||
      (replaced != NULL &&
       _gum_code_store_lookup_image_block (store, block->real_start) ==
          replaced);
#endif
  if (compiling_replacement && _gum_code_store_is_shareable (store))
    return NULL;

  return ctx->activation_target;
}

#ifdef GUM_HAVE_STALKER_CACHE

static void
_gum_block_recorder_finish (GumBlockRecorder * self,
                            GumExecBlock * block)
{
  self->active = FALSE;

  _gum_code_store_stop_logging_references (self->store, &self->references);

  if (!self->cacheable || block->flags != 0)
    return;

  self->pool_size =
      (guint8 *) _gum_slab_cursor (&block->code_slab->pool->slab) -
      self->pool_start;

  if (!gum_block_recorder_classify_references (self, block))
    return;

  gum_block_recorder_serialize (self, block);
}

static gboolean
gum_block_recorder_classify_references (GumBlockRecorder * self,
                                        GumExecBlock * block)
{
  GumMetalArray * references = &self->references;
  guint i, j;

  for (i = 0; i != references->length; i++)
  {
    const GumCodeReference * reference =
        gum_metal_array_element_at (references, i);
    GumCodePart part;
    gsize offset;
    GumCachedFixup fixup;
    gboolean classified;

    if (!_gum_exec_block_find_code_part (block, reference->field, &part,
          &offset))
    {
      return FALSE;
    }

    fixup.target = GUM_CACHED_FIXUP_TARGET_NONE;
    fixup.form = GUM_CACHED_FIXUP_FORM_SLOT;
    fixup.part = part;
    fixup.arg = 0;
    fixup.offset = offset;
    fixup.value = 0;

    switch (reference->kind)
    {
      case GUM_CODE_REFERENCE_ADDRESS:
        classified = gum_block_recorder_classify_address (self, block,
            reference->target, &fixup);
        break;
      case GUM_CODE_REFERENCE_INTEGER:
        classified = TRUE;
        break;
      case GUM_CODE_REFERENCE_PC_RELATIVE:
        classified = gum_block_recorder_classify_branch_target (self, block,
            part, reference, &fixup);
        break;
      default:
        classified = FALSE;
        break;
    }

    if (!classified)
      return FALSE;

    if (fixup.target != GUM_CACHED_FIXUP_TARGET_NONE)
      *((GumCachedFixup *) gum_metal_array_append (&self->fixups)) = fixup;
  }

  for (i = 0; i != references->length; i++)
  {
    const GumCodeReference * reference =
        gum_metal_array_element_at (references, i);
    GumCodePart part;
    gsize offset;

    if (reference->kind != GUM_CODE_REFERENCE_INTEGER)
      continue;

    _gum_exec_block_find_code_part (block, reference->field, &part, &offset);

    for (j = 0; j != self->fixups.length; j++)
    {
      const GumCachedFixup * fixup =
          gum_metal_array_element_at (&self->fixups, j);

      if (fixup->part == part && fixup->offset == offset)
        return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_block_recorder_classify_address (GumBlockRecorder * self,
                                     GumExecBlock * block,
                                     GumAddress value,
                                     GumCachedFixup * fixup)
{
  const GumAddress address = gum_strip_code_address (value);
  const gboolean is_signed = address != value;
  GumCodeStore * store = self->store;
  guint index;
  gsize offset;
  GumCodePart part;
  const GumStalkerCacheUnit * unit;
  GumPageProtection prot;

  if (address >= GUM_ADDRESS (block) &&
      address - GUM_ADDRESS (block) < sizeof (GumExecBlock))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_BLOCK;
    fixup->value = address - GUM_ADDRESS (block);
    return !is_signed;
  }

  if (gum_block_recorder_find_ic_table (self, address, &index, &offset))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_IC;
    fixup->arg = index;
    fixup->value = offset;
    return !is_signed;
  }

  if (_gum_exec_block_find_code_part (block, address, &part, &offset))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_CODE;
    fixup->arg = part;
    fixup->value = offset;
    return !is_signed;
  }

  if (store->key.user_data_use == GUM_STALKER_USER_DATA_EMBEDDED &&
      store->key.user_data != NULL &&
      value == GUM_ADDRESS (store->key.user_data))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_USER_DATA;
    return value >= GUM_CACHE_CONSTANT_LIMIT;
  }

  if (address < GUM_CACHE_CONSTANT_LIMIT)
    return TRUE;

  if (gum_block_recorder_find_cache_region (self, address, &index, &offset))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_REGION;
    fixup->form = is_signed
        ? GUM_CACHED_FIXUP_FORM_SIGNED_SLOT
        : GUM_CACHED_FIXUP_FORM_SLOT;
    fixup->arg = index;
    fixup->value = offset;
    return TRUE;
  }

  unit = _gum_stalker_cache_find_unit (store->cache, address);
  if (unit != NULL)
  {
    if (!gum_block_recorder_index_cache_unit (self, unit, &index))
      return FALSE;

    fixup->target = GUM_CACHED_FIXUP_TARGET_IMAGE;
    fixup->form = is_signed
        ? GUM_CACHED_FIXUP_FORM_SIGNED_SLOT
        : GUM_CACHED_FIXUP_FORM_SLOT;
    fixup->arg = index;
    fixup->value = address - unit->base;
    return TRUE;
  }

  return !is_signed &&
      !gum_memory_query_protection (GSIZE_TO_POINTER (address), &prot);
}

static gboolean
_gum_exec_block_find_code_part (GumExecBlock * block,
                                GumAddress address,
                                GumCodePart * part,
                                gsize * offset)
{
  const GumBlockRecorder * recorder = &block->store->recorder;
  const GumAddress code_start = GUM_ADDRESS (block->code_start);
  const GumAddress slow_start = GUM_ADDRESS (block->slow_start);
  const GumAddress pool_start = GUM_ADDRESS (recorder->pool_start);

  if (address >= code_start && address - code_start <= block->code_size)
  {
    *part = GUM_CODE_PART_FAST;
    *offset = address - code_start;
    return TRUE;
  }

  if (address >= slow_start && address - slow_start <= block->slow_size)
  {
    *part = GUM_CODE_PART_SLOW;
    *offset = address - slow_start;
    return TRUE;
  }

  if (address >= pool_start && address - pool_start <= recorder->pool_size)
  {
    *part = GUM_CODE_PART_POOL;
    *offset = address - pool_start;
    return TRUE;
  }

  return FALSE;
}

#endif

static void
gum_exec_ctx_maybe_emit_compile_event (GumExecCtx * ctx,
                                       GumExecBlock * block)
{
  if ((ctx->sink_mask & GUM_COMPILE) != 0)
  {
    GumEvent ev;

    ev.type = GUM_COMPILE;
    ev.compile.start = block->real_start;
    ev.compile.end = block->real_start + block->real_size;

    ctx->sink_process_impl (ctx->sink, &ev, NULL);
  }
}

gboolean
gum_stalker_iterator_next (GumStalkerIterator * self,
                           const cs_insn ** insn)
{
  GumGeneratorContext * gc = self->generator_context;
  GumArm64Relocator * rl = gc->relocator;
  GumInstruction * instruction;
  gboolean is_first_instruction;
  guint n_read;

  if (self->state == GUM_ITERATOR_CLOSED)
    return FALSE;

  instruction = self->generator_context->instruction;
  is_first_instruction = instruction == NULL;

  if (instruction != NULL)
  {
    gboolean skip_implicitly_requested;

    skip_implicitly_requested = rl->outpos != rl->inpos;
    if (skip_implicitly_requested)
    {
      gum_arm64_relocator_skip_one (rl);
    }

    if (gum_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      gum_generator_context_release_user_data_reg (gc, gc->code_writer);
      return FALSE;
    }

    if (!skip_implicitly_requested && gum_arm64_relocator_eob (rl))
    {
      gum_generator_context_release_user_data_reg (gc, gc->code_writer);
      return FALSE;
    }
  }

  instruction = &self->instruction;

  n_read = gum_arm64_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
  {
    gum_generator_context_release_user_data_reg (gc, gc->code_writer);
    return FALSE;
  }

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = instruction->start + instruction->ci->size;

  self->generator_context->instruction = instruction;

  if (gc->user_data_reg != ARM64_REG_INVALID &&
      gum_instruction_touches_reg (gc, gc->user_data_reg))
  {
    gum_generator_context_release_user_data_reg (gc, gc->code_writer);
  }

  if (is_first_instruction &&
     (self->exec_block->store->key.sink_mask & GUM_BLOCK) != 0 &&
     (self->exec_block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    gum_exec_block_write_block_event_code (self->exec_block, gc,
        GUM_CODE_INTERRUPTIBLE);
  }

  if (insn != NULL)
    *insn = instruction->ci;

  return TRUE;
}

static gboolean
gum_stalker_iterator_is_out_of_space (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumSlab * slab = &block->code_slab->slab;
  GumArm64Writer * cw = gc->code_writer;
  gsize capacity, snapshot_size, pool_capacity, pending_literals_size;

  capacity = (guint8 *) _gum_slab_writable (slab, _gum_slab_end (slab)) -
      (guint8 *) gum_arm64_writer_cur (cw);

  snapshot_size = _gum_stalker_snapshot_space_needed_for (block->store->stalker,
      gc->instruction->end - block->real_start);

  pool_capacity = (guint8 *) _gum_slab_end (&block->code_slab->pool->slab) -
      (guint8 *) cw->literal_pool;

  pending_literals_size = gum_measure_pending_literals (cw) +
      gum_measure_pending_literals (gc->slow_writer);

  return capacity < GUM_EXEC_BLOCK_MIN_CAPACITY + snapshot_size ||
      pool_capacity < GUM_EXEC_BLOCK_MIN_CAPACITY + pending_literals_size;
}

static gsize
gum_measure_pending_literals (GumArm64Writer * cw)
{
  if (cw->literal_refs.data == NULL)
    return 0;

  return cw->literal_refs.length * sizeof (guint64);
}

void
gum_stalker_iterator_keep (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumArm64Relocator * rl = gc->relocator;
  const cs_insn * insn = gc->instruction->ci;
  GumVirtualizationRequirements requirements;

  requirements = GUM_REQUIRE_NOTHING;

  switch (insn->id)
  {
    case ARM64_INS_LDAXR:
    case ARM64_INS_LDAXP:
    case ARM64_INS_LDAXRB:
    case ARM64_INS_LDAXRH:
    case ARM64_INS_LDXR:
    case ARM64_INS_LDXP:
    case ARM64_INS_LDXRB:
    case ARM64_INS_LDXRH:
      block->flags |= GUM_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD;
      break;
    case ARM64_INS_STXR:
    case ARM64_INS_STXP:
    case ARM64_INS_STXRB:
    case ARM64_INS_STXRH:
    case ARM64_INS_STLXR:
    case ARM64_INS_STLXP:
    case ARM64_INS_STLXRB:
    case ARM64_INS_STLXRH:
      block->flags |= GUM_EXEC_BLOCK_HAS_EXCLUSIVE_STORE;
      break;
    default:
      break;
  }

  if ((block->store->key.sink_mask & GUM_EXEC) != 0 &&
      (block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    gum_exec_block_write_exec_event_code (block, gc, GUM_CODE_INTERRUPTIBLE);
  }

  switch (insn->id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_BL:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
      gum_generator_context_release_user_data_reg (gc, gc->code_writer);
      requirements = gum_exec_block_virtualize_branch_insn (block, gc);
      break;
    case ARM64_INS_RET:
    case ARM64_INS_RETAA:
    case ARM64_INS_RETAB:
      gum_generator_context_release_user_data_reg (gc, gc->code_writer);
      requirements = gum_exec_block_virtualize_ret_insn (block, gc);
      break;
    case ARM64_INS_SVC:
      requirements = gum_exec_block_virtualize_sysenter_insn (block, gc);
      break;
    case ARM64_INS_SMC:
    case ARM64_INS_HVC:
      g_assert_not_reached ();
      break;
    default:
      requirements = GUM_REQUIRE_RELOCATION;
  }

  gum_exec_block_close_prolog (block, gc, gc->code_writer);

  if ((requirements & GUM_REQUIRE_RELOCATION) != 0)
  {
    gum_arm64_relocator_write_one (rl);
    gum_exec_block_write_scratch_write_through (block, gc);
  }

  self->requirements = requirements;
}

GumCpuReg
gum_stalker_iterator_get_user_data_reg (GumStalkerIterator * self)
{
  GumGeneratorContext * gc = self->generator_context;
  GumArm64Writer * cw = gc->code_writer;
  arm64_reg reg;

  if (gc->user_data_reg != ARM64_REG_INVALID)
    return gc->user_data_reg;

  reg = gum_generator_context_pick_scratch_reg (gc, GUM_USER_DATA_REG_BOTTOM);
  gum_exec_ctx_write_load_current_ctx (self->exec_context, cw, reg);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (GumExecCtx, user_data));
  gc->user_data_reg = reg;

  return reg;
}

void
gum_stalker_iterator_release_user_data_reg (GumStalkerIterator * self)
{
  GumGeneratorContext * gc = self->generator_context;

  gum_generator_context_release_user_data_reg (gc, gc->code_writer);
}

void
gum_stalker_iterator_set_cache_data (GumStalkerIterator * self,
                                     gconstpointer data,
                                     gsize size)
{
#ifdef GUM_HAVE_STALKER_CACHE
  GumBlockRecorder * recorder = &self->exec_block->store->recorder;

  if (!recorder->active)
    return;

  if (size > G_MAXUINT32)
  {
    recorder->cacheable = FALSE;
    return;
  }

  gum_metal_array_ensure_capacity (&recorder->cache_data, size);
  memcpy (recorder->cache_data.data, data, size);
  recorder->cache_data.length = size;
#endif
}

void
gum_stalker_iterator_mark_uncacheable (GumStalkerIterator * self)
{
#ifdef GUM_HAVE_STALKER_CACHE
  self->exec_block->store->recorder.cacheable = FALSE;
#endif
}

static void
gum_generator_context_release_user_data_reg (GumGeneratorContext * gc,
                                             GumArm64Writer * cw)
{
  arm64_reg reg = gc->user_data_reg;

  if (reg == ARM64_REG_INVALID)
    return;

  gum_exec_ctx_write_restore_scratch_reg (gc->ctx, cw, reg);
  gc->user_data_reg = ARM64_REG_INVALID;
}

static void
gum_exec_block_write_scratch_write_through (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  GumArm64Writer * cw = gc->code_writer;
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  arm64_reg written_scratch_regs[GUM_SCRATCH_REG_COUNT];
  guint num_written_scratch_regs = 0;
  arm64_reg base;
  guint i;

  cs_regs_access (gc->relocator->capstone, gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_written; i++)
  {
    arm64_reg reg = gum_to_x_register (regs_written[i]);

    if (reg >= GUM_SCRATCH_REG_BOTTOM && reg <= GUM_SCRATCH_REG_TOP)
      written_scratch_regs[num_written_scratch_regs++] = reg;
  }

  if (num_written_scratch_regs == 0)
    return;

  base = gum_generator_context_pick_scratch_reg (gc, GUM_SCRATCH_REG_BOTTOM);
  gum_exec_ctx_write_load_current_ctx (gc->ctx, cw, base);
  for (i = 0; i != num_written_scratch_regs; i++)
  {
    arm64_reg reg = written_scratch_regs[i];

    gum_arm64_writer_put_str_reg_reg_offset (cw, reg, base,
        gum_scratch_shadow_offset (reg));
  }
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, base, base,
      gum_scratch_shadow_offset (base));
}

static arm64_reg
gum_generator_context_pick_scratch_reg (GumGeneratorContext * gc,
                                        arm64_reg lowest)
{
  arm64_reg candidate;

  for (candidate = GUM_SCRATCH_REG_TOP;
      candidate >= lowest;
      candidate--)
  {
    if (candidate != gc->user_data_reg &&
        !gum_instruction_touches_reg (gc, candidate))
    {
      return candidate;
    }
  }

  g_assert_not_reached ();
}

static gboolean
gum_instruction_touches_reg (GumGeneratorContext * gc,
                             arm64_reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  cs_regs_access (gc->relocator->capstone, gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (gum_to_x_register (regs_read[i]) == reg)
      return TRUE;
  }

  for (i = 0; i != num_regs_written; i++)
  {
    if (gum_to_x_register (regs_written[i]) == reg)
      return TRUE;
  }

  return FALSE;
}

static arm64_reg
gum_to_x_register (arm64_reg reg)
{
  if (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W28)
    return ARM64_REG_X0 + (reg - ARM64_REG_W0);

  return reg;
}

static gsize
gum_scratch_shadow_offset (arm64_reg reg)
{
  return G_STRUCT_OFFSET (GumExecCtx, scratch_shadow) +
      (reg - GUM_SCRATCH_REG_BOTTOM) * sizeof (guint64);
}

static void
gum_exec_ctx_write_restore_scratch_reg (GumExecCtx * ctx,
                                        GumArm64Writer * cw,
                                        arm64_reg reg)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, reg);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      gum_scratch_shadow_offset (reg));
}

static void
gum_exec_ctx_write_load_current_ctx (GumExecCtx * ctx,
                                     GumArm64Writer * cw,
                                     arm64_reg reg)
{
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  GumCodeStore * store = ctx->store;

  if (_gum_code_store_is_thread_agnostic (store))
  {
    gum_write_load_ctx_from_slot (&store->ctx_slot->layout, cw, reg);
    return;
  }
#endif

  gum_arm64_writer_put_ldr_reg_address (cw, reg, GUM_ADDRESS (ctx));
}

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

static void
gum_write_load_ctx_from_slot (const GumExecCtxSlotLayout * layout,
                              GumArm64Writer * cw,
                              arm64_reg reg)
{
#if defined (HAVE_WINDOWS)
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, ARM64_REG_X18,
      layout->value_offset);
#elif defined (HAVE_DARWIN)
  gum_arm64_writer_put_mrs (cw, reg, GUM_ARM64_SYSREG_TPIDRRO_EL0);
  gum_arm64_writer_put_and_reg_reg_imm (cw, reg, reg, (guint64) -8);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      layout->value_offset);
#elif defined (HAVE_GLIBC)
  gum_arm64_writer_put_mrs (cw, reg, GUM_ARM64_SYSREG_TPIDR_EL0);
  gum_arm64_writer_put_sub_reg_reg_imm (cw, reg, reg, layout->base_offset);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      layout->value_offset);
#elif defined (HAVE_ANDROID)
  gum_arm64_writer_put_mrs (cw, reg, GUM_ARM64_SYSREG_TPIDR_EL0);
  gum_arm64_writer_put_ldur_reg_reg_offset (cw, reg, reg,
      GUM_BIONIC_TLS_SLOT_OFFSET);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      layout->value_offset);
#endif
  gum_arm64_writer_put_eor_reg_reg_imm (cw, reg, reg, layout->cookie);
}

#endif

gboolean
_gum_stalker_generated_code_is_thread_agnostic (void)
{
  return _gum_stalker_exec_ctx_slot.has_layout;
}

GumMemoryAccess
gum_stalker_iterator_get_memory_access (GumStalkerIterator * self)
{
  return ((self->exec_block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
      ? GUM_MEMORY_ACCESS_EXCLUSIVE
      : GUM_MEMORY_ACCESS_OPEN;
}

static void
gum_exec_ctx_emit_call_event (GumExecCtx * ctx,
                              gpointer location,
                              gpointer target,
                              GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumCallEvent * call = &ev.call;

  ev.type = GUM_CALL;

  call->location = location;
  call->target = target;
  call->depth = ctx->depth;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
gum_exec_ctx_emit_ret_event (GumExecCtx * ctx,
                             gpointer location,
                             gpointer target,
                             GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumRetEvent * ret = &ev.ret;

  ev.type = GUM_RET;

  ret->location = location;
  ret->target = target;
  ret->depth = ctx->depth;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
gum_exec_ctx_emit_exec_event (GumExecCtx * ctx,
                              gpointer location,
                              GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumExecEvent * exec = &ev.exec;

  ev.type = GUM_EXEC;

  exec->location = location;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
gum_exec_ctx_emit_block_event (GumExecCtx * ctx,
                               const GumExecBlock * block,
                               GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumBlockEvent * bev = &ev.block;

  ev.type = GUM_BLOCK;

  bev->start = block->real_start;
  bev->end = block->real_start + block->real_size;

  cpu_context->pc = GPOINTER_TO_SIZE (block->real_start);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

void
gum_stalker_iterator_put_callout (GumStalkerIterator * self,
                                  GumStalkerCallout callout,
                                  gpointer data,
                                  GDestroyNotify data_destroy)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumArm64Writer * cw = gc->code_writer;
  GumCalloutEntry * entry;
  GumAddress entry_address;

  entry = gum_reserve_literal_pool_data (cw, sizeof (GumCalloutEntry),
      &entry_address);
  entry->callout = callout;
  entry->uses_user_data = data != NULL &&
      data == block->store->key.user_data &&
      data_destroy == NULL;
  entry->data = entry->uses_user_data ? NULL : data;
  entry->data_destroy = data_destroy;
  entry->pc = gc->instruction->start;
  entry->next = block->last_callout;
#ifdef GUM_HAVE_STALKER_CACHE
  _gum_block_recorder_note_callout (&block->store->recorder, entry_address,
      entry);
#endif

  block->last_callout = entry;

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X1);
  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_stalker_invoke_callout), 3,
      GUM_ARG_ADDRESS, entry_address,
      GUM_ARG_REGISTER, ARM64_REG_X1,
      GUM_ARG_REGISTER, ARM64_REG_X20);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
gum_write_load_ctx_from_prolog_frame (GumArm64Writer * cw,
                                      arm64_reg reg)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, ARM64_REG_X20,
      sizeof (GumCpuContext) + PROLOG_SAVED_CTX_OFFSET);
}

static void
gum_stalker_invoke_callout (GumCalloutEntry * entry,
                            GumExecCtx * ctx,
                            GumCpuContext * cpu_context)
{
  cpu_context->pc = GPOINTER_TO_SIZE (entry->pc);

  ctx->pending_calls++;
  entry->callout (cpu_context,
      entry->uses_user_data ? ctx->user_data : entry->data);
  ctx->pending_calls--;
}

void
gum_stalker_iterator_put_chaining_jump (GumStalkerIterator * self,
                                        gconstpointer target)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumBranchTarget branch_target = { 0, };

  gum_generator_context_release_user_data_reg (gc, gc->code_writer);

  gum_arm64_relocator_skip_one (gc->relocator);

  branch_target.origin_ip = gc->instruction->end;
  branch_target.absolute_address = gum_strip_code_pointer ((gpointer) target);
  branch_target.reg = ARM64_REG_INVALID;

  gum_exec_block_write_jmp_transfer_code (block, &branch_target,
      GUM_ENTRYGATE (jmp_imm), gc);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);

  self->state = GUM_ITERATOR_CLOSED;
}

void
gum_stalker_iterator_put_chaining_return (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;

  if ((block->store->key.sink_mask & GUM_RET) != 0)
    gum_exec_block_write_ret_event_code (block, gc, GUM_CODE_INTERRUPTIBLE);

  gum_exec_block_write_chaining_return_code (block, gc, ARM64_REG_X30);
}

csh
gum_stalker_iterator_get_capstone (GumStalkerIterator * self)
{
  return self->exec_block->store->writers.relocator.capstone;
}

/*
 * Note that as well as providing a GumArm64Writer to the functions for writing
 * a prolog or epilog, we must also provide a parameter indicating whether it is
 * being written to the code (fast) or slow slabs. This is necessary since we
 * have a separate copy of these inline helpers in each slab to mitigate the
 * issue of AArch64 not being able to make immediate branches larger than a
 * 28-bit signed offset. Note that we cannot provide the GeneratorContext here
 * since not all places where such a prolog or epilog is written is provided
 * with one.
 */
static gsize
gum_scratch_spill_offset (arm64_reg reg)
{
  return G_STRUCT_OFFSET (GumExecCtx, scratch_spill) +
      (reg - ARM64_REG_X0) * sizeof (guint64);
}

static void
gum_exec_ctx_write_spill_pair (GumExecCtx * ctx,
                               GumArm64Writer * cw,
                               arm64_reg reg_a,
                               arm64_reg reg_b)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (cw, reg_a, ARM64_REG_X21,
      gum_scratch_spill_offset (reg_a));
  gum_arm64_writer_put_str_reg_reg_offset (cw, reg_b, ARM64_REG_X21,
      gum_scratch_spill_offset (reg_b));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

static void
gum_exec_ctx_write_restore_pair (GumExecCtx * ctx,
                                 GumArm64Writer * cw,
                                 arm64_reg reg_a,
                                 arm64_reg reg_b)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg_a, ARM64_REG_X21,
      gum_scratch_spill_offset (reg_a));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg_b, ARM64_REG_X21,
      gum_scratch_spill_offset (reg_b));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

static void
gum_exec_ctx_write_block_prefix (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  const GumAddress ctx_loaded = cw->pc + GUM_LOAD_CURRENT_CTX_SIZE;

  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);
  while (cw->pc != ctx_loaded)
    gum_arm64_writer_put_nop (cw);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X16,
      gum_scratch_spill_offset (ARM64_REG_X16));
}

static void
gum_exec_block_write_patch_point (GumArm64Writer * cw)
{
  gum_arm64_writer_put_nop (cw);
}

static void
gum_exec_ctx_write_thunk_prolog (GumExecCtx * ctx,
                                 gboolean switch_stack,
                                 GumArm64Writer * cw)
{
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X21, GUM_ADDRESS (ctx));
  gum_write_prolog_with_helper (ctx->thunk_prolog, switch_stack, cw);
}

static void
gum_exec_ctx_write_thunk_epilog (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  gum_write_epilog_with_helper (ctx->thunk_epilog, cw);
}

static void
gum_exec_ctx_write_thunk_jmp_to_block (GumExecCtx * ctx,
                                       GumArm64Writer * cw,
                                       gpointer block_start)
{
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X21, GUM_ADDRESS (ctx));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));

  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (block_start));
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_exec_ctx_write_prolog (GumExecCtx * ctx,
                           GumPrologType type,
                           GumArm64Writer * cw)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  gum_code_store_write_prolog_with_loaded_ctx (ctx->store, type, cw);
}

static void
gum_code_store_write_helpers (GumCodeStore * store,
                              GumExecCtx * ctx)
{
  GumCodeSlab * code_slab = store->code_slab;
  GumSlab * slab = &code_slab->slab;
  guint i;

  for (i = 0; i != GUM_STALKER_N_HELPERS; i++)
  {
    gpointer start = _gum_slab_cursor (slab);
    gsize size;

    _gum_stalker_thaw (store->stalker, start, _gum_slab_available (slab));
    store->helpers[i] = start;

    size = _gum_exec_ctx_put_helper (ctx, i, code_slab, start);

    _gum_stalker_freeze (store->stalker, start, size);
    _gum_slab_reserve (slab, size);
  }

  for (i = 0; i != GUM_STALKER_N_INVALIDATORS; i++)
  {
    gpointer invalidator = store->helpers[GUM_STALKER_FIRST_INVALIDATOR + i];

    code_slab->invalidators[i] = invalidator;
    store->slow_slab->invalidators[i] = invalidator;
  }
}

static gsize
_gum_exec_ctx_put_helper (GumExecCtx * ctx,
                          guint helper,
                          GumCodeSlab * code_slab,
                          gpointer code)
{
  static const GumExecHelperWriteFunc writers[GUM_STALKER_N_HELPERS] = {
    gum_write_minimal_prolog_helper,
    gum_write_minimal_epilog_helper,
    gum_write_full_prolog_helper,
    gum_write_full_epilog_helper,
    gum_exec_ctx_write_invalidator,
  };
  GumArm64Writer * cw = &ctx->store->writers.code_writer;

  gum_reset_code_writer (cw, code, code_slab->slab.writable_delta,
      code_slab->pool);

  writers[helper] (ctx, cw);

  gum_arm64_writer_flush (cw);
  gum_sync_literal_pool (cw, code_slab->pool);

  return gum_arm64_writer_offset (cw);
}

static void
gum_write_minimal_prolog_helper (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  gum_write_prolog_helper (GUM_PROLOG_MINIMAL, cw);
}

static void
gum_write_minimal_epilog_helper (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  gum_write_epilog_helper (GUM_PROLOG_MINIMAL, cw);
}

static void
gum_write_full_prolog_helper (GumExecCtx * ctx,
                              GumArm64Writer * cw)
{
  gum_write_prolog_helper (GUM_PROLOG_FULL, cw);
}

static void
gum_write_full_epilog_helper (GumExecCtx * ctx,
                              GumArm64Writer * cw)
{
  gum_write_epilog_helper (GUM_PROLOG_FULL, cw);
}

static void
gum_write_prolog_helper (GumPrologType type,
                         GumArm64Writer * cw)
{
  gint i;

  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X19, ARM64_REG_SP,
      sizeof (GumCpuContext));

#ifndef G_OS_NONE
  for (i = 0; i != 32; i += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i,
        ARM64_REG_X19,
        G_STRUCT_OFFSET (GumCpuContext, v) + i * sizeof (GumArm64VectorReg),
        GUM_INDEX_SIGNED_OFFSET);
  }
#endif

  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_FP, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, fp));

  for (i = 0; i != 18; i += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
        ARM64_REG_X0 + i, ARM64_REG_X0 + i + 1,
        ARM64_REG_X19, G_STRUCT_OFFSET (GumCpuContext, x[i]),
        GUM_INDEX_SIGNED_OFFSET);
  }

  if (type == GUM_PROLOG_FULL)
  {
    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
          i, i + 1,
          ARM64_REG_X19, G_STRUCT_OFFSET (GumCpuContext, x[i - ARM64_REG_X0]),
          GUM_INDEX_SIGNED_OFFSET);
    }
  }

  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X18, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, x[18]));

  gum_arm64_writer_put_mov_reg_nzcv (cw, ARM64_REG_X0);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, nzcv));

  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_XZR, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, pc));

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      PROLOG_SAVED_SP_OFFSET);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, sp));

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      PROLOG_SAVED_LR_OFFSET);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, lr));

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      PROLOG_SAVED_X19_OFFSET);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, x[19]));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      PROLOG_SAVED_X20_OFFSET);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, x[20]));

  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X20, ARM64_REG_X19);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X19);

  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_LR);
}

static void
gum_write_epilog_helper (GumPrologType type,
                         GumArm64Writer * cw)
{
  gint i;

  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_LR);

#ifndef G_OS_NONE
  for (i = 0; i != 32; i += 2)
  {
    gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i,
        ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, v) + i * sizeof (GumArm64VectorReg),
        GUM_INDEX_SIGNED_OFFSET);
  }
#endif

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_FP, ARM64_REG_X20,
      G_STRUCT_OFFSET (GumCpuContext, fp));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_LR, ARM64_REG_X20,
      G_STRUCT_OFFSET (GumCpuContext, lr));

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X1, ARM64_REG_X20,
      G_STRUCT_OFFSET (GumCpuContext, nzcv));
  gum_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X1);

  for (i = 0; i != 18; i += 2)
  {
    gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
        ARM64_REG_X0 + i, ARM64_REG_X0 + i + 1,
        ARM64_REG_X20, G_STRUCT_OFFSET (GumCpuContext, x[i]),
        GUM_INDEX_SIGNED_OFFSET);
  }

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X18, ARM64_REG_X20,
      G_STRUCT_OFFSET (GumCpuContext, x[18]));

  if (type == GUM_PROLOG_FULL)
  {
    gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X21);
    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
          ARM64_REG_X22, ARM64_REG_X23,
          ARM64_REG_X20, G_STRUCT_OFFSET (GumCpuContext, x[i - ARM64_REG_X0]),
          GUM_INDEX_SIGNED_OFFSET);
      gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
          ARM64_REG_X22, ARM64_REG_X23,
          ARM64_REG_X21, gum_scratch_shadow_offset (i),
          GUM_INDEX_SIGNED_OFFSET);
    }

    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
          i, i + 1,
          ARM64_REG_X20, G_STRUCT_OFFSET (GumCpuContext, x[i - ARM64_REG_X0]),
          GUM_INDEX_SIGNED_OFFSET);
    }
  }

  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_X20,
      sizeof (GumCpuContext));

  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X19);
}

static void
gum_exec_ctx_write_invalidator (GumExecCtx * ctx,
                                GumArm64Writer * cw)
{
  gum_write_far_entry (cw);

  gum_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, ARM64_REG_X22);
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X22);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X22,
      gum_scratch_shadow_offset (ARM64_REG_X22));

  gum_exec_ctx_write_prolog (ctx, GUM_PROLOG_MINIMAL, cw);

  gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  gum_arm64_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block), 2,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_REGISTER, ARM64_REG_X17);

  gum_code_store_write_epilog_loading_resume_at (ctx->store,
      GUM_PROLOG_MINIMAL, FALSE, cw);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_write_far_entry (GumArm64Writer * cw)
{
  gconstpointer gate = cw->code + 1;

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X22,
      G_STRUCT_OFFSET (GumExecBlock, far_target));
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X21, gate);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X21);
  gum_arm64_writer_put_label (cw, gate);
}

static gboolean
_gum_code_store_link (GumCodeStore * store,
                      GumExecCtx * ctx,
                      GumExecBlock * from,
                      gsize code_offset,
                      gpointer target)
{
  guint8 * link_site = from->code_start + code_offset;
  const GumAddress body = GUM_ADDRESS (target) + GUM_STALKER_BODY_OFFSET;
  gboolean linked;
  gpointer destination;
#ifdef GUM_HAVE_STALKER_CACHE
  GumStoreImage * image;
  guint index;
#endif

  gum_spinlock_acquire (&store->code_lock);

#ifdef GUM_HAVE_STALKER_CACHE
  image = _gum_code_store_find_image_block (store, from->real_start, &index);
  if (image != NULL && !image->writable_code &&
      _gum_store_image_get_block (image, index) == from)
  {
    linked = _gum_store_image_link_late (image, index, code_offset, target,
        store);
    _gum_code_store_unlock (store);

    return linked;
  }
#endif

  if (_gum_stalker_can_jump (GUM_ADDRESS (link_site), body))
  {
    destination = GSIZE_TO_POINTER (body);
  }
  else
  {
    destination = gum_code_store_write_far_link_stub (store, ctx, link_site,
        target);
  }

  linked = destination != NULL;
  if (linked)
  {
    gum_code_store_patch_field (store, &from->code_slab->slab, link_site,
        _gum_stalker_encode_jump (GUM_ADDRESS (link_site),
          GUM_ADDRESS (destination)));
  }

  _gum_code_store_unlock (store);

  return linked;
}

#ifdef GUM_HAVE_STALKER_CACHE

static gboolean
_gum_store_image_link_late (GumStoreImage * self,
                            guint source,
                            gsize code_offset,
                            gpointer target,
                            GumCodeStore * store)
{
  const guint32 field = self->blocks[source].code_offset + code_offset;
  guint i;
  GumStoreImageSpan * span;
  gpointer * cell;

  for (i = gum_store_image_find_first_late_link (self, source);
      i != self->n_late_links && self->late_links[i].source == source;
      i++)
  {
    if (self->late_links[i].field == field)
      break;
  }
  if (i == self->n_late_links || self->late_links[i].field != field)
    return FALSE;

  span = gum_store_image_find_span (self, self->late_links[i].cell);
  cell = (gpointer *) (span->origin + self->late_links[i].cell);

  if (span->code_slab.slab.is_mapped)
  {
    g_atomic_pointer_set (cell, target);
    return TRUE;
  }

  _gum_stalker_thaw (store->stalker, cell, sizeof (gpointer));
  g_atomic_pointer_set (
      (gpointer *) _gum_slab_writable (&span->code_slab.slab, cell), target);
  _gum_stalker_freeze (store->stalker, cell, sizeof (gpointer));

  return TRUE;
}

#endif

static gpointer
gum_code_store_write_far_link_stub (GumCodeStore * store,
                                    GumExecCtx * ctx,
                                    gconstpointer link_site,
                                    gpointer target)
{
  GumStalker * stalker = store->stalker;
  GumSlab * slab;

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
  {
    gpointer stub = _gum_slab_cursor (slab);
    GumCodeSlab * code_slab = (GumCodeSlab *) slab;
    gsize size;

    if (_gum_slab_available (slab) < GUM_STALKER_FAR_LINK_STUB_MAX_SIZE ||
        _gum_slab_available (&code_slab->pool->slab) <
          GUM_STALKER_FAR_LINK_STUB_MAX_SIZE ||
        !_gum_stalker_can_jump (GUM_ADDRESS (link_site), GUM_ADDRESS (stub)))
    {
      continue;
    }

    _gum_stalker_thaw (stalker, stub, GUM_STALKER_FAR_LINK_STUB_MAX_SIZE);
    size = _gum_exec_ctx_put_far_link_stub (ctx, code_slab, stub, target);
    _gum_stalker_freeze (stalker, stub, size);

    _gum_slab_reserve (slab, size);

    return stub;
  }

  return NULL;
}

static gsize
_gum_exec_ctx_put_far_link_stub (GumExecCtx * ctx,
                                 GumCodeSlab * code_slab,
                                 gpointer code,
                                 gpointer target)
{
  GumArm64Writer * cw = &ctx->store->writers.code_writer;

  gum_reset_code_writer (cw, code, code_slab->slab.writable_delta,
      code_slab->pool);
  gum_exec_ctx_write_jmp_to_block_start (ctx, target);
  gum_arm64_writer_flush (cw);
  gum_sync_literal_pool (cw, code_slab->pool);

  return gum_arm64_writer_offset (cw);
}

static void
gum_exec_ctx_write_jmp_to_block_start (GumExecCtx * ctx,
                                       gpointer block_start)
{
  GumArm64Writer * cw = &ctx->store->writers.code_writer;
  const GumAddress address = GUM_ADDRESS (block_start);
  const GumAddress body_address = address + GUM_RESTORATION_PROLOG_SIZE;

  if (gum_arm64_writer_can_branch_directly_between (cw, cw->pc, body_address))
  {
    gum_arm64_writer_put_b_imm (cw, body_address);
  }
  else
  {
    gum_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17, address);
    gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
  }
}

static gboolean
_gum_code_store_publish_ic_entry (GumCodeStore * store,
                                  GumIcEntry ** table,
                                  GumIcEntry * entry)
{
  gboolean published;

  gum_spinlock_acquire (&store->code_lock);

  published =
      !gum_code_store_ic_table_contains (store, table, entry->real_start);
  if (published)
    gum_code_store_insert_ic_entry (store, table, entry);

  _gum_code_store_unlock (store);

  return published;
}

static gboolean
_gum_code_store_publish_new_ic_entry (GumCodeStore * store,
                                      GumIcEntry ** table,
                                      gpointer real_start,
                                      gpointer code_start)
{
  GumIcEntry * entry = NULL;
  gboolean table_has_room;

  gum_spinlock_acquire (&store->code_lock);

  table_has_room = table[store->stalker->ic_entries - 1] == NULL;
  if (table_has_room &&
      !gum_code_store_ic_table_contains (store, table, real_start))
  {
    entry = gum_slab_try_reserve (&store->data_slab->slab,
        sizeof (GumIcEntry));
    if (entry != NULL)
    {
      entry->real_start = real_start;
      entry->code_start = code_start;
      gum_code_store_insert_ic_entry (store, table, entry);
    }
  }

  _gum_code_store_unlock (store);

  return entry != NULL;
}

static gboolean
gum_exec_ctx_publish_excluded_call_target (GumExecCtx * ctx,
                                           gpointer target)
{
  GumIcEntry * entry;

  if (!gum_exec_ctx_uses_branch_targets (ctx))
    return FALSE;

  entry = _gum_code_store_obtain_excluded_call_target (ctx->store, target);
  if (entry == NULL)
    return FALSE;

  return _gum_code_store_publish_branch_target (ctx->store, ctx->call_targets,
      entry);
}

static GumCodeStore *
gum_code_store_new (GumStalker * stalker,
                    GumCodeStoreKey * key,
                    GumExecCtx * owner)
{
  GumCodeStore * store;
  GumStoreRange * range;
  guint8 * base;
  GumDataSlab * pool_slab;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;

  range = _gum_store_range_new (stalker, (owner == NULL)
      ? stalker->shared_code_range_size
      : stalker->private_code_range_size);
  base = _gum_store_range_take_code (range, stalker->store_size);

  store = (GumCodeStore *) base;

  store->stalker = g_object_ref (stalker);
  store->key = *key;
  store->owner = owner;
  store->ref_count = 1;
  store->ctx_slot = &_gum_stalker_exec_ctx_slot;

  _gum_code_store_writers_init (&store->writers);

  store->transform_block_impl =
      GUM_STALKER_TRANSFORMER_GET_IFACE (key->transformer)->transform_block;
  store->branch_target_index_bits = (owner == NULL)
      ? GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS
      : GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS;
  store->range = range;
#ifdef GUM_HAVE_STALKER_CACHE
  gum_code_store_setup_cache (store);
#endif

  gum_spinlock_init (&store->code_lock);

  pool_slab = (GumDataSlab *) (base + stalker->pool_slab_offset);
  gum_data_slab_init (pool_slab, stalker->pool_slab_size_initial);

  code_slab = (GumCodeSlab *) (base + stalker->code_slab_offset);
  gum_code_slab_init (code_slab, stalker->code_slab_size_initial,
      range->writable_delta, pool_slab, stalker);
  gum_code_store_add_code_slab (store, code_slab);

  slow_slab = (GumSlowSlab *) (base + stalker->slow_slab_offset);
  gum_slow_slab_init (slow_slab, stalker->slow_slab_size_initial,
      range->writable_delta, pool_slab, stalker);
  gum_code_store_add_slow_slab (store, slow_slab);

  gum_code_store_add_data_slab (store,
      gum_data_slab_new (store, stalker->data_slab_size_initial));

  store->scratch_slab = (GumCodeSlab *) (base + stalker->scratch_slab_offset);
  _gum_code_slab_init_scratch (store->scratch_slab, stalker->scratch_slab_size);

  gum_address_map_init (&store->mappings, store);
  store->branch_targets = gum_memory_allocate (NULL,
      _gum_code_store_compute_branch_targets_size (
        store->branch_target_index_bits),
      stalker->page_size, GUM_PAGE_RW);
  gum_address_map_init (&store->excluded_call_targets, store);

  gum_metal_array_init (&store->pending_activations,
      sizeof (GumPendingActivation));

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  gum_address_map_init (&store->excluded_calls, store);
#endif

  return store;
}

static void
gum_code_store_dispose (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  GumSlab * slab;
  GumExecBlock * block;

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
  {
    _gum_stalker_thaw (stalker, gum_slab_start (slab), slab->offset);
  }

  for (slab = &store->slow_slab->slab; slab != NULL; slab = slab->next)
  {
    _gum_stalker_thaw (stalker, gum_slab_start (slab), slab->offset);
  }

  for (block = store->block_list; block != NULL; block = block->next)
  {
    _gum_exec_block_clear (block);
  }

#ifdef GUM_HAVE_STALKER_CACHE
  gum_code_store_clear_image_blocks (store);
#endif
}

static void
gum_code_store_free (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  GumStoreRange * range;

#ifdef GUM_HAVE_STALKER_CACHE
  gum_code_store_teardown_cache (store);
#endif

  gum_code_store_key_clear (&store->key);

  gum_metal_array_free (&store->pending_activations);

  _gum_code_store_writers_clear (&store->writers);

  gum_memory_free (store->branch_targets,
      _gum_code_store_compute_branch_targets_size (
        store->branch_target_index_bits));

  range = store->range;
  while (range != NULL)
  {
    GumStoreRange * next = range->next;
    gum_store_range_free (range);
    range = next;
  }

  g_object_unref (stalker);
}

static void
_gum_code_store_writers_init (GumCodeStoreWriters * self)
{
  gum_arm64_writer_init (&self->code_writer, NULL);
  self->code_writer.call_addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;
  gum_arm64_writer_init (&self->slow_writer, NULL);
  self->slow_writer.call_addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;
  gum_arm64_relocator_init (&self->relocator, NULL, &self->code_writer);
}

static void
_gum_code_store_writers_clear (GumCodeStoreWriters * self)
{
  gum_arm64_relocator_clear (&self->relocator);
  gum_arm64_writer_clear (&self->slow_writer);
  gum_arm64_writer_clear (&self->code_writer);
}

static gboolean
_gum_code_store_is_shareable (GumCodeStore * store)
{
  return store->owner == NULL;
}

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

static gboolean
_gum_code_store_is_thread_agnostic (GumCodeStore * store)
{
#ifdef GUM_HAVE_STALKER_CACHE
  if (store->cache != NULL)
    return TRUE;
#endif

  return _gum_code_store_is_shareable (store);
}

#endif

static void
_gum_code_store_unlock (GumCodeStore * store)
{
  gum_spinlock_release (&store->code_lock);

  if (g_atomic_int_get (&store->summon_requested))
    gum_code_store_try_summon (store);
}

static void
_gum_code_store_request_summon (GumCodeStore * store)
{
  g_atomic_int_set (&store->summon_requested, TRUE);

  gum_code_store_try_summon (store);
}

static void
gum_code_store_try_summon (GumCodeStore * store)
{
  if (!gum_spinlock_try_acquire (&store->code_lock))
    return;

  if (g_atomic_int_compare_and_exchange (&store->summon_requested, TRUE,
        FALSE))
  {
    gum_code_store_summon_blocks (store);
  }

  gum_spinlock_release (&store->code_lock);
}

static void
gum_code_store_summon_blocks (GumCodeStore * store)
{
  GumExecCtx * owner = store->owner;

  if (owner != NULL &&
      owner->thread_id != gum_process_get_current_thread_id ())
  {
    gum_process_modify_thread (owner->thread_id,
        gum_code_store_summon_blocks_on_thread, store,
        GUM_MODIFY_THREAD_FLAGS_NONE);
  }
  else
  {
    gum_code_store_patch_summons (store);
  }
}

static void
gum_code_store_summon_blocks_on_thread (GumThreadId thread_id,
                                        GumCpuContext * cpu_context,
                                        gpointer user_data)
{
  GumCodeStore * store = user_data;

  gum_code_store_patch_summons (store);
}

static void
gum_code_store_patch_summons (GumCodeStore * store)
{
  GumExecBlock * block;
  GumSlab * slab;

#ifdef GUM_HAVE_STALKER_CACHE
  gum_code_store_summon_image_blocks (store);
#endif

  for (block = store->block_list; block != NULL; block = block->next)
  {
    _gum_exec_block_route_entry (block, _gum_exec_block_get_trampoline (block),
        GUM_FIELD_WRITE_THAW, NULL);
  }

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
    _gum_stalker_freeze (store->stalker, gum_slab_start (slab), slab->offset);
}

#ifdef GUM_HAVE_STALKER_CACHE

static void
gum_code_store_setup_cache (GumCodeStore * store)
{
  GumCodeStoreKey * key = &store->key;
  GumBlockRecorder * recorder = &store->recorder;
  GumStalker * stalker = store->stalker;
  const GumStalkerCacheUnit * libgum;
  GumCacheRecipe recipe;
  GByteArray * recipe_bytes;

  store->cache = NULL;
  recorder->store = store;
  recorder->active = FALSE;

  if (key->cache == NULL || key->cache_key == NULL)
    return;

  libgum = _gum_stalker_cache_get_own_unit (key->cache);

  memset (&recipe, 0, sizeof (recipe));
  recipe.format_version = GUM_CACHED_BLOCK_FORMAT_VERSION;
  recipe.cpu_type = GUM_STALKER_CPU_TYPE;
  recipe.code_version = GUM_STALKER_CODE_VERSION;
  memcpy (recipe.libgum_id, libgum->id, sizeof (recipe.libgum_id));
  recipe.sink_mask = key->sink_mask & ~GUM_COMPILE;
  recipe.user_data_use = key->user_data_use;
  recipe.ic_entries = stalker->ic_entries;
  recipe.branch_target_index_bits = store->branch_target_index_bits;
  recipe.trust_class = key->trust_class;
  recipe.code_features = _gum_stalker_query_code_features (stalker);
  recipe.exec_ctx_slot_layout = store->ctx_slot->layout;
  recipe.recompile_impl_offset =
      gum_strip_code_address (_gum_stalker_get_recompile_impl ()) -
      libgum->base;
  recipe.image_span_size =
      MIN (stalker->cache_image_span_size, store->range->code_size);
  recipe.image_data_group_size =
      (recipe.image_span_size / 2) - stalker->range_header_size;

  recipe_bytes = g_byte_array_new ();
  g_byte_array_append (recipe_bytes, (const guint8 *) &recipe,
      sizeof (recipe));
  g_byte_array_append (recipe_bytes, (const guint8 *) key->cache_key,
      strlen (key->cache_key));

  store->cache = key->cache;
  store->cache_recipe = _gum_stalker_cache_obtain_recipe (key->cache,
      recipe_bytes->data, recipe_bytes->len,
      _gum_cache_image_builder_build_image);
  store->images = gum_metal_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) _gum_store_image_free);

  g_byte_array_unref (recipe_bytes);

  _gum_code_store_writers_init_logs (&store->writers);
  gum_metal_array_init (&recorder->references, sizeof (GumCodeReference));
  gum_metal_array_init (&recorder->ic_tables, sizeof (GumIcEntry **));
  gum_metal_array_init (&recorder->excluded_calls,
      sizeof (GumCachedExcludedCall));
  gum_metal_array_init (&recorder->links, sizeof (GumCachedLink));
  gum_metal_array_init (&recorder->cache_data, sizeof (guint8));
  gum_metal_array_init (&recorder->fixups, sizeof (GumCachedFixup));
  gum_metal_array_init (&recorder->units, sizeof (GumStalkerCacheUnit *));
  gum_metal_array_init (&recorder->regions, sizeof (guint));
  gum_metal_array_init (&recorder->record, sizeof (guint8));
}

static void
gum_code_store_teardown_cache (GumCodeStore * store)
{
  GumBlockRecorder * recorder = &store->recorder;

  if (store->cache == NULL)
    return;

  gum_metal_array_free (&recorder->record);
  gum_metal_array_free (&recorder->regions);
  gum_metal_array_free (&recorder->units);
  gum_metal_array_free (&recorder->fixups);
  gum_metal_array_free (&recorder->cache_data);
  gum_metal_array_free (&recorder->links);
  gum_metal_array_free (&recorder->excluded_calls);
  gum_metal_array_free (&recorder->ic_tables);
  gum_metal_array_free (&recorder->references);
  _gum_code_store_writers_clear_logs (&store->writers);

  gum_metal_hash_table_unref (store->images);

  _gum_stalker_cache_flush (store->cache);
  store->cache = NULL;
}

static GumCpuFeatures
_gum_stalker_query_code_features (GumStalker * self)
{
  return self->cpu_features & GUM_CPU_PTRAUTH;
}

static GumAddress
_gum_stalker_get_recompile_impl (void)
{
  return GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block);
}

static void
_gum_code_store_writers_init_logs (GumCodeStoreWriters * self)
{
  gum_metal_array_init (&self->code_references, sizeof (GumArm64Reference));
  gum_metal_array_init (&self->slow_references, sizeof (GumArm64Reference));
}

static void
_gum_code_store_writers_clear_logs (GumCodeStoreWriters * self)
{
  gum_metal_array_free (&self->slow_references);
  gum_metal_array_free (&self->code_references);
}

static GumStoreImage *
gum_code_store_obtain_image (GumCodeStore * store,
                             GumExecCtx * ctx,
                             const GumStalkerCacheUnit * unit,
                             gconstpointer requested_address)
{
  GumStoreImage * image;

  image = gum_metal_hash_table_lookup (store->images, unit);
  if (image == NULL)
  {
    image = gum_internal_calloc (1, sizeof (GumStoreImage));
    image->unit = unit;
    gum_metal_hash_table_insert (store->images, (gpointer) unit, image);

    _gum_store_image_load (image, store, ctx, requested_address);
  }

  return (image->spans != NULL) ? image : NULL;
}

static void
_gum_store_image_load (GumStoreImage * self,
                       GumCodeStore * store,
                       GumExecCtx * ctx,
                       gconstpointer requested_address)
{
  GumStalker * stalker = store->stalker;
  const GumCacheImageHeader * header;
  gboolean intact;
  const GumCacheImageDataGroup * group_entries;
  const GumCacheImageSpan * span_entries;
  guint i;

  if (!_gum_stalker_cache_map_image (store->cache, store->cache_recipe,
      self->unit, &self->file))
  {
    return;
  }

  header = self->file.data;
  intact = _gum_cache_image_header_is_valid (header, self->file.size);
  if (!intact)
  {
    _gum_stalker_cache_reject_image (store->cache, store->cache_recipe,
        self->unit);
  }

  if (!intact || !gum_store_image_can_place (store, header))
  {
    _gum_stalker_cache_record_release (&self->file);
    self->file.blob = NULL;
    return;
  }

  self->unit_base = self->unit->base;

  self->blocks =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_BLOCKS);
  self->n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));
  self->lookup =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LOOKUP);
  self->n_lookup_entries = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));
  self->excluded_calls = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS);
  self->cache_data = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_CACHE_DATA);

  gum_store_image_resolve_units (self, store->cache, header);
  gum_store_image_resolve_regions (self, store, header);

  group_entries = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS);
  self->n_data_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (GumCacheImageDataGroup));
  self->data_groups = gum_internal_calloc (self->n_data_groups,
      sizeof (GumStoreImageDataGroup));
  for (i = 0; i != self->n_data_groups; i++)
  {
    gum_store_image_place_data_group (store, &group_entries[i],
        &self->data_groups[i]);
  }

  self->writable_code = !_gum_exec_ctx_may_link_image (ctx);

  span_entries =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_SPANS);
  self->n_spans = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SPANS, sizeof (GumCacheImageSpan));
  self->spans = gum_internal_calloc (self->n_spans,
      sizeof (GumStoreImageSpan));
  if (!gum_store_image_map_spans (self, store, header, span_entries))
  {
    for (i = 0; i != self->n_spans; i++)
    {
      gum_store_image_place_span (self, store, header, &span_entries[i],
          &self->spans[i]);
    }
  }

  gum_store_image_apply_slots (self, store, header);

  self->block_flags = gum_internal_calloc (self->n_blocks, sizeof (guint8));
  gum_store_image_prepare_blocks (self, ctx, requested_address);
  gum_store_image_divert_failed_blocks (self, store);
  gum_store_image_route_activation_targets (self, store);

  if (self->writable_code)
    gum_store_image_unlink (self, header);
  else
    gum_store_image_apply_late_links (self, header);

  for (i = 0; i != self->n_spans; i++)
  {
    const GumStoreImageSpan * span = &self->spans[i];

    if (span->code_slab.slab.is_mapped)
      continue;

    _gum_stalker_seal_code (stalker, span->code, span->size);
    _gum_stalker_freeze (stalker, span->code, span->size);
  }

  if ((store->key.sink_mask & GUM_COMPILE) == 0)
    gum_store_image_publish_branch_targets (self, store);
}

static gboolean
gum_store_image_can_place (GumCodeStore * store,
                           const GumCacheImageHeader * header)
{
  GumStalker * stalker = store->stalker;
  GumStoreRange * range = store->range;
  const GumCacheImageSpan * spans;
  const GumCacheImageDataGroup * groups;
  guint n_spans, n_groups, i;

  spans = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_SPANS);
  n_spans = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SPANS, sizeof (GumCacheImageSpan));
  for (i = 0; i != n_spans; i++)
  {
    if (spans[i].code_size > range->code_size)
      return FALSE;
  }

  groups = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS);
  n_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (GumCacheImageDataGroup));
  for (i = 0; i != n_groups; i++)
  {
    if (gum_store_image_measure_data_group (store, &groups[i]) >
        range->data_size - stalker->range_header_size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gsize
gum_store_image_measure_data_group (GumCodeStore * store,
                                    const GumCacheImageDataGroup * entry)
{
  GumStalker * stalker = store->stalker;

  return GUM_ALIGN_SIZE (((guint64) entry->n_blocks * sizeof (GumExecBlock)) +
      ((guint64) entry->n_ic_tables * _gum_stalker_get_ic_entry_size (stalker)),
      stalker->page_size);
}

static GumStoreRange *
gum_store_image_find_range (GumCodeStore * store,
                            gsize code_size,
                            gsize data_size)
{
  GumStoreRange * current = store->range;
  GumStoreRange * range;

  for (range = current; range != NULL; range = range->next)
  {
    if (range->code_size - range->code_used >= code_size &&
        range->data_size - range->data_used >= data_size)
    {
      return range;
    }
  }

  range = _gum_store_range_new (store->stalker, current->code_size);
  range->next = current->next;
  g_atomic_pointer_set (&current->next, range);

  return range;
}

static void
gum_store_image_place_data_group (GumCodeStore * store,
                                  const GumCacheImageDataGroup * entry,
                                  GumStoreImageDataGroup * group)
{
  gsize size;
  guint8 * data;

  size = gum_store_image_measure_data_group (store, entry);
  data = _gum_store_range_take_data (
      gum_store_image_find_range (store, 0, size), size);
  memset (data, 0, size);

  group->first_block = entry->first_block;
  group->first_ic_table = entry->first_ic_table;
  group->exec_blocks = (GumExecBlock *) data;
  group->ic_tables = data + (entry->n_blocks * sizeof (GumExecBlock));
}

static gboolean
gum_store_image_map_spans (GumStoreImage * self,
                           GumCodeStore * store,
                           const GumCacheImageHeader * header,
                           const GumCacheImageSpan * entries)
{
  GumStalker * stalker = store->stalker;
  guint8 ** codes;
  GumStalkerCacheView * views;
  gboolean mapped;
  guint i;

  if (self->writable_code ||
      stalker->cache_load_mode != GUM_STALKER_CACHE_LOAD_AUTOMATIC ||
      GUM_CACHE_IMAGE_PAGE_SIZE % stalker->page_size != 0)
  {
    return FALSE;
  }

  codes = gum_internal_calloc (self->n_spans, sizeof (guint8 *));
  views = gum_internal_calloc (self->n_spans, sizeof (GumStalkerCacheView));

  for (i = 0; i != self->n_spans; i++)
  {
    codes[i] = gum_store_image_map_span (self, store, header,
        &entries[i], &views[i]);
    if (codes[i] == NULL)
      break;
  }

  mapped = i == self->n_spans;
  if (mapped)
  {
    for (i = 0; i != self->n_spans; i++)
    {
      if (views[i].base != NULL)
      {
        gum_store_image_add_view_range (store, codes[i], entries[i].code_size,
            &views[i]);
      }
      gum_store_image_span_init (&self->spans[i], store, header, &entries[i],
          codes[i], 0, TRUE);
    }
  }
  else
  {
    while (i != 0)
    {
      i--;
      gum_store_image_unmap_span (codes[i], entries[i].code_size, &views[i]);
    }
  }

  gum_internal_free (views);
  gum_internal_free (codes);

  return mapped;
}

static guint8 *
gum_store_image_map_span (GumStoreImage * self,
                          GumCodeStore * store,
                          const GumCacheImageHeader * header,
                          const GumCacheImageSpan * entry,
                          GumStalkerCacheView * view)
{
  GumStoreRange * range;
  guint8 * code;

  range = gum_store_image_find_range (store, entry->code_size, 0);

  code = _gum_stalker_cache_record_map_private (&self->file,
      (const guint8 *) _gum_cache_image_section_data (header,
        GUM_CACHE_IMAGE_SECTION_CODE) + entry->code_offset,
      entry->code_size, range->base + range->code_used, view);
  if (code == NULL)
    return NULL;

  if (view->base == NULL)
    range->code_used += entry->code_size;

  if (!gum_store_image_protect_span (code, header, entry))
  {
    gum_store_image_unmap_span (code, entry->code_size, view);
    return NULL;
  }

  return code;
}

static gboolean
gum_store_image_protect_span (guint8 * code,
                              const GumCacheImageHeader * header,
                              const GumCacheImageSpan * entry)
{
  const GumCacheImageDataRun * runs;
  guint32 cursor;
  guint i;

  runs = (const GumCacheImageDataRun *) _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS) + entry->first_data_run;
  cursor = 0;
  for (i = 0; i <= entry->n_data_runs; i++)
  {
    guint32 run_start, run_end;

    if (i != entry->n_data_runs)
    {
      run_start = runs[i].offset - entry->code_offset;
      run_end = run_start + runs[i].size;
    }
    else
    {
      run_start = entry->code_size;
      run_end = entry->code_size;
    }

    if ((run_start != cursor && !_gum_stalker_cache_fs_protect (code + cursor,
          run_start - cursor, GUM_STALKER_CACHE_FS_CODE)) ||
        (run_end != run_start && !_gum_stalker_cache_fs_protect (
          code + run_start, run_end - run_start, GUM_STALKER_CACHE_FS_DATA)))
    {
      return FALSE;
    }

    cursor = run_end;
  }

  return TRUE;
}

static void
gum_store_image_unmap_span (guint8 * code,
                            gsize size,
                            const GumStalkerCacheView * view)
{
  if (view->base != NULL)
    _gum_stalker_cache_fs_unmap (view->base, view->size);
  else
    gum_memory_decommit (code, size);
}

static void
gum_store_image_add_view_range (GumCodeStore * store,
                                guint8 * code,
                                gsize size,
                                const GumStalkerCacheView * view)
{
  GumStoreRange * head = store->range;
  GumStoreRange * range;

  range = gum_internal_calloc (1, sizeof (GumStoreRange));
  range->base = code;
  range->code_size = size;
  range->code_prot = GUM_PAGE_RX;
  range->code_used = size;
  range->view = *view;
  range->next = head->next;
  g_atomic_pointer_set (&head->next, range);
}

static void
gum_store_image_place_span (GumStoreImage * self,
                            GumCodeStore * store,
                            const GumCacheImageHeader * header,
                            const GumCacheImageSpan * entry,
                            GumStoreImageSpan * span)
{
  GumStoreRange * range;
  guint8 * code;

  range = gum_store_image_find_range (store, entry->code_size, 0);

  code = _gum_store_range_take_code (range, entry->code_size);

  memcpy (code + range->writable_delta,
      (const guint8 *) _gum_cache_image_section_data (header,
        GUM_CACHE_IMAGE_SECTION_CODE) + entry->code_offset,
      entry->code_size);

  gum_store_image_span_init (span, store, header, entry, code,
      range->writable_delta, FALSE);
}

static void
gum_store_image_span_init (GumStoreImageSpan * self,
                           GumCodeStore * store,
                           const GumCacheImageHeader * header,
                           const GumCacheImageSpan * entry,
                           guint8 * code,
                           gssize writable_delta,
                           gboolean is_mapped)
{
  GumSlab * code_slab = &self->code_slab.slab;
  GumSlab * slow = &self->slow_slab.slab;
  GumSlab * pool = &self->pool.slab;
  GumSlab * head = &store->code_slab->slab;
  guint i;

  self->code = code;
  self->origin = code - entry->code_offset;
  self->size = entry->code_size;

  pool->data = code;
  pool->writable_delta = 0;
  pool->offset = 0;
  pool->size = 0;
  pool->next = NULL;
  pool->is_mapped = is_mapped;

  code_slab->data = code;
  code_slab->writable_delta = writable_delta;
  code_slab->offset = entry->code_size;
  code_slab->size = entry->code_size;
  code_slab->is_mapped = is_mapped;
  self->code_slab.pool = &self->pool;

  *slow = *code_slab;
  slow->next = NULL;
  self->slow_slab.pool = &self->pool;

  for (i = 0; i != GUM_STALKER_N_INVALIDATORS; i++)
  {
    gpointer invalidator =
        code + header->helpers[GUM_STALKER_FIRST_INVALIDATOR + i];

    self->code_slab.invalidators[i] = invalidator;
    self->slow_slab.invalidators[i] = invalidator;
  }

  code_slab->next = head->next;
  head->next = code_slab;
}

static void
gum_store_image_apply_slots (GumStoreImage * self,
                             GumCodeStore * store,
                             const GumCacheImageHeader * header)
{
  const GumCacheImageSlotGroup * groups;
  guint n_groups, i;
  const guint32 * slots;

  groups = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (GumCacheImageSlotGroup));
  slots = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_SLOTS);

  for (i = 0; i != n_groups; i++)
  {
    const GumCacheImageSlotGroup * group = &groups[i];
    GumStoreImageSpan * span = &self->spans[group->span];
    guint8 * code;
    GumAddress base;

    code = span->origin + span->code_slab.slab.writable_delta;

    if (gum_store_image_resolve_slot_base (self, store, group, &base))
    {
      gboolean is_signed;
      guint j;

      is_signed = GUM_CACHE_SLOT_KIND_IS_SIGNED (group->kind);

      for (j = 0; j != group->n_slots; j++)
      {
        GumCacheSlot * slot = (GumCacheSlot *) (code + slots[j]);
        GumCacheSlot value = *slot + base;

        *slot = is_signed ? gum_sign_code_address (value) : value;
      }
    }

    slots += group->n_slots;
  }
}

static gboolean
_gum_store_image_call_verdict_holds (GumCodeStore * store,
                                     GumCachedBlockFlags flags,
                                     GumAddress target)
{
  gboolean was_excluded = (flags & GUM_CACHED_BLOCK_CALL_EXCLUDED) != 0;

  return _gum_code_store_is_excluding_call (store, GSIZE_TO_POINTER (target)) ==
      was_excluded;
}

static gboolean
_gum_exec_ctx_may_link_image (GumExecCtx * ctx)
{
  return (ctx->store->key.sink_mask & GUM_COMPILE) == 0 &&
      !gum_exec_ctx_consults_switch_callback (ctx);
}

static GumExecBlock *
_gum_code_store_lookup_image_block (GumCodeStore * store,
                                    gconstpointer address)
{
  GumStoreImage * image;
  guint index;

  image = _gum_code_store_find_image_block (store, address, &index);
  if (image == NULL)
    return NULL;

  return _gum_store_image_get_block (image, index);
}

static GumStoreImage *
_gum_code_store_find_image_block (GumCodeStore * store,
                                  gconstpointer address,
                                  guint * index)
{
  const GumStalkerCacheUnit * unit;
  GumStoreImage * image;

  if (store->cache == NULL)
    return NULL;

  unit = _gum_stalker_cache_find_unit (store->cache, GUM_ADDRESS (address));
  if (unit == NULL)
    return NULL;

  image = gum_metal_hash_table_lookup (store->images, unit);
  if (image == NULL || image->spans == NULL || unit->base != image->unit_base)
    return NULL;

  if (!_gum_store_image_find_block (image, GUM_ADDRESS (address) - unit->base,
      index))
  {
    return NULL;
  }

  return image;
}

static void
gum_code_store_summon_image_blocks (GumCodeStore * store)
{
  GumCodeWriteBatch batch;
  GumMetalHashTableIter iter;
  GumStoreImage * image;

  if (store->cache == NULL)
    return;

  _gum_code_write_batch_init (&batch);

  gum_metal_hash_table_iter_init (&iter, store->images);
  while (gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; i != image->n_blocks; i++)
    {
      GumExecBlock * block = _gum_store_image_get_block (image, i);

      _gum_exec_block_route_entry (block,
          _gum_exec_block_get_trampoline (block), GUM_FIELD_WRITE_THAW,
          &batch);
    }
  }

  _gum_code_write_batch_finish (&batch);
}

static void
gum_code_store_clear_image_blocks (GumCodeStore * store)
{
  GumMetalHashTableIter iter;
  GumStoreImage * image;

  if (store->cache == NULL)
    return;

  gum_metal_hash_table_iter_init (&iter, store->images);
  while (gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; i != image->n_blocks; i++)
      _gum_exec_block_clear (_gum_store_image_get_block (image, i));
  }
}

static void
_gum_store_image_free (GumStoreImage * self)
{
  if (self->file.blob != NULL)
    _gum_stalker_cache_record_release (&self->file);

  gum_internal_free (self->block_flags);
  gum_internal_free (self->data_groups);
  gum_internal_free (self->spans);
  gum_internal_free (self);
}

static void
gum_store_image_resolve_units (GumStoreImage * self,
                               GumStalkerCache * cache,
                               const GumCacheImageHeader * header)
{
  const guint8 * ids;
  guint n_units, i;

  ids = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_UNITS);
  n_units = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_UNITS, GUM_STALKER_CACHE_UNIT_ID_SIZE);

  self->unit_ids = ids;
  self->n_units = n_units;
  self->unit_generation = _gum_stalker_cache_get_unit_generation (cache);
  self->unresolved_units = G_MAXUINT64;

  for (i = 0; i != n_units; i++)
  {
    const GumStalkerCacheUnit * unit;

    unit = _gum_stalker_cache_resolve_unit (cache, self->unit,
        ids + (i * GUM_STALKER_CACHE_UNIT_ID_SIZE));
    if (unit == NULL)
      continue;

    self->units[i] = unit;
    self->unit_bases[i] = unit->base;
    self->unresolved_units &= ~(G_GUINT64_CONSTANT (1) << i);
  }
}

static void
gum_store_image_resolve_regions (GumStoreImage * self,
                                 GumCodeStore * store,
                                 const GumCacheImageHeader * header)
{
  const gchar * name, * end;
  const guint64 * extents;
  guint i;

  name = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_REGION_NAMES);
  end = name + header->sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].size;
  extents = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS);

  self->unresolved_regions = G_MAXUINT64;

  for (i = 0; name != end; i++)
  {
    guint j;

    for (j = 0; j != store->key.n_cache_regions; j++)
    {
      const GumStalkerCacheRegion * region = &store->key.cache_regions[j];

      if (strcmp (region->name, name) == 0 &&
          extents[i] <= region->range.size)
      {
        self->regions[i] = region;
        self->unresolved_regions &= ~(G_GUINT64_CONSTANT (1) << i);
        break;
      }
    }

    name += strlen (name) + 1;
  }
}

static gboolean
gum_store_image_resolve_slot_base (GumStoreImage * self,
                                   GumCodeStore * store,
                                   const GumCacheImageSlotGroup * group,
                                   GumAddress * base)
{
  const GumStoreImageDataGroup * data;

  switch (GUM_CACHE_SLOT_KIND_TARGET (group->kind))
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
      data = &self->data_groups[group->arg];
      *base = GUM_ADDRESS (data->exec_blocks) -
          ((GumAddress) data->first_block * sizeof (GumExecBlock));
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_IC:
      data = &self->data_groups[group->arg];
      *base = GUM_ADDRESS (data->ic_tables) -
          ((GumAddress) data->first_ic_table *
           _gum_stalker_get_ic_entry_size (store->stalker));
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_CODE:
      *base = GUM_ADDRESS (self->spans[group->span].origin);
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
      if (((self->unresolved_units >> group->arg) & 1) != 0)
        return FALSE;
      *base = self->units[group->arg]->base;
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_REGION:
      if (((self->unresolved_regions >> group->arg) & 1) != 0)
        return FALSE;
      *base = self->regions[group->arg]->range.base_address;
      return TRUE;
    default:
      *base = GUM_ADDRESS (store->key.user_data);
      return TRUE;
  }
}

static gboolean
_gum_store_image_find_block (GumStoreImage * self,
                             guint64 real_offset,
                             guint * index)
{
  guint low, high;

  low = 0;
  high = self->n_lookup_entries;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const GumCacheImageLookupEntry * entry = &self->lookup[mid];

    if (entry->real_offset == real_offset)
    {
      *index = entry->block;
      return TRUE;
    }

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return FALSE;
}

static void
gum_store_image_prepare_blocks (GumStoreImage * self,
                                GumExecCtx * ctx,
                                gconstpointer requested_address)
{
  GumCodeStore * store = ctx->store;
  GumStalkerCachedBlock * available_blocks;
  GumStalkerRestoreResult * results;
  guint n_available, i;
  const GumStalkerCachedBlock * requested_block;

  available_blocks =
      gum_internal_malloc (self->n_blocks * sizeof (GumStalkerCachedBlock));
  results =
      gum_internal_malloc (self->n_blocks * sizeof (GumStalkerRestoreResult));
  n_available = 0;
  requested_block = NULL;

  for (i = 0; i != self->n_blocks; i++)
  {
    const GumCacheImageBlock * entry = &self->blocks[i];
    GumStoreImageDataGroup * data;
    GumExecBlock * block;
    GumStoreImageSpan * span;
    gpointer real_address;

    data = gum_store_image_find_data_group (self, i);
    block = &data->exec_blocks[i - data->first_block];
    span = gum_store_image_find_span (self, entry->code_offset);
    real_address = GSIZE_TO_POINTER (self->unit_base + entry->real_offset);

    gum_store_image_prepare_block (self, span, data, entry, block, store,
        real_address);

    if ((entry->flags & GUM_CACHED_BLOCK_DEAD) != 0 ||
        !gum_store_image_block_is_valid (self, span, entry, store,
          real_address))
    {
      self->block_flags[i] = GUM_IMAGE_BLOCK_FAILED;
      continue;
    }

    _gum_exec_block_describe_cached (block,
        self->cache_data + entry->cache_data_offset, entry->cache_data_size,
        &available_blocks[n_available]);
    if (real_address == requested_address)
      requested_block = &available_blocks[n_available];
    results[n_available] = GUM_STALKER_RESTORE_ACCEPTED;
    n_available++;
  }

  _gum_exec_ctx_restore_blocks (ctx, available_blocks, n_available,
      requested_block, results);

  n_available = 0;
  for (i = 0; i != self->n_blocks; i++)
  {
    guint8 * flags = &self->block_flags[i];
    GumExecBlock * block;

    if (*flags == 0)
    {
      *flags = gum_store_image_block_flags_for_restore_result (
          results[n_available++]);
    }

    if (*flags == 0)
    {
      gum_store_image_activate_block (self, i, store);
      continue;
    }

    block = _gum_store_image_get_block (self, i);
    if ((*flags & GUM_IMAGE_BLOCK_DEFERRED) == 0)
      block->last_callout = NULL;
    block->invalidated = TRUE;
  }

  gum_internal_free (results);
  gum_internal_free (available_blocks);
}

static GumExecBlock *
_gum_store_image_get_block (GumStoreImage * self,
                            guint index)
{
  GumStoreImageDataGroup * data = gum_store_image_find_data_group (self, index);

  return &data->exec_blocks[index - data->first_block];
}

static GumStoreImageDataGroup *
gum_store_image_find_data_group (GumStoreImage * self,
                                 guint index)
{
  guint i = self->n_data_groups - 1;

  while (index < self->data_groups[i].first_block)
    i--;

  return &self->data_groups[i];
}

static GumStoreImageSpan *
gum_store_image_find_span (GumStoreImage * self,
                           guint32 code_offset)
{
  guint i;

  for (i = self->n_spans - 1; i != 0; i--)
  {
    const GumStoreImageSpan * span = &self->spans[i];

    if (code_offset >= (guint32) (span->code - span->origin))
      break;
  }

  return &self->spans[i];
}

static void
gum_store_image_prepare_block (GumStoreImage * self,
                               GumStoreImageSpan * span,
                               GumStoreImageDataGroup * data,
                               const GumCacheImageBlock * entry,
                               GumExecBlock * block,
                               GumCodeStore * store,
                               gpointer real_address)
{
  GumStalker * stalker = store->stalker;

  block->next = NULL;
  block->store = store;
  block->code_slab = &span->code_slab;
  block->slow_slab = &span->slow_slab;
  block->storage_block = NULL;
  block->real_start = real_address;
  block->code_start = span->origin + entry->code_offset;
  block->slow_start = span->origin + entry->slow_offset;
  block->real_size = entry->real_size;
  block->code_size = entry->code_size;
  block->slow_size = entry->slow_size;
  block->capacity = entry->code_size +
      _gum_stalker_snapshot_space_needed_for (stalker, entry->real_size);
  block->last_callout =
      (entry->last_callout_offset != GUM_CACHED_BLOCK_NO_CALLOUT)
      ? (GumCalloutEntry *) (span->origin + entry->last_callout_offset)
      : NULL;
  block->flags = 0;
  block->recycle_count = 0;
  block->invalidated = FALSE;
  block->ic_entries = (entry->n_ic_tables != 0)
      ? (GumIcEntry **) (data->ic_tables +
          ((entry->first_ic_table - data->first_ic_table +
            entry->n_ic_tables - 1) *
           _gum_stalker_get_ic_entry_size (stalker)))
      : NULL;
}

static gboolean
gum_store_image_block_is_valid (GumStoreImage * self,
                                GumStoreImageSpan * span,
                                const GumCacheImageBlock * entry,
                                GumCodeStore * store,
                                gpointer real_address)
{
  GumStalker * stalker = store->stalker;
  const GumStalkerCacheUnit * unit = self->unit;

  if (entry->real_offset >= unit->size ||
      entry->real_size > unit->size - entry->real_offset ||
      (entry->unit_mask & self->unresolved_units) != 0 ||
      (entry->region_mask & self->unresolved_regions) != 0)
  {
    return FALSE;
  }

  gum_ensure_code_readable (real_address, stalker->page_size);
  if (memcmp (real_address,
      span->origin + entry->code_offset + entry->code_size,
      entry->real_size) != 0)
  {
    return FALSE;
  }

  if ((entry->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0 &&
      !_gum_store_image_call_verdict_holds (store, entry->flags,
        self->units[entry->call_target_unit]->base +
        entry->call_target_offset))
  {
    return FALSE;
  }

  return !_gum_stalker_has_call_probes_at (stalker, real_address);
}

static guint8
gum_store_image_block_flags_for_restore_result (GumStalkerRestoreResult result)
{
  if (result == GUM_STALKER_RESTORE_ACCEPTED)
    return 0;

  if (result == GUM_STALKER_RESTORE_REJECTED)
    return GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_REJECTED;

  return GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_DEFERRED;
}

static void
gum_store_image_activate_block (GumStoreImage * self,
                                guint index,
                                GumCodeStore * store)
{
  const GumCacheImageBlock * entry = &self->blocks[index];
  GumExecBlock * block = _gum_store_image_get_block (self, index);

  block->recycle_count = MAX (store->stalker->trust_threshold, 0);

  _gum_exec_block_restore_excluded_calls (block,
      self->excluded_calls + entry->first_excluded_call,
      entry->n_excluded_calls);
}

static void
gum_store_image_admit_block (GumStoreImage * self,
                             guint index,
                             GumCodeStore * store)
{
  GumExecBlock * block = _gum_store_image_get_block (self, index);

  self->block_flags[index] &=
      ~(GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_DEFERRED);
  gum_store_image_activate_block (self, index, store);
  _gum_store_image_list_block (self, index, store);

  block->storage_block = NULL;
  block->invalidated = FALSE;
  _gum_exec_block_update_patch_point (block);

  if ((store->key.sink_mask & GUM_COMPILE) == 0)
    gum_store_image_publish_branch_target (self, index, store);
}

static void
_gum_store_image_list_block (GumStoreImage * self,
                             guint index,
                             GumCodeStore * store)
{
  guint8 * flags = &self->block_flags[index];
  GumExecBlock * block;

  if ((*flags & GUM_IMAGE_BLOCK_LISTED) != 0)
    return;

  block = _gum_store_image_get_block (self, index);
  block->next = store->block_list;
  store->block_list = block;
  *flags |= GUM_IMAGE_BLOCK_LISTED;
}

static void
gum_store_image_divert_failed_blocks (GumStoreImage * self,
                                      GumCodeStore * store)
{
  GumCodeWriteBatch batch;
  guint i;

  _gum_code_write_batch_init (&batch);

  for (i = 0; i != self->n_blocks; i++)
  {
    if ((self->block_flags[i] & GUM_IMAGE_BLOCK_FAILED) == 0)
      continue;

    _gum_exec_block_route_entry (_gum_store_image_get_block (self, i),
        gum_store_image_find_diversion (self, i), GUM_FIELD_WRITE_DIRECT,
        &batch);
  }

  _gum_code_write_batch_finish (&batch);
}

static gconstpointer
gum_store_image_find_diversion (GumStoreImage * self,
                                guint index)
{
  guint replacement;

  if (!gum_store_image_find_replacement (self, index, &replacement))
    return _gum_exec_block_get_trampoline (_gum_store_image_get_block (self,
        index));

  return _gum_exec_block_get_body (
      _gum_store_image_get_block (self, replacement));
}

static gboolean
gum_store_image_find_replacement (GumStoreImage * self,
                                  guint index,
                                  guint * replacement)
{
  return (self->blocks[index].flags & GUM_CACHED_BLOCK_DEAD) != 0 &&
      (self->block_flags[index] & GUM_IMAGE_BLOCK_FAILED) != 0 &&
      _gum_store_image_find_block (self, self->blocks[index].real_offset,
        replacement) &&
      (self->block_flags[*replacement] &
        (GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_DEFERRED)) !=
        GUM_IMAGE_BLOCK_FAILED;
}

static void
gum_store_image_route_activation_targets (GumStoreImage * self,
                                          GumCodeStore * store)
{
  GumMetalArray * activations = &store->pending_activations;
  GumCodeWriteBatch batch;
  guint i;

  _gum_code_write_batch_init (&batch);

  for (i = 0; i != activations->length; i++)
  {
    const GumPendingActivation * activation =
        gum_metal_array_element_at (activations, i);
    guint index;
    GumExecBlock * block;

    if (!_gum_store_image_find_block (self,
        GUM_ADDRESS (activation->target) - self->unit_base, &index))
    {
      continue;
    }

    block = _gum_store_image_get_block (self, index);

    _gum_exec_block_route_entry (block, _gum_exec_block_get_trampoline (block),
        GUM_FIELD_WRITE_DIRECT, &batch);
  }

  _gum_code_write_batch_finish (&batch);
}

static void
gum_store_image_unlink (GumStoreImage * self,
                        const GumCacheImageHeader * header)
{
  const GumCacheImageLink * links;
  guint n_links, i;
  GumCodeWriteBatch batch;

  links = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LINKS);
  n_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINKS, sizeof (GumCacheImageLink));

  _gum_code_write_batch_init (&batch);

  for (i = 0; i != n_links; i++)
  {
    const GumCacheImageLink * link = &links[i];
    GumExecBlock * source = _gum_store_image_get_block (self, link->source);

    _gum_code_write_batch_write_code (&batch, &source->code_slab->slab,
        source->code_start - self->blocks[link->source].code_offset +
          link->field,
        link->original);
  }

  _gum_code_write_batch_finish (&batch);
}

static void
gum_store_image_apply_late_links (GumStoreImage * self,
                                  const GumCacheImageHeader * header)
{
  guint i;

  self->links =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LINKS);
  self->n_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINKS, sizeof (GumCacheImageLink));
  self->late_links = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS);
  self->n_late_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (GumCacheImageLateLink));

  for (i = 0; i != self->n_late_links; i++)
  {
    const GumCacheImageLateLink * link = &self->late_links[i];
    GumStoreImageSpan * span;
    gpointer * cell;

    if (link->target == G_MAXUINT32 ||
        (self->block_flags[link->target] & GUM_IMAGE_BLOCK_FAILED) != 0)
    {
      continue;
    }

    span = gum_store_image_find_span (self, link->cell);
    cell = (gpointer *) (span->origin + link->cell +
        span->code_slab.slab.writable_delta);
    *cell = _gum_store_image_get_block (self, link->target)->code_start;
  }
}

static void
gum_store_image_publish_branch_targets (GumStoreImage * self,
                                        GumCodeStore * store)
{
  guint i;

  for (i = 0; i != self->n_blocks; i++)
  {
    if ((self->block_flags[i] & GUM_IMAGE_BLOCK_FAILED) != 0)
      continue;

    gum_store_image_publish_branch_target (self, i, store);
  }
}

static void
gum_store_image_publish_branch_target (GumStoreImage * self,
                                       guint index,
                                       GumCodeStore * store)
{
  GumIcEntry * entry;
  GumIcEntry ** slot;

  entry =
      _gum_exec_block_get_ic_entry (_gum_store_image_get_block (self, index));
  slot = &store->branch_targets[_gum_code_store_branch_target_index (store,
      entry->real_start)];
  if (g_atomic_pointer_get (slot) == NULL)
    g_atomic_pointer_set (slot, entry);
}

static void
_gum_store_image_verify_units (GumStoreImage * self,
                               GumStalkerCache * cache)
{
  guint generation;
  guint64 moved_units;
  guint i;

  generation = _gum_stalker_cache_get_unit_generation (cache);
  if (generation == self->unit_generation)
    return;
  self->unit_generation = generation;

  moved_units = 0;
  for (i = 0; i != self->n_units; i++)
  {
    const guint64 bit = G_GUINT64_CONSTANT (1) << i;
    const GumStalkerCacheUnit * unit;

    if ((self->unresolved_units & bit) != 0)
      continue;

    unit = _gum_stalker_cache_resolve_unit (cache, self->unit,
        self->unit_ids + (i * GUM_STALKER_CACHE_UNIT_ID_SIZE));
    if (unit != self->units[i] || unit->base != self->unit_bases[i])
      moved_units |= bit;
  }

  if (moved_units != 0)
  {
    self->unresolved_units |= moved_units;
    gum_store_image_invalidate_units (self, moved_units);
  }
}

static void
gum_store_image_invalidate_units (GumStoreImage * self,
                                  guint64 unit_mask)
{
  GumCodeWriteBatch batch;
  guint i;

  _gum_code_write_batch_init (&batch);

  for (i = 0; i != self->n_blocks; i++)
  {
    GumExecBlock * block;

    if ((self->blocks[i].unit_mask & unit_mask) == 0 ||
        (self->block_flags[i] & GUM_IMAGE_BLOCK_FAILED) != 0)
    {
      continue;
    }

    block = _gum_store_image_get_block (self, i);

    block->invalidated = TRUE;
    _gum_exec_block_route_entry (block,
        _gum_exec_block_compute_entry_target (block), GUM_FIELD_WRITE_PATCH,
        &batch);
  }

  _gum_code_write_batch_finish (&batch);
}

static gboolean
_gum_cache_image_header_is_valid (const GumCacheImageHeader * header,
                                  gsize size)
{
  const GumCacheImageSection * sections = header->sections;
  guint i;

  if (size < sizeof (GumCacheImageHeader) ||
      header->magic != GUM_CACHE_IMAGE_MAGIC ||
      header->format_version != GUM_CACHE_IMAGE_FORMAT_VERSION ||
      header->code_version != GUM_STALKER_CODE_VERSION ||
      header->page_size != GUM_CACHE_IMAGE_PAGE_SIZE)
  {
    return FALSE;
  }

  for (i = 0; i != GUM_CACHE_IMAGE_N_SECTIONS; i++)
  {
    const GumCacheImageSection * section = &sections[i];

    if (section->offset % 8 != 0 ||
        section->offset > size ||
        size - section->offset < section->size)
    {
      return FALSE;
    }
  }

  return sections[GUM_CACHE_IMAGE_SECTION_BLOCKS].size %
          sizeof (GumCacheImageBlock) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_LOOKUP].size %
          sizeof (GumCacheImageLookupEntry) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_SPANS].size %
          sizeof (GumCacheImageSpan) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_DATA_GROUPS].size %
          sizeof (GumCacheImageDataGroup) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_UNITS].size %
          GUM_STALKER_CACHE_UNIT_ID_SIZE == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_UNITS].size <=
          GUM_CACHE_IMAGE_MAX_UNITS * GUM_STALKER_CACHE_UNIT_ID_SIZE &&
      sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size %
          sizeof (GumCachedExcludedCall) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_LINKS].size %
          sizeof (GumCacheImageLink) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_LATE_LINKS].size %
          sizeof (GumCacheImageLateLink) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_LINK_STUBS].size %
          sizeof (GumCacheImageLinkStub) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_DATA_RUNS].size %
          sizeof (GumCacheImageDataRun) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS].size %
          sizeof (GumCacheImageSlotGroup) == 0 &&
      sections[GUM_CACHE_IMAGE_SECTION_SLOTS].size % sizeof (guint32) == 0 &&
      header->far_link_stub_size % GUM_CACHE_SLOT_SIZE == 0 &&
      gum_cache_image_invalidators_are_valid (header) &&
      gum_cache_image_data_runs_are_valid (header) &&
      gum_cache_image_spans_are_valid (header) &&
      gum_cache_image_data_groups_are_valid (header) &&
      gum_cache_image_lookup_is_valid (header) &&
      gum_cache_image_regions_are_valid (header) &&
      gum_cache_image_slot_groups_are_valid (header) &&
      gum_cache_image_links_are_valid (header) &&
      gum_cache_image_late_links_are_valid (header) &&
      gum_cache_image_link_stubs_are_valid (header);
}

static gboolean
gum_cache_image_invalidators_are_valid (const GumCacheImageHeader * header)
{
  guint i;

  for (i = 0; i != GUM_STALKER_N_INVALIDATORS; i++)
  {
    if (header->helpers[GUM_STALKER_FIRST_INVALIDATOR + i] >
        GUM_CACHE_IMAGE_PAGE_SIZE - sizeof (guint32))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_cache_image_data_runs_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageDataRun * runs;
  guint n_runs, i;
  guint64 end;

  runs = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS);
  n_runs = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS, sizeof (GumCacheImageDataRun));

  end = 0;
  for (i = 0; i != n_runs; i++)
  {
    const GumCacheImageDataRun * run = &runs[i];

    if (run->offset < end ||
        run->offset % GUM_CACHE_IMAGE_PAGE_SIZE != 0 ||
        run->size == 0 ||
        run->size % GUM_CACHE_IMAGE_PAGE_SIZE != 0)
    {
      return FALSE;
    }

    end = (guint64) run->offset + run->size;
  }

  return end <= header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;
}

static gboolean
gum_cache_image_spans_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageSpan * spans;
  const GumCacheImageDataRun * runs;
  guint n_spans, n_runs, i;
  guint64 code_end;

  spans = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_SPANS);
  n_spans = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SPANS, sizeof (GumCacheImageSpan));
  runs = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS);
  n_runs = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS, sizeof (GumCacheImageDataRun));

  code_end = 0;
  for (i = 0; i != n_spans; i++)
  {
    const GumCacheImageSpan * span = &spans[i];
    const guint64 span_end = (guint64) span->code_offset + span->code_size;

    if (span->code_offset != code_end ||
        span->code_size < GUM_CACHE_IMAGE_PAGE_SIZE ||
        span->code_size % GUM_CACHE_IMAGE_PAGE_SIZE != 0 ||
        span->first_data_run > n_runs ||
        span->n_data_runs > n_runs - span->first_data_run ||
        (span->n_data_runs != 0 &&
          (runs[span->first_data_run].offset < span->code_offset ||
           (guint64) runs[span->first_data_run + span->n_data_runs - 1].offset +
             runs[span->first_data_run + span->n_data_runs - 1].size >
             span_end)))
    {
      return FALSE;
    }

    code_end += span->code_size;
  }

  return n_spans != 0 &&
      code_end == header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;
}

static gboolean
gum_cache_image_data_groups_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageDataGroup * groups;
  guint n_groups, i;
  guint64 n_blocks, n_ic_tables;

  groups = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS);
  n_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (GumCacheImageDataGroup));

  n_blocks = 0;
  n_ic_tables = 0;
  for (i = 0; i != n_groups; i++)
  {
    const GumCacheImageDataGroup * group = &groups[i];

    if (group->first_block != n_blocks ||
        group->first_ic_table != n_ic_tables ||
        group->n_blocks == 0)
    {
      return FALSE;
    }

    n_blocks += group->n_blocks;
    n_ic_tables += group->n_ic_tables;
  }

  return n_groups != 0 &&
      n_blocks == _gum_cache_image_section_length (header,
        GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock)) &&
      n_ic_tables == header->n_ic_tables;
}

static gboolean
gum_cache_image_lookup_is_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageLookupEntry * entries;
  guint n_entries, n_blocks, i;

  entries =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LOOKUP);
  n_entries = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));
  n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));

  for (i = 0; i != n_entries; i++)
  {
    if (entries[i].block >= n_blocks)
      return FALSE;
  }

  return TRUE;
}

static gboolean
gum_cache_image_slot_groups_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageSlotGroup * groups;
  guint n_groups, n_spans, n_data_groups, i;
  guint64 n_slots;

  groups = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (GumCacheImageSlotGroup));
  n_spans = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SPANS, sizeof (GumCacheImageSpan));
  n_data_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (GumCacheImageDataGroup));

  n_slots = 0;
  for (i = 0; i != n_groups; i++)
  {
    const GumCacheImageSlotGroup * group = &groups[i];
    const GumCachedFixupTarget target =
        GUM_CACHE_SLOT_KIND_TARGET (group->kind);
    const gboolean refers_to_data =
        target == GUM_CACHED_FIXUP_TARGET_BLOCK ||
        target == GUM_CACHED_FIXUP_TARGET_IC;

    if (target < GUM_CACHED_FIXUP_TARGET_BLOCK ||
        target > GUM_CACHED_FIXUP_TARGET_USER_DATA ||
        (GUM_CACHE_SLOT_KIND_IS_SIGNED (group->kind) &&
         target != GUM_CACHED_FIXUP_TARGET_IMAGE &&
         target != GUM_CACHED_FIXUP_TARGET_REGION) ||
        group->arg >= (refers_to_data
          ? n_data_groups
          : GUM_CACHE_IMAGE_MAX_UNITS) ||
        group->span >= n_spans)
    {
      return FALSE;
    }

    n_slots += group->n_slots;
  }

  return n_slots <= _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SLOTS, sizeof (guint32));
}

static gboolean
gum_cache_image_regions_are_valid (const GumCacheImageHeader * header)
{
  const gchar * names;
  gsize size, i;
  guint n_names;

  names = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_REGION_NAMES);
  size = header->sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].size;

  if (size != 0 && names[size - 1] != '\0')
    return FALSE;

  n_names = 0;
  for (i = 0; i != size; i++)
  {
    if (names[i] == '\0')
      n_names++;
  }

  return n_names <= GUM_CACHE_IMAGE_MAX_REGIONS &&
      _gum_cache_image_section_length (header,
        GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS, sizeof (guint64)) == n_names &&
      header->sections[GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS].size %
        sizeof (guint64) == 0;
}

static gboolean
gum_cache_image_links_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageLink * links;
  guint n_links, n_blocks, i;
  guint32 code_size;

  links = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LINKS);
  n_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINKS, sizeof (GumCacheImageLink));
  n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));
  code_size = header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;

  for (i = 0; i != n_links; i++)
  {
    const GumCacheImageLink * link = &links[i];

    if (link->field % sizeof (guint32) != 0 || link->field >= code_size ||
        link->source >= n_blocks || link->target >= n_blocks ||
        (i != 0 && link->source < links[i - 1].source))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_cache_image_late_links_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageLateLink * links;
  guint n_links, n_blocks, i;
  guint32 code_size;

  links = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS);
  n_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (GumCacheImageLateLink));
  n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));
  code_size = header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;

  for (i = 0; i != n_links; i++)
  {
    const GumCacheImageLateLink * link = &links[i];

    if (link->field % sizeof (guint32) != 0 || link->field >= code_size ||
        link->cell % GUM_STALKER_SLOT_ALIGNMENT != 0 ||
        link->cell >= code_size ||
        link->source >= n_blocks ||
        (link->target != G_MAXUINT32 && link->target >= n_blocks) ||
        (i != 0 &&
         _gum_cache_image_compare_late_links (&links[i - 1], link) > 0))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_cache_image_link_stubs_are_valid (const GumCacheImageHeader * header)
{
  const GumCacheImageLinkStub * stubs;
  guint n_stubs, n_blocks, i;
  guint64 code_end;

  stubs = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LINK_STUBS);
  n_stubs = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINK_STUBS, sizeof (GumCacheImageLinkStub));
  n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));

  code_end = 0;
  for (i = 0; i != n_stubs; i++)
  {
    const GumCacheImageLinkStub * stub = &stubs[i];

    if (stub->offset % 8 != 0 || stub->offset < code_end ||
        stub->target >= n_blocks)
    {
      return FALSE;
    }

    code_end = (guint64) stub->offset + header->far_link_stub_size;
  }

  return code_end <= header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;
}

static gconstpointer
_gum_cache_image_section_data (const GumCacheImageHeader * header,
                               GumCacheImageSectionId id)
{
  return (const guint8 *) header + header->sections[id].offset;
}

static guint
_gum_cache_image_section_length (const GumCacheImageHeader * header,
                                 GumCacheImageSectionId id,
                                 gsize element_size)
{
  return header->sections[id].size / element_size;
}

static gboolean
_gum_cache_image_builder_build_image (gconstpointer recipe,
                                      gsize recipe_size,
                                      const guint8 * unit_id,
                                      const GumStalkerCacheImageBase * base,
                                      GumStalkerCacheEntry * entries,
                                      guint n_entries,
                                      GumStalkerCacheImage * image)
{
  GumCacheImageBuilder builder;
  guint i;

  gum_cache_image_builder_init (&builder, recipe, image, n_entries);

  if (base != NULL && !gum_cache_image_builder_adopt_base (&builder, base))
  {
    gum_cache_image_builder_clear (&builder);
    return FALSE;
  }

  _gum_cache_image_write_templates (builder.recipe, &builder.templates);
  if (!gum_cache_image_builder_note_invalidator_literal (&builder))
  {
    gum_cache_image_builder_clear (&builder);
    return TRUE;
  }

  if (base != NULL && !gum_cache_image_builder_matches_base (&builder))
  {
    gum_cache_image_builder_clear (&builder);
    return FALSE;
  }

  for (i = 0; i != n_entries; i++)
    gum_cache_image_builder_plan_block (&builder, &entries[i]);

  builder.links_enabled = builder.recipe->trust_class >= 0 &&
      gum_cache_image_builder_find_unit (&builder, unit_id, &builder.own_unit);

  if (base != NULL)
    gum_cache_image_builder_revise_base (&builder);

  gum_cache_image_builder_sort_plans (&builder);
  gum_cache_image_builder_flag_late_sites (&builder);
  gum_cache_image_builder_lay_out (&builder);
  gum_cache_image_builder_index_blocks (&builder);
  gum_cache_image_builder_group_data (&builder);
  gum_cache_image_builder_request_links (&builder);
  gum_cache_image_builder_plan_far_links (&builder);
  gum_cache_image_builder_place_far_link_stubs (&builder);
  gum_cache_image_builder_resolve_links (&builder);
  gum_cache_image_builder_count (&builder);

  if (builder.n_blocks != 0)
  {
    gum_cache_image_builder_emit (&builder);
    gum_cache_image_builder_describe (&builder);
  }

  gum_cache_image_builder_clear (&builder);

  return TRUE;
}

static void
gum_cache_image_builder_init (GumCacheImageBuilder * self,
                              gconstpointer recipe,
                              GumStalkerCacheImage * image,
                              guint n_entries)
{
  memset (self, 0, sizeof (GumCacheImageBuilder));

  self->recipe = recipe;
  self->ic_size = self->recipe->ic_entries * sizeof (GumIcEntry *);
  self->image = image;

  gum_metal_array_init (&self->plans, sizeof (GumCacheImagePlan));
  gum_metal_array_ensure_capacity (&self->plans, n_entries);
  gum_metal_array_init (&self->spans, sizeof (GumCacheImageSpan));
  gum_metal_array_init (&self->chunks, sizeof (GumCacheImageChunk));
  gum_metal_array_init (&self->lookup, sizeof (GumCacheImageLookupEntry));
  gum_metal_array_init (&self->data_groups, sizeof (GumCacheImageDataGroup));
  gum_metal_array_init (&self->far_targets, sizeof (GumCacheImageFarTarget));
  gum_metal_array_init (&self->link_requests,
      sizeof (GumCacheImageLinkRequest));
  gum_metal_array_init (&self->links, sizeof (GumCacheImageLink));
  gum_metal_array_init (&self->late_flags, sizeof (guint8));
  gum_metal_array_init (&self->late_links, sizeof (GumCacheImageLateLink));
  gum_metal_array_init (&self->late_link_stubs,
      sizeof (GumCacheImageLateLinkStub));
  gum_metal_array_init (&self->data_runs, sizeof (GumCacheImageDataRun));
  gum_metal_array_init (&self->unit_ids, GUM_STALKER_CACHE_UNIT_ID_SIZE);
  gum_metal_array_init (&self->region_names, sizeof (const gchar *));
  gum_metal_array_init (&self->templates.helpers_code, sizeof (guint8));
  gum_metal_array_init (&self->templates.helper_references,
      sizeof (GumCodeReference));
}

static void
gum_cache_image_builder_clear (GumCacheImageBuilder * self)
{
  gum_internal_free (self->slot_cursors);
  gum_internal_free (self->slot_counts);
  gum_metal_array_free (&self->templates.helper_references);
  gum_metal_array_free (&self->templates.helpers_code);
  gum_metal_array_free (&self->region_names);
  gum_metal_array_free (&self->unit_ids);
  gum_metal_array_free (&self->data_runs);
  gum_metal_array_free (&self->late_link_stubs);
  gum_metal_array_free (&self->late_links);
  gum_metal_array_free (&self->late_flags);
  gum_metal_array_free (&self->links);
  gum_metal_array_free (&self->link_requests);
  gum_metal_array_free (&self->far_targets);
  gum_metal_array_free (&self->data_groups);
  gum_metal_array_free (&self->lookup);
  gum_metal_array_free (&self->chunks);
  gum_metal_array_free (&self->spans);
  gum_metal_array_free (&self->plans);
  gum_internal_free (self->base_dead);
}

static gboolean
gum_cache_image_builder_adopt_base (GumCacheImageBuilder * self,
                                    const GumStalkerCacheImageBase * base)
{
  const GumCacheImageHeader * header = base->payload;
  const gchar * name, * names_end;
  const GumCacheImageLinkStub * stubs;
  guint n_stubs, i;

  if (base->payload_size % 8 != 0 ||
      !_gum_cache_image_header_is_valid (header, base->payload_size))
  {
    return FALSE;
  }

  self->base = header;
  self->base_blocks =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_BLOCKS);
  self->n_base_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));
  self->base_dead = gum_internal_calloc (self->n_base_blocks, sizeof (guint8));
  for (i = 0; i != self->n_base_blocks; i++)
  {
    self->base_dead[i] =
        (self->base_blocks[i].flags & GUM_CACHED_BLOCK_DEAD) != 0;
  }

  gum_cache_image_builder_adopt_table (self, &self->spans,
      GUM_CACHE_IMAGE_SECTION_SPANS);
  gum_cache_image_builder_adopt_table (self, &self->chunks,
      GUM_CACHE_IMAGE_SECTION_CHUNKS);
  gum_cache_image_builder_adopt_table (self, &self->data_groups,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS);
  gum_cache_image_builder_adopt_table (self, &self->unit_ids,
      GUM_CACHE_IMAGE_SECTION_UNITS);
  gum_cache_image_builder_adopt_table (self, &self->data_runs,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS);
  self->n_base_spans = self->spans.length;
  self->n_base_chunks = self->chunks.length;
  self->first_open_span = self->n_base_spans - 1;

  name = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_REGION_NAMES);
  names_end = name +
      header->sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].size;
  for (; name != names_end; name += strlen (name) + 1)
    *((const gchar **) gum_metal_array_append (&self->region_names)) = name;
  memcpy (self->region_extents, _gum_cache_image_section_data (header,
        GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS),
      header->sections[GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS].size);

  stubs = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LINK_STUBS);
  n_stubs = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINK_STUBS, sizeof (GumCacheImageLinkStub));
  self->n_base_link_stubs = n_stubs;
  gum_metal_array_ensure_capacity (&self->far_targets, n_stubs);
  for (i = 0; i != n_stubs; i++)
  {
    GumCacheImageFarTarget * target =
        gum_metal_array_append (&self->far_targets);

    target->key = gum_cache_image_far_target_make (
        gum_cache_image_builder_find_span (self, stubs[i].offset),
        stubs[i].target);
    target->offset = stubs[i].offset;
    target->literal = G_MAXUINT32;
    target->flags = GUM_FAR_TARGET_EXISTING;
  }

  self->code_size = header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;
  self->n_blocks = self->n_base_blocks;
  self->n_ic_tables = header->n_ic_tables;
  self->n_excluded_calls = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS, sizeof (GumCachedExcludedCall));
  self->cache_data_size =
      header->sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].size;
  self->ic_table_cursor = self->n_ic_tables;
  self->excluded_call_cursor = self->n_excluded_calls;
  self->cache_data_cursor = self->cache_data_size;

  for (i = 0; i != base->n_killed_keys; i++)
  {
    guint32 index;

    if (gum_cache_image_builder_find_base_block (self, base->killed_keys[i],
        &index))
    {
      self->base_dead[index] = TRUE;
    }
  }

  return TRUE;
}

static void
gum_cache_image_builder_adopt_table (GumCacheImageBuilder * self,
                                     GumMetalArray * array,
                                     GumCacheImageSectionId id)
{
  const GumCacheImageSection * section = &self->base->sections[id];

  gum_metal_array_ensure_capacity (array,
      section->size / array->element_size);
  memcpy (array->data, _gum_cache_image_section_data (self->base, id),
      section->size);
  array->length = section->size / array->element_size;
}

static void
_gum_cache_image_write_templates (const GumCacheRecipe * recipe,
                                  GumCacheImageTemplates * templates)
{
  gum_cache_image_write_helpers (recipe, templates);
  gum_cache_image_write_far_link_stub (recipe, templates);
  gum_cache_image_write_late_link_stub (recipe, templates);
}

static void
gum_cache_image_write_helpers (const GumCacheRecipe * recipe,
                               GumCacheImageTemplates * templates)
{
  GumMetalArray * code = &templates->helpers_code;
  GumMetalArray references;
  GumArm64Writer cw;

  gum_metal_array_init (&references, sizeof (GumArm64Reference));

  gum_metal_array_ensure_capacity (code, 2 * GUM_CACHE_IMAGE_PAGE_SIZE);
  memset (code->data, 0, 2 * GUM_CACHE_IMAGE_PAGE_SIZE);
  gum_arm64_writer_init (&cw, code->data);
  cw.pc = 0;
  cw.call_addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;
  cw.literal_pool = (guint8 *) code->data + GUM_CACHE_IMAGE_PAGE_SIZE;
  cw.literal_pool_pc = GUM_CACHE_IMAGE_PAGE_SIZE;
  cw.reference_log = &references;

  templates->helpers[GUM_HELPER_PROLOG_MINIMAL] = gum_arm64_writer_offset (&cw);
  gum_write_prolog_helper (GUM_PROLOG_MINIMAL, &cw);

  templates->helpers[GUM_HELPER_EPILOG_MINIMAL] = gum_arm64_writer_offset (&cw);
  gum_write_epilog_helper (GUM_PROLOG_MINIMAL, &cw);

  templates->helpers[GUM_HELPER_PROLOG_FULL] = gum_arm64_writer_offset (&cw);
  gum_write_prolog_helper (GUM_PROLOG_FULL, &cw);

  templates->helpers[GUM_HELPER_EPILOG_FULL] = gum_arm64_writer_offset (&cw);
  gum_write_epilog_helper (GUM_PROLOG_FULL, &cw);

  templates->helpers[GUM_HELPER_INVALIDATOR] = gum_arm64_writer_offset (&cw);
  gum_cache_image_write_invalidator (recipe, templates, &cw);
  templates->helpers_literals = GUM_CACHE_IMAGE_PAGE_SIZE;
  gum_arm64_writer_flush (&cw);

  code->length = (guint8 *) cw.literal_pool - (guint8 *) code->data;

  gum_append_code_references (&templates->helper_references, &references);

  cw.reference_log = NULL;
  gum_arm64_writer_clear (&cw);
  gum_metal_array_free (&references);
}

static void
gum_cache_image_write_invalidator (const GumCacheRecipe * recipe,
                                   const GumCacheImageTemplates * templates,
                                   GumArm64Writer * cw)
{
  const GumExecCtxSlotLayout * layout = &recipe->exec_ctx_slot_layout;

  gum_write_far_entry (cw);

  gum_write_load_ctx_from_slot (layout, cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));

  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, ARM64_REG_X22);
  gum_write_load_ctx_from_slot (layout, cw, ARM64_REG_X22);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X22,
      gum_scratch_shadow_offset (ARM64_REG_X22));

  gum_write_load_ctx_from_slot (layout, cw, ARM64_REG_X21);
  gum_write_prolog_with_helper (
      GSIZE_TO_POINTER (templates->helpers[GUM_HELPER_PROLOG_MINIMAL]), TRUE,
      cw);

  gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  gum_arm64_writer_put_call_address_with_arguments (cw,
      _gum_stalker_get_recompile_impl (), 2,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_REGISTER, ARM64_REG_X17);

  gum_write_pop_prolog_frame (
      GSIZE_TO_POINTER (templates->helpers[GUM_HELPER_EPILOG_MINIMAL]), cw);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, resume_at));
  gum_write_restore_prolog_scratch_regs (cw);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_cache_image_write_far_link_stub (const GumCacheRecipe * recipe,
                                     GumCacheImageTemplates * templates)
{
  const GumExecCtxSlotLayout * layout = &recipe->exec_ctx_slot_layout;
  GumCacheImageStubTemplates * stubs = &templates->stubs;
  GumArm64Writer cw;

  gum_arm64_writer_init (&cw, stubs->far_link_stub);
  cw.pc = 0;

  gum_write_load_ctx_from_slot (layout, &cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
  stubs->far_link_stub_reference = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_put_instruction (&cw, GUM_ADRP_X17);
  gum_arm64_writer_put_instruction (&cw, GUM_LDR_X17_X17_OFFSET);
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X17,
      0);
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X17);
  gum_arm64_writer_flush (&cw);

  templates->far_link_stub_size =
      GUM_ALIGN_SIZE (gum_arm64_writer_offset (&cw), GUM_CACHE_SLOT_SIZE);

  gum_arm64_writer_clear (&cw);
}

static void
gum_cache_image_write_late_link_stub (const GumCacheRecipe * recipe,
                                      GumCacheImageTemplates * templates)
{
  const GumExecCtxSlotLayout * layout = &recipe->exec_ctx_slot_layout;
  GumCacheImageStubTemplates * stubs = &templates->stubs;
  GumArm64Writer cw;
  gconstpointer unresolved;

  gum_arm64_writer_init (&cw, stubs->late_link_stub);
  cw.pc = 0;
  unresolved = cw.code + 1;

  gum_write_load_ctx_from_slot (layout, &cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  stubs->late_link_stub_cell_load = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_put_instruction (&cw, GUM_LDR_X16_LITERAL);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X16, unresolved);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X16);

  gum_arm64_writer_put_label (&cw, unresolved);
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
  stubs->late_link_stub_miss = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_put_instruction (&cw, GUM_B_IMM);
  gum_arm64_writer_flush (&cw);

  templates->late_link_stub_size = gum_arm64_writer_offset (&cw);

  gum_arm64_writer_clear (&cw);
}

static gboolean
gum_cache_image_builder_note_invalidator_literal (GumCacheImageBuilder * self)
{
  const GumMetalArray * references = &self->templates.helper_references;
  const GumAddress value = _gum_stalker_get_recompile_impl ();
  gboolean found;
  guint i;

  if (!gum_cache_image_builder_map_unit (self, self->recipe->libgum_id,
      &self->libgum_unit))
  {
    return FALSE;
  }

  found = FALSE;
  for (i = 0; i != references->length; i++)
  {
    const GumCodeReference * reference =
        gum_metal_array_element_at ((GumMetalArray *) references, i);

    if (reference->kind != GUM_CODE_REFERENCE_ADDRESS)
      continue;

    if (found || reference->target != value)
      return FALSE;

    self->invalidator_literal = reference->field;
    self->invalidator_literal_kind = GUM_CACHE_SLOT_KIND (
        GUM_CACHED_FIXUP_TARGET_IMAGE,
        (gum_strip_code_address (value) != value)
          ? GUM_CACHED_FIXUP_FORM_SIGNED_SLOT
          : GUM_CACHED_FIXUP_FORM_SLOT);
    self->invalidator_literal_value = self->recipe->recompile_impl_offset;
    found = TRUE;
  }

  return found;
}

static gboolean
gum_cache_image_builder_matches_base (GumCacheImageBuilder * self)
{
  const GumCacheImageHeader * base = self->base;

  const GumCacheImageTemplates * templates = &self->templates;

  return memcmp (base->helpers, templates->helpers,
        sizeof (templates->helpers)) == 0 &&
      base->helpers_size == templates->helpers_code.length &&
      base->helpers_literals == templates->helpers_literals &&
      base->invalidator_literal == self->invalidator_literal &&
      base->far_link_stub_size == templates->far_link_stub_size &&
      memcmp (
        _gum_cache_image_section_data (base, GUM_CACHE_IMAGE_SECTION_CODE),
        templates->helpers_code.data, self->invalidator_literal) == 0;
}

static gboolean
gum_cache_image_builder_map_unit (GumCacheImageBuilder * self,
                                  const guint8 * id,
                                  guint * index)
{
  if (gum_cache_image_builder_find_unit (self, id, index))
    return TRUE;

  if (self->unit_ids.length == GUM_CACHE_IMAGE_MAX_UNITS)
    return FALSE;

  *index = self->unit_ids.length;
  memcpy (gum_metal_array_append (&self->unit_ids), id,
      GUM_STALKER_CACHE_UNIT_ID_SIZE);

  return TRUE;
}

static gboolean
gum_cache_image_builder_find_unit (GumCacheImageBuilder * self,
                                   const guint8 * id,
                                   guint * index)
{
  guint i;

  for (i = 0; i != self->unit_ids.length; i++)
  {
    if (memcmp (gum_metal_array_element_at (&self->unit_ids, i), id,
        GUM_STALKER_CACHE_UNIT_ID_SIZE) == 0)
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static void
gum_cache_image_builder_plan_block (GumCacheImageBuilder * self,
                                    const GumStalkerCacheEntry * entry)
{
  GumCacheImagePlan plan;

  memset (&plan, 0, sizeof (plan));
  plan.real_offset = entry->key;
  plan.checksum = entry->checksum;
  plan.unit_mask = G_GUINT64_CONSTANT (1) << self->libgum_unit;

  if (entry->key > G_MAXUINT32 ||
      !_gum_cached_block_parse (&plan.cached, entry->data, entry->size) ||
      !_gum_cached_block_is_well_formed (&plan.cached) ||
      !gum_cache_image_builder_accepts_fixups (self, &plan.cached) ||
      !gum_cache_image_builder_map_units (self, &plan) ||
      !gum_cache_image_builder_map_regions (self, &plan))
  {
    _gum_stalker_cache_image_add_manifest_entry (self->image, entry->key,
        entry->checksum, TRUE);
    return;
  }

  gum_cache_image_builder_note_region_extents (self, &plan);

  plan.included = TRUE;

  *((GumCacheImagePlan *) gum_metal_array_append (&self->plans)) = plan;
}

static gboolean
gum_cache_image_builder_accepts_fixups (GumCacheImageBuilder * self,
                                        const GumCachedBlock * cached)
{
  const GumCachedBlockHeader * header = cached->header;
  guint32 part_sizes[GUM_N_CODE_PARTS];
  guint i;

  part_sizes[GUM_CODE_PART_FAST] = header->code_size;
  part_sizes[GUM_CODE_PART_SLOW] = header->slow_size;
  part_sizes[GUM_CODE_PART_POOL] = header->pool_size;

  for (i = 0; i != header->n_fixups; i++)
  {
    const GumCachedFixup * fixup = &cached->fixups[i];
    const gboolean is_slot = _gum_cached_fixup_is_slot (fixup);
    gboolean valid;
    guint32 part_size, field_size, field_alignment;

    switch (fixup->target)
    {
      case GUM_CACHED_FIXUP_TARGET_BLOCK:
        valid = fixup->value <= sizeof (GumExecBlock);
        break;
      case GUM_CACHED_FIXUP_TARGET_IC:
        valid = fixup->arg < header->n_ic_tables &&
            fixup->value <= self->ic_size;
        break;
      case GUM_CACHED_FIXUP_TARGET_CODE:
        valid = fixup->arg < GUM_N_CODE_PARTS &&
            fixup->value <= part_sizes[fixup->arg];
        break;
      case GUM_CACHED_FIXUP_TARGET_IMAGE:
        valid = is_slot && fixup->arg < header->n_units;
        break;
      case GUM_CACHED_FIXUP_TARGET_REGION:
        valid = is_slot && fixup->arg < header->n_regions;
        break;
      case GUM_CACHED_FIXUP_TARGET_USER_DATA:
        valid = TRUE;
        break;
      case GUM_CACHED_FIXUP_TARGET_HELPER:
        valid = fixup->arg < GUM_STALKER_N_HELPERS;
        break;
      default:
        valid = FALSE;
        break;
    }
    if (!valid || !_gum_cached_fixup_form_suits_target (fixup) ||
        fixup->part >= GUM_N_CODE_PARTS)
    {
      return FALSE;
    }

    part_size = part_sizes[fixup->part];
    field_size = _gum_cached_fixup_measure (fixup);
    field_alignment = is_slot
        ? GUM_STALKER_SLOT_ALIGNMENT
        : GUM_STALKER_CODE_ALIGNMENT;
    if (field_size == 0 ||
        fixup->offset % field_alignment != 0 ||
        fixup->offset > part_size ||
        part_size - fixup->offset < field_size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_cache_image_builder_map_units (GumCacheImageBuilder * self,
                                   GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  guint i;

  for (i = 0; i != cached->header->n_units; i++)
  {
    guint index;

    if (!gum_cache_image_builder_map_unit (self,
        cached->unit_ids + (i * GUM_STALKER_CACHE_UNIT_ID_SIZE), &index))
    {
      return FALSE;
    }

    plan->units[i] = index;
    plan->unit_mask |= G_GUINT64_CONSTANT (1) << index;
  }

  return TRUE;
}

static gboolean
gum_cache_image_builder_map_regions (GumCacheImageBuilder * self,
                                     GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  const gchar * name = cached->region_names;
  const gchar * end = name + cached->header->region_names_size;
  guint i;

  for (i = 0; i != cached->header->n_regions; i++)
  {
    gsize length;
    guint j;

    length = strnlen (name, end - name);
    if (length == (gsize) (end - name))
      return FALSE;

    for (j = 0; j != self->region_names.length; j++)
    {
      if (strcmp (*((const gchar **) gum_metal_array_element_at (
          &self->region_names, j)), name) == 0)
      {
        break;
      }
    }

    if (j == self->region_names.length)
    {
      if (j == GUM_CACHE_IMAGE_MAX_REGIONS)
        return FALSE;
      *((const gchar **) gum_metal_array_append (&self->region_names)) = name;
    }

    plan->regions[i] = j;
    plan->region_mask |= G_GUINT64_CONSTANT (1) << j;

    name += length + 1;
  }

  return TRUE;
}

static void
gum_cache_image_builder_note_region_extents (GumCacheImageBuilder * self,
                                             const GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  guint i;

  for (i = 0; i != cached->header->n_fixups; i++)
  {
    const GumCachedFixup * fixup = &cached->fixups[i];
    guint64 * extent;

    if (fixup->target != GUM_CACHED_FIXUP_TARGET_REGION ||
        !_gum_cached_fixup_is_slot (fixup))
    {
      continue;
    }

    extent = &self->region_extents[plan->regions[fixup->arg]];
    *extent = MAX (*extent, fixup->value);
  }
}

static void
gum_cache_image_builder_revise_base (GumCacheImageBuilder * self)
{
  const GumCacheImageHeader * header = self->base;
  const GumCacheImageLink * links;
  const GumCacheImageLateLink * late_links;
  guint n, i;

  links = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LINKS);
  n = _gum_cache_image_section_length (header, GUM_CACHE_IMAGE_SECTION_LINKS,
      sizeof (GumCacheImageLink));
  gum_metal_array_ensure_capacity (&self->links, n);
  for (i = 0; i != n; i++)
  {
    if (self->base_dead[links[i].source])
      continue;

    *((GumCacheImageLink *) gum_metal_array_append (&self->links)) = links[i];
  }

  late_links = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS);
  n = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (GumCacheImageLateLink));
  gum_metal_array_ensure_capacity (&self->late_links, n);
  for (i = 0; i != n; i++)
  {
    if (self->base_dead[late_links[i].source])
      continue;

    *((GumCacheImageLateLink *) gum_metal_array_append (&self->late_links)) =
        late_links[i];
  }
}

static GumCacheImageLinkRequest *
gum_cache_image_builder_request_link (GumCacheImageBuilder * self,
                                      guint32 source,
                                      guint32 field,
                                      guint64 target_offset,
                                      guint plan,
                                      guint span)
{
  GumCacheImageLinkRequest * request;

  request = gum_metal_array_append (&self->link_requests);
  request->source = source;
  request->field = field;
  request->target_offset = target_offset;
  request->plan = plan;
  request->span = span;
  request->late_index = G_MAXUINT32;

  return request;
}

static void
gum_cache_image_builder_sort_plans (GumCacheImageBuilder * self)
{
  guint i;

  gum_metal_array_ensure_capacity (&self->lookup, self->plans.length);

  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan =
        gum_metal_array_element_at (&self->plans, i);
    GumCacheImageLookupEntry * entry;

    if (!plan->included)
      continue;

    entry = gum_metal_array_append (&self->lookup);
    entry->real_offset = plan->real_offset;
    entry->block = i;
  }

  qsort (self->lookup.data, self->lookup.length,
      sizeof (GumCacheImageLookupEntry), gum_compare_lookup_entries);
}

static gint
gum_compare_lookup_entries (gconstpointer a,
                            gconstpointer b)
{
  const GumCacheImageLookupEntry * entry_a = a;
  const GumCacheImageLookupEntry * entry_b = b;

  if (entry_a->real_offset < entry_b->real_offset)
    return -1;
  if (entry_a->real_offset > entry_b->real_offset)
    return 1;
  return 0;
}

static void
gum_cache_image_builder_flag_late_sites (GumCacheImageBuilder * self)
{
  guint i, j;

  if (!self->links_enabled)
    return;

  for (i = 0; i != self->plans.length; i++)
  {
    GumCacheImagePlan * plan = gum_metal_array_element_at (&self->plans, i);
    const GumCachedBlock * cached = &plan->cached;

    plan->first_late_flag = self->late_flags.length;

    for (j = 0; j != cached->header->n_links; j++)
    {
      const GumCachedLink * link = &cached->links[j];
      guint8 * flag = gum_metal_array_append (&self->late_flags);
      guint32 index;

      *flag = plan->units[link->target_unit] != self->own_unit ||
          (gum_cache_image_builder_find_plan (self, link->target_offset) ==
            NULL &&
          !gum_cache_image_builder_find_base_block (self, link->target_offset,
            &index));
      plan->n_late_sites += *flag;
    }
  }
}

static void
gum_cache_image_builder_lay_out (GumCacheImageBuilder * self)
{
  GumCacheImageChunk * chunk;
  guint i, part;

  chunk = NULL;
  for (i = 0; i != self->lookup.length; i++)
  {
    const GumCacheImageLookupEntry * entry =
        gum_metal_array_element_at (&self->lookup, i);
    GumCacheImagePlan * plan =
        gum_metal_array_element_at (&self->plans, entry->block);
    const GumCachedBlockHeader * header = plan->cached.header;
    guint32 sizes[GUM_N_CODE_PARTS];

    sizes[GUM_CODE_PART_FAST] = GUM_STALKER_TRAMPOLINE_SIZE +
        header->code_size +
        GUM_ALIGN_SIZE (header->real_size, GUM_STALKER_CODE_ALIGNMENT) +
        (plan->n_late_sites * self->templates.late_link_stub_size);
    sizes[GUM_CODE_PART_SLOW] = header->slow_size;
    sizes[GUM_CODE_PART_POOL] = GUM_CACHE_SLOT_SIZE +
        GUM_ALIGN_SIZE (header->pool_size, GUM_STALKER_SLOT_ALIGNMENT) +
        (plan->n_late_sites * GUM_CACHE_SLOT_SIZE);

    if (chunk != NULL &&
        !gum_cache_image_builder_chunk_can_take (self, chunk, plan, sizes))
    {
      gum_cache_image_builder_close_chunk (self, chunk);
      chunk = NULL;
    }

    if (chunk == NULL)
    {
      chunk = gum_cache_image_builder_open_chunk (self, plan, sizes);
      if (chunk == NULL)
      {
        plan->included = FALSE;
        continue;
      }
    }

    plan->span = self->spans.length - 1;
    self->span_stub_reserve +=
        gum_cache_image_builder_measure_far_link_stubs (self, plan, plan->span);
    plan->chunk = self->chunks.length - 1;
    for (part = 0; part != GUM_N_CODE_PARTS; part++)
    {
      plan->offsets[part] = chunk->sizes[part];
      chunk->sizes[part] += sizes[part];
    }
  }

  if (chunk != NULL)
    gum_cache_image_builder_close_chunk (self, chunk);

  for (i = 0; i != self->plans.length; i++)
  {
    GumCacheImagePlan * plan = gum_metal_array_element_at (&self->plans, i);

    if (plan->included)
      plan->included = gum_cache_image_builder_can_relocate (self, plan);
  }
}

static gboolean
gum_cache_image_builder_chunk_can_take (GumCacheImageBuilder * self,
                                        const GumCacheImageChunk * chunk,
                                        const GumCacheImagePlan * plan,
                                        const guint32 * sizes)
{
  const guint32 part_limits[GUM_N_CODE_PARTS] = {
    GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC,
    GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC,
    GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC,
  };
  const GumCacheImageSpan * span;
  guint32 grown[GUM_N_CODE_PARTS];
  guint part;

  for (part = 0; part != GUM_N_CODE_PARTS; part++)
  {
    grown[part] = chunk->sizes[part] + sizes[part];
    if (grown[part] > part_limits[part])
      return FALSE;
  }

  span = gum_metal_array_element_at (&self->spans, self->spans.length - 1);

  return (guint64) self->code_size +
      gum_cache_image_builder_measure_chunk (grown) +
      gum_cache_image_builder_measure_stub_area (self,
        (guint64) self->span_stub_reserve +
        gum_cache_image_builder_measure_far_link_stubs (self, plan,
          self->spans.length - 1)) <=
      (guint64) span->code_offset + self->recipe->image_span_size;
}

static GumCacheImageChunk *
gum_cache_image_builder_open_chunk (GumCacheImageBuilder * self,
                                    const GumCacheImagePlan * plan,
                                    const guint32 * sizes)
{
  guint64 chunk_size, span_end, stubs_size;
  GumCacheImageChunk * chunk;

  chunk_size = gum_cache_image_builder_measure_chunk (sizes);

  span_end = 0;
  stubs_size = 0;
  if (self->spans.length != 0)
  {
    const GumCacheImageSpan * span = gum_metal_array_element_at (&self->spans,
        self->spans.length - 1);

    span_end = (guint64) span->code_offset + self->recipe->image_span_size;
    stubs_size = (guint64) self->span_stub_reserve +
        gum_cache_image_builder_measure_far_link_stubs (self, plan,
          self->spans.length - 1);
  }

  if (self->code_size + chunk_size +
      gum_cache_image_builder_measure_stub_area (self, stubs_size) > span_end)
  {
    stubs_size = gum_cache_image_builder_measure_far_link_stubs (self, plan,
        self->spans.length);

    if (gum_cache_image_builder_measure_helpers (self) + chunk_size +
        gum_cache_image_builder_measure_stub_area (self, stubs_size) >
        self->recipe->image_span_size)
    {
      return NULL;
    }

    gum_cache_image_builder_open_span (self);
  }

  chunk = gum_metal_array_append (&self->chunks);
  memset (chunk, 0, sizeof (GumCacheImageChunk));

  return chunk;
}

static void
gum_cache_image_builder_open_span (GumCacheImageBuilder * self)
{
  GumCacheImageSpan * span;

  span = gum_metal_array_append (&self->spans);
  span->code_offset = self->code_size;
  span->code_size = gum_cache_image_builder_measure_helpers (self);

  self->code_size += span->code_size;
  self->span_stub_reserve = 0;
}

static guint32
gum_cache_image_builder_measure_far_link_stubs (GumCacheImageBuilder * self,
                                                const GumCacheImagePlan * plan,
                                                guint span)
{
  const GumCachedBlock * cached = &plan->cached;
  guint n_stubs, i;

  if (!self->links_enabled)
    return 0;

  n_stubs = 0;
  for (i = 0; i != cached->header->n_links; i++)
  {
    const GumCachedLink * link = &cached->links[i];
    const GumCacheImagePlan * target;
    guint32 index;

    if (plan->units[link->target_unit] != self->own_unit)
      continue;

    target = gum_cache_image_builder_find_plan (self, link->target_offset);
    if (target == NULL)
    {
      if (gum_cache_image_builder_find_base_block (self, link->target_offset,
            &index) &&
          gum_cache_image_builder_find_span (self,
            self->base_blocks[index].code_offset) != span)
      {
        n_stubs++;
      }
      continue;
    }

    if (target == plan)
      continue;

    if (target->real_offset < plan->real_offset &&
        (!target->included || target->span == span))
    {
      continue;
    }

    n_stubs++;
  }

  return n_stubs * self->templates.far_link_stub_size;
}

static guint64
gum_cache_image_builder_measure_stub_area (GumCacheImageBuilder * self,
                                           guint64 stubs_size)
{
  return GUM_ALIGN_SIZE (stubs_size, GUM_CACHE_IMAGE_PAGE_SIZE) +
      GUM_ALIGN_SIZE (stubs_size / self->templates.far_link_stub_size *
        GUM_CACHE_SLOT_SIZE, GUM_CACHE_IMAGE_PAGE_SIZE);
}

static void
gum_cache_image_builder_close_chunk (GumCacheImageBuilder * self,
                                     GumCacheImageChunk * chunk)
{
  const GumCodePart part_order[GUM_N_CODE_PARTS] = {
    GUM_CODE_PART_FAST,
    GUM_CODE_PART_POOL,
    GUM_CODE_PART_SLOW,
  };
  GumCacheImageSpan * span;
  guint part;

  for (part = 0; part != GUM_N_CODE_PARTS; part++)
  {
    GumCodePart id = part_order[part];

    chunk->bases[id] = self->code_size;
    self->code_size +=
        GUM_ALIGN_SIZE (chunk->sizes[id], GUM_CACHE_IMAGE_PAGE_SIZE);
  }

  span = gum_metal_array_element_at (&self->spans, self->spans.length - 1);
  span->code_size = self->code_size - span->code_offset;
}

static guint32
gum_cache_image_builder_measure_helpers (GumCacheImageBuilder * self)
{
  return GUM_ALIGN_SIZE (self->templates.helpers_code.length,
      GUM_CACHE_IMAGE_PAGE_SIZE);
}

static gboolean
gum_cache_image_builder_can_relocate (GumCacheImageBuilder * self,
                                      const GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  guint32 positions[GUM_N_CODE_PARTS];
  guint8 trampoline[GUM_STALKER_TRAMPOLINE_SIZE];
  guint32 field;
  guint i;

  gum_cache_image_builder_locate_parts (self, plan, positions);

  if (!_gum_cache_image_put_trampoline (&self->templates, trampoline,
      positions[GUM_CODE_PART_FAST] - GUM_STALKER_TRAMPOLINE_SIZE,
      positions[GUM_CODE_PART_POOL] - GUM_CACHE_SLOT_SIZE,
      gum_cache_image_builder_locate_helpers (self, plan->span)))
  {
    return FALSE;
  }

  for (i = 0; i != cached->header->n_fixups; i++)
  {
    const GumCachedFixup * fixup = &cached->fixups[i];

    if (_gum_cached_fixup_is_slot (fixup))
      continue;

    memcpy (&field, gum_cache_image_plan_get_source (plan, fixup->part) +
        fixup->offset, sizeof (field));
    if (!gum_cache_image_builder_relocate (self, plan, positions, fixup,
        (guint8 *) &field))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static void
gum_cache_image_builder_locate_parts (GumCacheImageBuilder * self,
                                      const GumCacheImagePlan * plan,
                                      guint32 * positions)
{
  const GumCacheImageChunk * chunk =
      gum_metal_array_element_at (&self->chunks, plan->chunk);

  positions[GUM_CODE_PART_FAST] = chunk->bases[GUM_CODE_PART_FAST] +
      plan->offsets[GUM_CODE_PART_FAST] + GUM_STALKER_TRAMPOLINE_SIZE;
  positions[GUM_CODE_PART_SLOW] = chunk->bases[GUM_CODE_PART_SLOW] +
      plan->offsets[GUM_CODE_PART_SLOW];
  positions[GUM_CODE_PART_POOL] = chunk->bases[GUM_CODE_PART_POOL] +
      plan->offsets[GUM_CODE_PART_POOL] + GUM_CACHE_SLOT_SIZE;
}

static guint32
gum_cache_image_builder_locate_helper (GumCacheImageBuilder * self,
                                       guint span,
                                       guint helper)
{
  return gum_cache_image_builder_locate_helpers (self, span) +
      self->templates.helpers[helper];
}

static guint32
gum_cache_image_builder_locate_helpers (GumCacheImageBuilder * self,
                                        guint span)
{
  const GumCacheImageSpan * entry =
      gum_metal_array_element_at (&self->spans, span);

  return entry->code_offset;
}

static gboolean
gum_cache_image_builder_relocate (GumCacheImageBuilder * self,
                                  const GumCacheImagePlan * plan,
                                  const guint32 * positions,
                                  const GumCachedFixup * fixup,
                                  guint8 * field)
{
  GumAddress target = (fixup->target == GUM_CACHED_FIXUP_TARGET_CODE)
      ? positions[fixup->arg] + fixup->value
      : gum_cache_image_builder_locate_helper (self, plan->span, fixup->arg);

  return _gum_stalker_apply_fixup_form (fixup->form, field,
      positions[fixup->part] + fixup->offset, target);
}

static void
gum_cache_image_builder_index_blocks (GumCacheImageBuilder * self)
{
  GumCacheImagePlan * plans = self->plans.data;
  GumCacheImageLookupEntry * lookup = self->lookup.data;
  guint i, n;

  for (i = 0; i != self->plans.length; i++)
  {
    if (plans[i].included)
      plans[i].index = self->n_blocks++;
  }

  n = 0;
  for (i = 0; i != self->lookup.length; i++)
  {
    if (plans[lookup[i].block].included)
      lookup[n++] = lookup[i];
  }
  self->lookup.length = n;
}

static void
gum_cache_image_builder_group_data (GumCacheImageBuilder * self)
{
  GumCacheImageDataGroup * group;
  guint64 group_size;
  guint32 n_ic_tables;
  guint i;

  group = NULL;
  group_size = 0;
  if (self->data_groups.length != 0)
  {
    group = gum_metal_array_element_at (&self->data_groups,
        self->data_groups.length - 1);
    group_size = ((guint64) group->n_blocks * sizeof (GumExecBlock)) +
        ((guint64) group->n_ic_tables * self->ic_size);
  }
  n_ic_tables = self->n_ic_tables;

  for (i = 0; i != self->plans.length; i++)
  {
    GumCacheImagePlan * plan = gum_metal_array_element_at (&self->plans, i);
    const GumCachedBlockHeader * header = plan->cached.header;
    guint64 size;

    if (!plan->included)
      continue;

    size = sizeof (GumExecBlock) +
        ((guint64) header->n_ic_tables * self->ic_size);

    if (group == NULL ||
        group_size + size > self->recipe->image_data_group_size)
    {
      group = gum_metal_array_append (&self->data_groups);
      group->first_block = plan->index;
      group->n_blocks = 0;
      group->first_ic_table = n_ic_tables;
      group->n_ic_tables = 0;
      group_size = 0;
    }

    plan->data_group = self->data_groups.length - 1;
    group->n_blocks++;
    group->n_ic_tables += header->n_ic_tables;
    group_size += size;
    n_ic_tables += header->n_ic_tables;
  }
}

static void
gum_cache_image_builder_request_links (GumCacheImageBuilder * self)
{
  const guint8 * late_flags = self->late_flags.data;
  guint i, j;

  if (!self->links_enabled)
    return;

  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan =
        gum_metal_array_element_at (&self->plans, i);
    const GumCachedBlock * cached = &plan->cached;
    const GumCachedBlockHeader * header = cached->header;
    guint32 n_late;

    if (!plan->included)
      continue;

    n_late = 0;
    for (j = 0; j != header->n_links; j++)
    {
      const GumCachedLink * link = &cached->links[j];
      GumCacheImageLinkRequest * request;

      request = gum_cache_image_builder_request_link (self, plan->index,
          link->code_offset,
          (plan->units[link->target_unit] == self->own_unit)
            ? link->target_offset
            : G_MAXUINT32,
          i, plan->span);

      if (late_flags[plan->first_late_flag + j])
        request->late_index = n_late++;
    }
  }
}

static void
gum_cache_image_builder_plan_far_links (GumCacheImageBuilder * self)
{
  const GumCacheImageLinkRequest * requests = self->link_requests.data;
  GumCacheImageFarTarget * targets;
  guint n, i;

  for (i = 0; i != self->link_requests.length; i++)
  {
    const GumCacheImageLinkRequest * request = &requests[i];
    GumCacheImageTarget target;
    GumCacheImageFarTarget * far_target;

    if (request->late_index != G_MAXUINT32 ||
        !gum_cache_image_builder_find_target (self, request->target_offset,
          &target) ||
        target.span == request->span)
    {
      continue;
    }

    far_target = gum_metal_array_append (&self->far_targets);
    far_target->key =
        gum_cache_image_far_target_make (request->span, target.index);
    far_target->offset = G_MAXUINT32;
    far_target->literal = G_MAXUINT32;
    far_target->flags = (request->plan != G_MAXUINT)
        ? GUM_FAR_TARGET_REQUIRED
        : 0;
  }

  targets = self->far_targets.data;
  qsort (targets, self->far_targets.length, sizeof (GumCacheImageFarTarget),
      gum_compare_far_targets);

  n = 0;
  for (i = 0; i != self->far_targets.length; i++)
  {
    GumCacheImageFarTarget * target = &targets[i];

    if (n != 0 && target->key == targets[n - 1].key)
    {
      targets[n - 1].flags |= target->flags;
      continue;
    }

    targets[n++] = *target;
  }
  self->far_targets.length = n;
}

static gint
gum_compare_far_targets (gconstpointer a,
                         gconstpointer b)
{
  const GumCacheImageFarTarget * target_a = a;
  const GumCacheImageFarTarget * target_b = b;

  if (target_a->key < target_b->key)
    return -1;
  if (target_a->key > target_b->key)
    return 1;
  return target_b->flags - target_a->flags;
}

static void
gum_cache_image_builder_place_far_link_stubs (GumCacheImageBuilder * self)
{
  GumCacheImageSpan * spans = self->spans.data;
  GumCacheImageChunk * chunks = self->chunks.data;
  GumCacheImageFarTarget * targets = self->far_targets.data;
  guint32 delta;
  guint chunk_index, target_index, i, part;

  delta = 0;
  chunk_index = self->n_base_chunks;
  target_index = 0;

  for (i = 0; i != self->spans.length; i++)
  {
    GumCacheImageSpan * span = &spans[i];
    const guint32 span_end = span->code_offset + span->code_size;
    guint first_target, n_stubs;
    guint32 stubs_offset, stubs_size, literals_offset, literals_size;

    first_target = target_index;
    while (target_index != self->far_targets.length &&
        gum_cache_image_far_target_get_span (targets[target_index].key) == i)
    {
      target_index++;
    }

    if (i < self->first_open_span)
      continue;

    for (; chunk_index != self->chunks.length &&
        chunks[chunk_index].bases[GUM_CODE_PART_FAST] < span_end;
        chunk_index++)
    {
      for (part = 0; part != GUM_N_CODE_PARTS; part++)
        chunks[chunk_index].bases[part] += delta;
    }

    span->code_offset += delta;

    n_stubs = gum_cache_image_builder_append_stubs (self, span,
        targets + first_target, target_index - first_target,
        GUM_FAR_TARGET_REQUIRED, 0);
    n_stubs = gum_cache_image_builder_append_stubs (self, span,
        targets + first_target, target_index - first_target, 0, n_stubs);
    if (n_stubs == 0)
      continue;

    stubs_offset = span->code_offset + span->code_size;
    stubs_size = GUM_ALIGN_SIZE (
        n_stubs * self->templates.far_link_stub_size,
        GUM_CACHE_IMAGE_PAGE_SIZE);
    literals_offset = stubs_offset + stubs_size;
    literals_size = GUM_ALIGN_SIZE (n_stubs * GUM_CACHE_SLOT_SIZE,
        GUM_CACHE_IMAGE_PAGE_SIZE);

    gum_cache_image_builder_assign_stub_literals (self,
        targets + first_target, target_index - first_target, stubs_offset,
        literals_offset);
    gum_cache_image_builder_add_data_run (self, literals_offset,
        literals_size);

    span->code_size += stubs_size + literals_size;
    delta += stubs_size + literals_size;
  }

  self->code_size += delta;
}

static void
gum_cache_image_builder_assign_stub_literals (GumCacheImageBuilder * self,
                                              GumCacheImageFarTarget * targets,
                                              guint n_targets,
                                              guint32 stubs_offset,
                                              guint32 literals_offset)
{
  guint i;

  for (i = 0; i != n_targets; i++)
  {
    GumCacheImageFarTarget * target = &targets[i];

    if (!gum_cache_image_far_target_is_new (target))
      continue;

    target->literal = literals_offset + ((target->offset - stubs_offset) /
        self->templates.far_link_stub_size * GUM_CACHE_SLOT_SIZE);
  }
}

static guint
gum_cache_image_builder_append_stubs (GumCacheImageBuilder * self,
                                      const GumCacheImageSpan * span,
                                      GumCacheImageFarTarget * targets,
                                      guint n_targets,
                                      GumCacheImageFarTargetFlags flags,
                                      guint n_stubs)
{
  const guint32 stubs_offset = span->code_offset + span->code_size;
  guint i;

  for (i = 0; i != n_targets; i++)
  {
    GumCacheImageFarTarget * target = &targets[i];

    if (target->offset != G_MAXUINT32 ||
        (target->flags & GUM_FAR_TARGET_REQUIRED) != flags)
    {
      continue;
    }

    if (flags == 0 &&
        (guint64) span->code_size + gum_cache_image_builder_measure_stub_area (
          self,
          (guint64) (n_stubs + 1) * self->templates.far_link_stub_size) >
        self->recipe->image_span_size)
    {
      continue;
    }

    target->offset = stubs_offset +
        (n_stubs * self->templates.far_link_stub_size);
    n_stubs++;
  }

  return n_stubs;
}

static void
gum_cache_image_builder_resolve_links (GumCacheImageBuilder * self)
{
  const GumCacheImageLinkRequest * requests = self->link_requests.data;
  GumCacheImageLateLink * late_links;
  guint i;

  gum_metal_array_ensure_capacity (&self->links,
      self->links.length + self->link_requests.length);

  late_links = self->late_links.data;
  for (i = 0; i != self->late_links.length; i++)
  {
    GumCacheImageLateLink * late = &late_links[i];
    GumCacheImageTarget target;

    late->target = gum_cache_image_builder_find_target (self,
          late->target_offset, &target)
        ? target.index
        : G_MAXUINT32;
  }

  for (i = 0; i != self->link_requests.length; i++)
  {
    const GumCacheImageLinkRequest * request = &requests[i];
    guint32 field, destination;
    GumCacheImageTarget target;
    GumCacheImageLink * resolved;

    field = request->field;
    if (request->plan != G_MAXUINT)
    {
      const GumCacheImagePlan * plan =
          gum_metal_array_element_at (&self->plans, request->plan);
      guint32 positions[GUM_N_CODE_PARTS];

      gum_cache_image_builder_locate_parts (self, plan, positions);
      field += positions[GUM_CODE_PART_FAST];

      if (request->late_index != G_MAXUINT32)
      {
        gum_cache_image_builder_add_late_link (self, request, plan,
            positions, field);
        continue;
      }
    }

    if (!gum_cache_image_builder_find_target (self, request->target_offset,
        &target))
    {
      continue;
    }

    if (target.span == request->span)
    {
      destination = target.position + GUM_STALKER_BODY_OFFSET;
    }
    else
    {
      const GumCacheImageFarTarget * stub =
          gum_cache_image_builder_find_far_target (self,
            gum_cache_image_far_target_make (request->span, target.index));

      if (stub->offset == G_MAXUINT32)
        continue;

      destination = stub->offset;
    }

    if (!_gum_stalker_can_jump (field, destination))
      continue;

    resolved = gum_metal_array_append (&self->links);
    resolved->field = field;
    resolved->original = _gum_stalker_encode_jump (field, destination);
    resolved->source = request->source;
    resolved->target = target.index;
  }

  qsort (self->links.data, self->links.length, sizeof (GumCacheImageLink),
      gum_compare_links);
  qsort (self->late_links.data, self->late_links.length,
      sizeof (GumCacheImageLateLink), _gum_cache_image_compare_late_links);
}

static void
gum_cache_image_builder_add_late_link (GumCacheImageBuilder * self,
                                       const GumCacheImageLinkRequest * request,
                                       const GumCacheImagePlan * plan,
                                       const guint32 * positions,
                                       guint32 field)
{
  const GumCachedBlockHeader * header = plan->cached.header;
  GumCacheImageLateLink * late;
  GumCacheImageLateLinkStub * stub;

  late = gum_metal_array_append (&self->late_links);
  late->source = request->source;
  late->field = field;
  late->cell = positions[GUM_CODE_PART_POOL] +
      GUM_ALIGN_SIZE (header->pool_size, GUM_STALKER_SLOT_ALIGNMENT) +
      (request->late_index * GUM_CACHE_SLOT_SIZE);
  late->target_offset = request->target_offset;
  late->target = G_MAXUINT32;

  stub = gum_metal_array_append (&self->late_link_stubs);
  stub->field = field;
  stub->stub = positions[GUM_CODE_PART_FAST] + header->code_size +
      GUM_ALIGN_SIZE (header->real_size, GUM_STALKER_CODE_ALIGNMENT) +
      (request->late_index * self->templates.late_link_stub_size);
  stub->cell = late->cell;
}

static gint
gum_compare_links (gconstpointer a,
                   gconstpointer b)
{
  const GumCacheImageLink * link_a = a;
  const GumCacheImageLink * link_b = b;

  if (link_a->source != link_b->source)
    return (link_a->source < link_b->source) ? -1 : 1;
  if (link_a->field != link_b->field)
    return (link_a->field < link_b->field) ? -1 : 1;
  return 0;
}

static gint
_gum_cache_image_compare_late_links (gconstpointer a,
                                     gconstpointer b)
{
  const GumCacheImageLateLink * link_a = a;
  const GumCacheImageLateLink * link_b = b;

  if (link_a->source != link_b->source)
    return (link_a->source < link_b->source) ? -1 : 1;
  if (link_a->field != link_b->field)
    return (link_a->field < link_b->field) ? -1 : 1;
  return 0;
}

static const GumCacheImageFarTarget *
gum_cache_image_builder_find_far_target (GumCacheImageBuilder * self,
                                         guint64 key)
{
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  guint low, high;

  low = 0;
  high = self->far_targets.length;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (targets[mid].key < key)
      low = mid + 1;
    else
      high = mid;
  }

  return &targets[low];
}

static gboolean
gum_cache_image_builder_find_target (GumCacheImageBuilder * self,
                                     guint64 real_offset,
                                     GumCacheImageTarget * target)
{
  const GumCacheImagePlan * plan;
  guint32 positions[GUM_N_CODE_PARTS];

  plan = gum_cache_image_builder_find_plan (self, real_offset);
  if (plan != NULL)
  {
    gum_cache_image_builder_locate_parts (self, plan, positions);

    target->index = plan->index;
    target->span = plan->span;
    target->position = positions[GUM_CODE_PART_FAST];

    return TRUE;
  }

  if (!gum_cache_image_builder_find_base_block (self, real_offset,
      &target->index))
  {
    return FALSE;
  }

  target->position = self->base_blocks[target->index].code_offset;
  target->span = gum_cache_image_builder_find_span (self, target->position);

  return TRUE;
}

static const GumCacheImagePlan *
gum_cache_image_builder_find_plan (GumCacheImageBuilder * self,
                                   guint64 real_offset)
{
  const GumCacheImageLookupEntry * entries = self->lookup.data;
  guint low, high;

  low = 0;
  high = self->lookup.length;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const GumCacheImageLookupEntry * entry = &entries[mid];

    if (entry->real_offset == real_offset)
      return gum_metal_array_element_at (&self->plans, entry->block);

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return NULL;
}

static gboolean
gum_cache_image_builder_find_base_block (GumCacheImageBuilder * self,
                                         guint64 real_offset,
                                         guint32 * index)
{
  const GumCacheImageLookupEntry * entries;
  guint low, high;

  if (self->base == NULL)
    return FALSE;

  entries = _gum_cache_image_section_data (self->base,
      GUM_CACHE_IMAGE_SECTION_LOOKUP);
  low = 0;
  high = _gum_cache_image_section_length (self->base,
      GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const GumCacheImageLookupEntry * entry = &entries[mid];

    if (entry->real_offset == real_offset)
    {
      *index = entry->block;
      return !self->base_dead[entry->block];
    }

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return FALSE;
}

static guint
gum_cache_image_builder_find_span (GumCacheImageBuilder * self,
                                   guint32 code_offset)
{
  const GumCacheImageSpan * spans = self->spans.data;
  guint i = self->spans.length - 1;

  while (code_offset < spans[i].code_offset)
    i--;

  return i;
}

static void
gum_cache_image_builder_count (GumCacheImageBuilder * self)
{
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  guint n_groups, i, j;

  self->n_slot_args =
      MAX (GUM_CACHE_IMAGE_MAX_UNITS, self->data_groups.length);
  n_groups = self->spans.length * GUM_CACHE_N_SLOT_KINDS * self->n_slot_args;
  self->slot_counts = gum_internal_calloc (n_groups, sizeof (guint32));
  self->slot_cursors = gum_internal_calloc (n_groups, sizeof (guint32));

  if (self->base != NULL)
  {
    const GumCacheImageSlotGroup * groups;
    guint n_base_groups;

    groups = _gum_cache_image_section_data (self->base,
        GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS);
    n_base_groups = _gum_cache_image_section_length (self->base,
        GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (GumCacheImageSlotGroup));
    for (i = 0; i != n_base_groups; i++)
    {
      self->slot_counts[gum_cache_image_builder_index_slot_group (self,
          groups[i].span, groups[i].kind, groups[i].arg)] +=
          groups[i].n_slots;
    }
  }

  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan =
        gum_metal_array_element_at (&self->plans, i);
    const GumCachedBlock * cached = &plan->cached;
    const GumCachedBlockHeader * header = cached->header;

    if (!plan->included)
      continue;

    self->n_ic_tables += header->n_ic_tables;
    self->n_excluded_calls += header->n_excluded_calls;
    self->cache_data_size += GUM_ALIGN_SIZE (header->cache_data_size, 8);

    self->slot_counts[gum_cache_image_builder_index_slot_group (self,
        plan->span, GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_BLOCK,
          GUM_CACHED_FIXUP_FORM_SLOT), plan->data_group)]++;

    for (j = 0; j != header->n_fixups; j++)
    {
      const GumCachedFixup * fixup = &cached->fixups[j];

      if (_gum_cached_block_owns_slot (cached, j))
      {
        self->slot_counts[gum_cache_image_builder_index_slot_group (self,
            plan->span, GUM_CACHE_SLOT_KIND (fixup->target, fixup->form),
            gum_cache_image_plan_map_arg (plan, fixup))]++;
      }
    }
  }

  for (i = self->n_base_spans; i != self->spans.length; i++)
  {
    self->slot_counts[gum_cache_image_builder_index_slot_group (self, i,
        self->invalidator_literal_kind, self->libgum_unit)]++;
  }

  for (i = 0; i != self->far_targets.length; i++)
  {
    const GumCacheImageFarTarget * target = &targets[i];

    if (!gum_cache_image_far_target_is_new (target))
      continue;

    self->slot_counts[gum_cache_image_builder_index_slot_group (self,
        gum_cache_image_far_target_get_span (target->key),
        GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_BLOCK,
          GUM_CACHED_FIXUP_FORM_SLOT),
        gum_cache_image_builder_find_data_group (self,
          gum_cache_image_far_target_get_block (target->key)))]++;
    self->n_link_stubs++;
  }

  self->n_link_stubs += self->n_base_link_stubs;

  for (i = 0; i != n_groups; i++)
  {
    guint32 count = self->slot_counts[i];

    if (count == 0)
      continue;

    self->slot_cursors[i] = self->n_slots;
    self->n_slot_groups++;
    self->n_slots += count;
  }
}

static void
gum_cache_image_builder_emit (GumCacheImageBuilder * self)
{
  GumStalkerCacheImage * image = self->image;
  guint32 region_names_size;
  guint i;
  GumCacheImageSection sections[GUM_CACHE_IMAGE_N_SECTIONS];
  guint32 offset;
  GumCacheImageHeader * header;
  const GumCacheImageTemplates * templates = &self->templates;
  guint8 * cursor;
  GumCacheImageSlotGroup * group;
  guint n_groups;
  const GumCacheImagePlan * plans;

  gum_cache_image_builder_collect_data_runs (self);

  region_names_size = 0;
  for (i = 0; i != self->region_names.length; i++)
  {
    region_names_size += strlen (*((const gchar **)
        gum_metal_array_element_at (&self->region_names, i))) + 1;
  }

  memset (sections, 0, sizeof (sections));

  sections[GUM_CACHE_IMAGE_SECTION_BLOCKS].size =
      self->n_blocks * sizeof (GumCacheImageBlock);
  sections[GUM_CACHE_IMAGE_SECTION_LOOKUP].size =
      (self->lookup.length + gum_cache_image_builder_count_base_lookup (self)) *
      sizeof (GumCacheImageLookupEntry);
  sections[GUM_CACHE_IMAGE_SECTION_SPANS].size =
      self->spans.length * sizeof (GumCacheImageSpan);
  sections[GUM_CACHE_IMAGE_SECTION_DATA_GROUPS].size =
      self->data_groups.length * sizeof (GumCacheImageDataGroup);
  sections[GUM_CACHE_IMAGE_SECTION_CHUNKS].size =
      self->chunks.length * sizeof (GumCacheImageChunk);
  sections[GUM_CACHE_IMAGE_SECTION_UNITS].size =
      self->unit_ids.length * GUM_STALKER_CACHE_UNIT_ID_SIZE;
  sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].size = region_names_size;
  sections[GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS].size =
      self->region_names.length * sizeof (guint64);
  sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size =
      self->n_excluded_calls * sizeof (GumCachedExcludedCall);
  sections[GUM_CACHE_IMAGE_SECTION_LINKS].size =
      self->links.length * sizeof (GumCacheImageLink);
  sections[GUM_CACHE_IMAGE_SECTION_LATE_LINKS].size =
      self->late_links.length * sizeof (GumCacheImageLateLink);
  sections[GUM_CACHE_IMAGE_SECTION_LINK_STUBS].size =
      self->n_link_stubs * sizeof (GumCacheImageLinkStub);
  sections[GUM_CACHE_IMAGE_SECTION_DATA_RUNS].size =
      self->data_runs.length * sizeof (GumCacheImageDataRun);
  sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].size = self->cache_data_size;
  sections[GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS].size =
      self->n_slot_groups * sizeof (GumCacheImageSlotGroup);
  sections[GUM_CACHE_IMAGE_SECTION_SLOTS].size =
      self->n_slots * sizeof (guint32);
  sections[GUM_CACHE_IMAGE_SECTION_CODE].size = self->code_size;

  offset = GUM_ALIGN_SIZE (sizeof (GumCacheImageHeader),
      GUM_CACHE_IMAGE_PAGE_SIZE);
  sections[GUM_CACHE_IMAGE_SECTION_CODE].offset = offset;
  offset += self->code_size;
  for (i = 0; i != GUM_CACHE_IMAGE_SECTION_CODE; i++)
  {
    sections[i].offset = offset;
    offset += GUM_ALIGN_SIZE (sections[i].size, 8);
  }

  gum_metal_array_ensure_capacity (&image->payload, offset);
  image->payload.length = offset;
  memset (image->payload.data, 0, offset);

  header = image->payload.data;
  header->magic = GUM_CACHE_IMAGE_MAGIC;
  header->format_version = GUM_CACHE_IMAGE_FORMAT_VERSION;
  header->code_version = GUM_STALKER_CODE_VERSION;
  header->page_size = GUM_CACHE_IMAGE_PAGE_SIZE;
  memcpy (header->helpers, templates->helpers, sizeof (header->helpers));
  header->helpers_size = templates->helpers_code.length;
  header->helpers_literals = templates->helpers_literals;
  header->invalidator_literal = self->invalidator_literal;
  header->far_link_stub_size = templates->far_link_stub_size;
  header->n_ic_tables = self->n_ic_tables;
  memcpy (header->sections, sections, sizeof (header->sections));

  self->payload = image->payload.data;
  self->header = header;

  if (self->base != NULL)
    gum_cache_image_builder_emit_base (self);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_SPANS].offset,
      self->spans.data, sections[GUM_CACHE_IMAGE_SECTION_SPANS].size);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_DATA_GROUPS].offset,
      self->data_groups.data,
      sections[GUM_CACHE_IMAGE_SECTION_DATA_GROUPS].size);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_CHUNKS].offset,
      self->chunks.data, sections[GUM_CACHE_IMAGE_SECTION_CHUNKS].size);

  gum_cache_image_builder_emit_lookup (self);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_UNITS].offset,
      self->unit_ids.data, sections[GUM_CACHE_IMAGE_SECTION_UNITS].size);

  cursor = self->payload +
      sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].offset;
  for (i = 0; i != self->region_names.length; i++)
  {
    const gchar * name = *((const gchar **)
        gum_metal_array_element_at (&self->region_names, i));
    gsize size = strlen (name) + 1;

    memcpy (cursor, name, size);
    cursor += size;
  }

  memcpy (self->payload +
      sections[GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS].offset,
      self->region_extents, self->region_names.length * sizeof (guint64));

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_LINKS].offset,
      self->links.data, sections[GUM_CACHE_IMAGE_SECTION_LINKS].size);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_LATE_LINKS].offset,
      self->late_links.data, sections[GUM_CACHE_IMAGE_SECTION_LATE_LINKS].size);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_DATA_RUNS].offset,
      self->data_runs.data, sections[GUM_CACHE_IMAGE_SECTION_DATA_RUNS].size);

  gum_cache_image_builder_emit_link_stub_table (self);

  group = (GumCacheImageSlotGroup *)
      (self->payload + sections[GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS].offset);
  n_groups = self->spans.length * GUM_CACHE_N_SLOT_KINDS * self->n_slot_args;
  for (i = 0; i != n_groups; i++)
  {
    if (self->slot_counts[i] == 0)
      continue;

    group->kind = (i / self->n_slot_args) % GUM_CACHE_N_SLOT_KINDS;
    group->span = i / (GUM_CACHE_N_SLOT_KINDS * self->n_slot_args);
    group->arg = i % self->n_slot_args;
    group->n_slots = self->slot_counts[i];
    group++;
  }

  if (self->base != NULL)
    gum_cache_image_builder_emit_base_slots (self);

  for (i = self->n_base_spans; i != self->spans.length; i++)
    gum_cache_image_builder_emit_span (self, i);

  gum_cache_image_builder_emit_far_link_stubs (self);

  plans = self->plans.data;
  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan = &plans[i];

    if (plan->included)
    {
      gum_cache_image_builder_emit_block (self, plan);
    }
    else
    {
      _gum_stalker_cache_image_add_manifest_entry (image, plan->real_offset,
          plan->checksum, TRUE);
    }
  }

  gum_cache_image_builder_bake_links (self);
  gum_cache_image_builder_emit_late_link_stubs (self);
}

static void
gum_cache_image_builder_collect_data_runs (GumCacheImageBuilder * self)
{
  const GumCacheImageChunk * chunks = self->chunks.data;
  GumCacheImageSpan * spans = self->spans.data;
  const GumCacheImageDataRun * runs;
  guint i, run;

  for (i = self->n_base_spans; i != self->spans.length; i++)
  {
    gum_cache_image_builder_add_data_run (self,
        spans[i].code_offset + self->templates.helpers_literals,
        gum_cache_image_builder_measure_helpers (self) -
          self->templates.helpers_literals);
  }

  for (i = self->n_base_chunks; i != self->chunks.length; i++)
  {
    gum_cache_image_builder_add_data_run (self,
        chunks[i].bases[GUM_CODE_PART_POOL],
        GUM_ALIGN_SIZE (chunks[i].sizes[GUM_CODE_PART_POOL],
          GUM_CACHE_IMAGE_PAGE_SIZE));
  }

  qsort (self->data_runs.data, self->data_runs.length,
      sizeof (GumCacheImageDataRun), gum_compare_data_runs);

  runs = self->data_runs.data;
  run = 0;
  for (i = 0; i != self->spans.length; i++)
  {
    GumCacheImageSpan * span = &spans[i];
    const guint32 span_end = span->code_offset + span->code_size;

    span->first_data_run = run;
    while (run != self->data_runs.length && runs[run].offset < span_end)
      run++;
    span->n_data_runs = run - span->first_data_run;
  }
}

static void
gum_cache_image_builder_add_data_run (GumCacheImageBuilder * self,
                                      guint32 offset,
                                      guint32 size)
{
  GumCacheImageDataRun * run;

  if (size == 0)
    return;

  run = gum_metal_array_append (&self->data_runs);
  run->offset = offset;
  run->size = size;
}

static gint
gum_compare_data_runs (gconstpointer a,
                       gconstpointer b)
{
  const GumCacheImageDataRun * run_a = a;
  const GumCacheImageDataRun * run_b = b;

  if (run_a->offset < run_b->offset)
    return -1;
  if (run_a->offset > run_b->offset)
    return 1;
  return 0;
}

static void
gum_cache_image_builder_bake_links (GumCacheImageBuilder * self)
{
  guint8 * code;
  GumCacheImageLink * links;
  guint n, i;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;
  links = (GumCacheImageLink *) (self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_LINKS].offset);
  n = self->links.length;

  for (i = 0; i != n; i++)
  {
    GumCacheImageLink * link = &links[i];
    guint32 * field;
    guint32 linked;

    if (link->source < self->n_base_blocks)
      continue;

    field = (guint32 *) (code + link->field);
    linked = link->original;
    link->original = *field;
    *field = linked;
  }
}

static void
gum_cache_image_builder_emit_late_link_stubs (GumCacheImageBuilder * self)
{
  const GumCacheImageLateLinkStub * stubs = self->late_link_stubs.data;
  guint8 * code;
  guint i;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;

  for (i = 0; i != self->late_link_stubs.length; i++)
  {
    const GumCacheImageLateLinkStub * stub = &stubs[i];
    guint32 * field = (guint32 *) (code + stub->field);

    _gum_cache_image_put_late_link_stub (&self->templates, code + stub->stub,
        stub->stub, stub->cell, _gum_stalker_decode_jump (*field, stub->field));

    *field = _gum_stalker_encode_jump (stub->field, stub->stub);
  }
}

static void
_gum_cache_image_put_late_link_stub (const GumCacheImageTemplates * self,
                                     guint8 * code,
                                     GumAddress pc,
                                     GumAddress cell,
                                     GumAddress miss_target)
{
  const GumCacheImageStubTemplates * stubs = &self->stubs;
  const GumAddress miss = pc + stubs->late_link_stub_miss;
  guint32 jump;

  memcpy (code, stubs->late_link_stub, self->late_link_stub_size);

  _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_INSN,
      code + stubs->late_link_stub_cell_load,
      pc + stubs->late_link_stub_cell_load, cell);

  jump = _gum_stalker_encode_jump (miss, miss_target);
  memcpy (code + stubs->late_link_stub_miss, &jump, sizeof (jump));
}

static guint
gum_cache_image_builder_count_base_lookup (GumCacheImageBuilder * self)
{
  const GumCacheImageLookupEntry * entries;
  guint n_entries, n, i;

  if (self->base == NULL)
    return 0;

  entries = _gum_cache_image_section_data (self->base,
      GUM_CACHE_IMAGE_SECTION_LOOKUP);
  n_entries = _gum_cache_image_section_length (self->base,
      GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));

  n = 0;
  for (i = 0; i != n_entries; i++)
  {
    if (!self->base_dead[entries[i].block])
      n++;
  }

  return n;
}

static void
gum_cache_image_builder_emit_base (GumCacheImageBuilder * self)
{
  const GumCacheImageHeader * base = self->base;
  guint8 * payload = self->payload;
  const GumCacheImageSection * sections = self->header->sections;
  GumCacheImageBlock * blocks;
  guint i;

  memcpy (payload + sections[GUM_CACHE_IMAGE_SECTION_CODE].offset,
      _gum_cache_image_section_data (base, GUM_CACHE_IMAGE_SECTION_CODE),
      base->sections[GUM_CACHE_IMAGE_SECTION_CODE].size);

  blocks = (GumCacheImageBlock *)
      (payload + sections[GUM_CACHE_IMAGE_SECTION_BLOCKS].offset);
  memcpy (blocks, self->base_blocks,
      self->n_base_blocks * sizeof (GumCacheImageBlock));
  for (i = 0; i != self->n_base_blocks; i++)
  {
    if (self->base_dead[i])
      blocks[i].flags |= GUM_CACHED_BLOCK_DEAD;
  }

  memcpy (payload + sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].offset,
      _gum_cache_image_section_data (base,
        GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS),
      base->sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size);
  memcpy (payload + sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].offset,
      _gum_cache_image_section_data (base, GUM_CACHE_IMAGE_SECTION_CACHE_DATA),
      base->sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].size);
}

static void
gum_cache_image_builder_emit_lookup (GumCacheImageBuilder * self)
{
  const GumCacheImagePlan * plans = self->plans.data;
  const GumCacheImageLookupEntry * fresh = self->lookup.data;
  const GumCacheImageLookupEntry * base;
  guint n_base, i, j;
  GumCacheImageLookupEntry * entry;

  base = NULL;
  n_base = 0;
  if (self->base != NULL)
  {
    base = _gum_cache_image_section_data (self->base,
        GUM_CACHE_IMAGE_SECTION_LOOKUP);
    n_base = _gum_cache_image_section_length (self->base,
        GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));
  }

  entry = (GumCacheImageLookupEntry *) (self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_LOOKUP].offset);

  i = 0;
  j = 0;
  while (i != n_base || j != self->lookup.length)
  {
    if (i != n_base && self->base_dead[base[i].block])
    {
      i++;
      continue;
    }

    if (j == self->lookup.length ||
        (i != n_base && base[i].real_offset < fresh[j].real_offset))
    {
      *entry++ = base[i++];
    }
    else
    {
      entry->real_offset = fresh[j].real_offset;
      entry->block = plans[fresh[j].block].index;
      entry++;
      j++;
    }
  }
}

static void
gum_cache_image_builder_emit_link_stub_table (GumCacheImageBuilder * self)
{
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  GumCacheImageLinkStub * stubs, * stub;
  guint i;

  stubs = (GumCacheImageLinkStub *) (self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_LINK_STUBS].offset);

  stub = stubs;
  for (i = 0; i != self->far_targets.length; i++)
  {
    if (targets[i].offset == G_MAXUINT32)
      continue;

    stub->offset = targets[i].offset;
    stub->target = gum_cache_image_far_target_get_block (targets[i].key);
    stub++;
  }

  qsort (stubs, self->n_link_stubs, sizeof (GumCacheImageLinkStub),
      gum_compare_link_stubs);
}

static gint
gum_compare_link_stubs (gconstpointer a,
                        gconstpointer b)
{
  const GumCacheImageLinkStub * stub_a = a;
  const GumCacheImageLinkStub * stub_b = b;

  if (stub_a->offset < stub_b->offset)
    return -1;
  if (stub_a->offset > stub_b->offset)
    return 1;
  return 0;
}

static void
gum_cache_image_builder_emit_base_slots (GumCacheImageBuilder * self)
{
  const GumCacheImageSlotGroup * groups;
  const guint32 * slots;
  guint n_groups, i, j;

  groups = _gum_cache_image_section_data (self->base,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _gum_cache_image_section_length (self->base,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (GumCacheImageSlotGroup));
  slots = _gum_cache_image_section_data (self->base,
      GUM_CACHE_IMAGE_SECTION_SLOTS);

  for (i = 0; i != n_groups; i++)
  {
    const GumCacheImageSlotGroup * group = &groups[i];

    for (j = 0; j != group->n_slots; j++)
    {
      gum_cache_image_builder_add_slot (self, group->span, group->kind,
          group->arg, *slots++);
    }
  }
}

static void
gum_cache_image_builder_emit_span (GumCacheImageBuilder * self,
                                   guint index)
{
  const GumCacheImageSpan * span =
      gum_metal_array_element_at (&self->spans, index);
  guint8 * code;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset +
      span->code_offset;

  memcpy (code, self->templates.helpers_code.data,
      self->templates.helpers_code.length);
  memcpy (code + self->invalidator_literal, &self->invalidator_literal_value,
      sizeof (self->invalidator_literal_value));
  gum_cache_image_builder_add_slot (self, index,
      self->invalidator_literal_kind, self->libgum_unit,
      span->code_offset + self->invalidator_literal);
}

static void
gum_cache_image_builder_emit_far_link_stubs (GumCacheImageBuilder * self)
{
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  guint8 * code;
  guint i;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;

  for (i = 0; i != self->far_targets.length; i++)
  {
    const GumCacheImageFarTarget * target = &targets[i];
    const guint32 block = gum_cache_image_far_target_get_block (target->key);
    GumCacheSlot value;

    if (!gum_cache_image_far_target_is_new (target))
      continue;

    _gum_cache_image_put_far_link_stub (&self->templates,
        code + target->offset, target->offset, target->literal);

    value = ((GumCacheSlot) block * sizeof (GumExecBlock)) +
        G_STRUCT_OFFSET (GumExecBlock, code_start);
    memcpy (code + target->literal, &value, sizeof (value));
    gum_cache_image_builder_add_slot (self,
        gum_cache_image_far_target_get_span (target->key),
        GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_BLOCK,
          GUM_CACHED_FIXUP_FORM_SLOT),
        gum_cache_image_builder_find_data_group (self, block),
        target->literal);
  }
}

static void
_gum_cache_image_put_far_link_stub (const GumCacheImageTemplates * self,
                                    guint8 * code,
                                    GumAddress pc,
                                    GumAddress literal)
{
  const GumCacheImageStubTemplates * stubs = &self->stubs;
  const guint32 reference = stubs->far_link_stub_reference;

  memcpy (code, stubs->far_link_stub, self->far_link_stub_size);

  _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_INSN,
      code + reference, pc + reference, literal);
  _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_PAGE_OFFSET,
      code + reference + sizeof (guint32), pc + reference + sizeof (guint32),
      literal);
}

static void
gum_cache_image_builder_emit_block (GumCacheImageBuilder * self,
                                    const GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  const GumCachedBlockHeader * header = cached->header;
  const GumCacheImageSection * sections = self->header->sections;
  guint8 * code;
  guint32 positions[GUM_N_CODE_PARTS];
  GumCacheImageBlock * entry;
  guint i;

  code = self->payload + sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;
  gum_cache_image_builder_locate_parts (self, plan, positions);

  memcpy (code + positions[GUM_CODE_PART_FAST], cached->code,
      header->code_size);
  memcpy (code + positions[GUM_CODE_PART_FAST] + header->code_size,
      cached->real_code, header->real_size);
  memcpy (code + positions[GUM_CODE_PART_SLOW], cached->slow_code,
      header->slow_size);
  memcpy (code + positions[GUM_CODE_PART_POOL], cached->pool,
      header->pool_size);

  gum_cache_image_builder_write_trampoline (self, plan, positions);

  for (i = 0; i != header->n_fixups; i++)
  {
    const GumCachedFixup * fixup = &cached->fixups[i];

    if (!_gum_cached_fixup_is_slot (fixup))
    {
      gum_cache_image_builder_relocate (self, plan, positions, fixup,
          code + positions[fixup->part] + fixup->offset);
    }
    else if (_gum_cached_block_owns_slot (cached, i))
    {
      gum_cache_image_builder_fill_slot (self, plan, positions, fixup);
    }
  }

  entry = (GumCacheImageBlock *)
      (self->payload + sections[GUM_CACHE_IMAGE_SECTION_BLOCKS].offset) +
      plan->index;
  entry->real_offset = plan->real_offset;
  entry->call_target_offset = header->call_target_offset;
  entry->unit_mask = plan->unit_mask;
  entry->region_mask = plan->region_mask;
  entry->real_size = header->real_size;
  entry->code_offset = positions[GUM_CODE_PART_FAST];
  entry->code_size = header->code_size;
  entry->slow_offset = positions[GUM_CODE_PART_SLOW];
  entry->slow_size = header->slow_size;
  entry->last_callout_offset =
      (header->last_callout_offset != GUM_CACHED_BLOCK_NO_CALLOUT)
      ? positions[GUM_CODE_PART_POOL] + header->last_callout_offset
      : GUM_CACHED_BLOCK_NO_CALLOUT;
  entry->first_ic_table = self->ic_table_cursor;
  entry->n_ic_tables = header->n_ic_tables;
  entry->flags = header->flags;
  entry->call_target_unit =
      ((header->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0)
      ? plan->units[header->call_target_unit]
      : 0;
  entry->first_excluded_call = self->excluded_call_cursor;
  entry->n_excluded_calls = header->n_excluded_calls;
  entry->cache_data_offset = self->cache_data_cursor;
  entry->cache_data_size = header->cache_data_size;

  memcpy ((GumCachedExcludedCall *) (self->payload +
        sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].offset) +
      self->excluded_call_cursor,
      cached->excluded_calls,
      header->n_excluded_calls * sizeof (GumCachedExcludedCall));
  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].offset +
      self->cache_data_cursor, cached->cache_data, header->cache_data_size);

  self->ic_table_cursor += header->n_ic_tables;
  self->excluded_call_cursor += header->n_excluded_calls;
  self->cache_data_cursor += GUM_ALIGN_SIZE (header->cache_data_size, 8);

  _gum_stalker_cache_image_add_manifest_entry (self->image, plan->real_offset,
      plan->checksum, FALSE);
}

static void
gum_cache_image_builder_write_trampoline (GumCacheImageBuilder * self,
                                          const GumCacheImagePlan * plan,
                                          const guint32 * positions)
{
  guint8 * code;
  guint32 trampoline, literal;
  GumCacheSlot value;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;
  trampoline = positions[GUM_CODE_PART_FAST] - GUM_STALKER_TRAMPOLINE_SIZE;
  literal = positions[GUM_CODE_PART_POOL] - GUM_CACHE_SLOT_SIZE;

  _gum_cache_image_put_trampoline (&self->templates, code + trampoline,
      trampoline, literal,
      gum_cache_image_builder_locate_helpers (self, plan->span));

  value = (GumCacheSlot) plan->index * sizeof (GumExecBlock);
  memcpy (code + literal, &value, sizeof (value));
  gum_cache_image_builder_add_slot (self, plan->span,
      GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_BLOCK,
        GUM_CACHED_FIXUP_FORM_SLOT),
      plan->data_group, literal);
}

static gboolean
_gum_cache_image_put_trampoline (const GumCacheImageTemplates * self,
                                 guint8 * code,
                                 GumAddress pc,
                                 GumAddress literal,
                                 GumAddress helpers)
{
  guint32 insns[2];
  gboolean encoded;

  insns[0] = GUINT32_TO_LE (GUM_LDR_X22_LITERAL);
  insns[1] = GUINT32_TO_LE (GUM_B_IMM);
  encoded = _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_INSN,
        (guint8 *) &insns[0], pc, literal) &&
      _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_INSN,
        (guint8 *) &insns[1], pc + sizeof (guint32),
        helpers + self->helpers[GUM_HELPER_INVALIDATOR]);

  memcpy (code, insns, sizeof (insns));

  return encoded;
}

static void
gum_cache_image_builder_fill_slot (GumCacheImageBuilder * self,
                                   const GumCacheImagePlan * plan,
                                   const guint32 * positions,
                                   const GumCachedFixup * fixup)
{
  guint8 * code;
  guint32 location;
  GumCacheSlot value;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;
  location = positions[fixup->part] + fixup->offset;

  switch (fixup->target)
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
      value = ((GumCacheSlot) plan->index * sizeof (GumExecBlock)) +
          fixup->value;
      break;
    case GUM_CACHED_FIXUP_TARGET_IC:
      value = ((GumCacheSlot) (self->ic_table_cursor + fixup->arg) *
          self->ic_size) + fixup->value;
      break;
    case GUM_CACHED_FIXUP_TARGET_CODE:
      value = positions[fixup->arg] + fixup->value;
      break;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
    case GUM_CACHED_FIXUP_TARGET_REGION:
      value = fixup->value;
      break;
    default:
      value = 0;
      break;
  }

  memcpy (code + location, &value, sizeof (value));
  gum_cache_image_builder_add_slot (self, plan->span,
      GUM_CACHE_SLOT_KIND (fixup->target, fixup->form),
      gum_cache_image_plan_map_arg (plan, fixup), location);
}

static void
gum_cache_image_builder_add_slot (GumCacheImageBuilder * self,
                                  guint span,
                                  guint kind,
                                  guint arg,
                                  guint32 location)
{
  guint32 * slots = (guint32 *) (self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_SLOTS].offset);

  slots[self->slot_cursors[gum_cache_image_builder_index_slot_group (self,
      span, kind, arg)]++] = location;
}

static void
gum_cache_image_builder_describe (GumCacheImageBuilder * self)
{
  static const gchar * section_names[GUM_CACHE_IMAGE_SECTION_CODE] = {
    "blocks",
    "lookup",
    "spans",
    "data_groups",
    "chunks",
    "units",
    "region_names",
    "region_extents",
    "excluded_calls",
    "links",
    "late_links",
    "link_stubs",
    "data_runs",
    "cache_data",
    "slot_groups",
    "slots",
  };
  const GumCacheImageHeader * header = self->header;
  const GumCacheImageSection * sections = header->sections;
  const GumCacheImageSection * code = &sections[GUM_CACHE_IMAGE_SECTION_CODE];
  const GumCacheImageSpan * spans = self->spans.data;
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  const GumCacheImageDataRun * runs = self->data_runs.data;
  const GumCacheImageBlock * blocks;
  GumStalkerCacheImage * image = self->image;
  guint i, j;

  image->cpu_type = GUM_STALKER_CPU_TYPE;
  image->code.offset = code->offset;
  image->code.size = code->size;

  gum_metal_array_ensure_capacity (&image->function_starts,
      (self->spans.length * GUM_STALKER_N_HELPERS) + (2 * self->n_blocks) +
      self->n_link_stubs);
  gum_metal_array_ensure_capacity (&image->data_in_code,
      self->data_runs.length + self->n_blocks);

  _gum_stalker_cache_image_add_table (image, "header", 0,
      sizeof (GumCacheImageHeader));
  for (i = 0; i != GUM_CACHE_IMAGE_SECTION_CODE; i++)
  {
    _gum_stalker_cache_image_add_table (image, section_names[i],
        sections[i].offset, sections[i].size);
  }

  for (i = 0; i != self->spans.length; i++)
  {
    const guint32 span_start = code->offset + spans[i].code_offset;

    for (j = 0; j != GUM_STALKER_N_HELPERS; j++)
    {
      _gum_stalker_cache_image_add_function_start (image,
          span_start + header->helpers[j]);
    }
  }

  for (i = 0; i != self->far_targets.length; i++)
  {
    if (targets[i].offset == G_MAXUINT32)
      continue;

    _gum_stalker_cache_image_add_function_start (image,
        code->offset + targets[i].offset);
  }

  for (i = 0; i != self->data_runs.length; i++)
  {
    _gum_stalker_cache_image_add_data_in_code (image,
        GUM_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL,
        code->offset + runs[i].offset, runs[i].size);
  }

  blocks = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS);
  for (i = 0; i != self->n_blocks; i++)
  {
    const GumCacheImageBlock * block = &blocks[i];

    _gum_stalker_cache_image_add_function_start (image,
        code->offset + block->code_offset);
    _gum_stalker_cache_image_add_data_in_code (image,
        GUM_STALKER_CACHE_IMAGE_DATA_CODE_SNAPSHOT,
        code->offset + block->code_offset + block->code_size,
        GUM_ALIGN_SIZE (block->real_size, GUM_STALKER_CODE_ALIGNMENT));
    if (block->slow_size != 0)
    {
      _gum_stalker_cache_image_add_function_start (image,
          code->offset + block->slow_offset);
    }
  }
}

static guint
gum_cache_image_builder_index_slot_group (GumCacheImageBuilder * self,
                                          guint span,
                                          guint kind,
                                          guint arg)
{
  return (((span * GUM_CACHE_N_SLOT_KINDS) + kind) * self->n_slot_args) + arg;
}

static guint
gum_cache_image_builder_find_data_group (GumCacheImageBuilder * self,
                                         guint32 block)
{
  const GumCacheImageDataGroup * groups = self->data_groups.data;
  guint i = self->data_groups.length - 1;

  while (block < groups[i].first_block)
    i--;

  return i;
}

static guint32
gum_cache_image_builder_measure_chunk (const guint32 * sizes)
{
  guint32 size;
  guint part;

  size = 0;
  for (part = 0; part != GUM_N_CODE_PARTS; part++)
    size += GUM_ALIGN_SIZE (sizes[part], GUM_CACHE_IMAGE_PAGE_SIZE);

  return size;
}

static guint64
gum_cache_image_far_target_make (guint span,
                                 guint32 block)
{
  return ((guint64) span << 32) | block;
}

static guint
gum_cache_image_far_target_get_span (guint64 target)
{
  return target >> 32;
}

static guint32
gum_cache_image_far_target_get_block (guint64 target)
{
  return target & G_MAXUINT32;
}

static gboolean
gum_cache_image_far_target_is_new (const GumCacheImageFarTarget * self)
{
  return self->offset != G_MAXUINT32 &&
      (self->flags & GUM_FAR_TARGET_EXISTING) == 0;
}

static guint
gum_cache_image_plan_map_arg (const GumCacheImagePlan * self,
                              const GumCachedFixup * fixup)
{
  switch (fixup->target)
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
    case GUM_CACHED_FIXUP_TARGET_IC:
      return self->data_group;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
      return self->units[fixup->arg];
    case GUM_CACHED_FIXUP_TARGET_REGION:
      return self->regions[fixup->arg];
    default:
      return 0;
  }
}

static const guint8 *
gum_cache_image_plan_get_source (const GumCacheImagePlan * self,
                                 GumCodePart part)
{
  switch (part)
  {
    case GUM_CODE_PART_FAST:
      return self->cached.code;
    case GUM_CODE_PART_SLOW:
      return self->cached.slow_code;
    default:
      return self->cached.pool;
  }
}

#endif

static GumCodeSlab *
gum_code_store_add_code_slab (GumCodeStore * store,
                              GumCodeSlab * code_slab)
{
  code_slab->slab.next = &store->code_slab->slab;
  g_atomic_pointer_set (&store->code_slab, code_slab);
  return code_slab;
}

static GumSlowSlab *
gum_code_store_add_slow_slab (GumCodeStore * store,
                              GumSlowSlab * slow_slab)
{
  slow_slab->slab.next = &store->slow_slab->slab;
  g_atomic_pointer_set (&store->slow_slab, slow_slab);
  return slow_slab;
}

static GumDataSlab *
gum_code_store_add_data_slab (GumCodeStore * store,
                              GumDataSlab * data_slab)
{
  data_slab->slab.next = &store->data_slab->slab;
  g_atomic_pointer_set (&store->data_slab, data_slab);
  return data_slab;
}

static gpointer
gum_code_store_take_code (GumCodeStore * store,
                          gsize size)
{
  gpointer code;

  code = _gum_store_range_take_code (store->range, size);
  if (code == NULL)
  {
    gum_code_store_add_range (store);
    code = _gum_store_range_take_code (store->range, size);
  }

  return code;
}

static gpointer
gum_code_store_take_data (GumCodeStore * store,
                          gsize size)
{
  gpointer data;

  data = _gum_store_range_take_data (store->range, size);
  if (data == NULL)
  {
    gum_code_store_add_range (store);
    data = _gum_store_range_take_data (store->range, size);
  }

  return data;
}

static void
gum_code_store_add_range (GumCodeStore * store)
{
  GumStoreRange * range;

  range = _gum_store_range_new (store->stalker, store->range->code_size);
  range->next = store->range;
  g_atomic_pointer_set (&store->range, range);
}

static gboolean
_gum_code_store_contains (GumCodeStore * store,
                          gconstpointer address)
{
  GumStoreRange * range;

  for (range = g_atomic_pointer_get (&store->range);
      range != NULL;
      range = range->next)
  {
    if (_gum_store_range_contains_code (range, address))
      return TRUE;
  }

  return FALSE;
}

static gboolean
_gum_code_store_is_excluding_call (GumCodeStore * store,
                                   gconstpointer target)
{
  gpointer stub_target;

  if (gum_code_store_is_excluding (store, target))
    return TRUE;

  if (!gum_code_store_has_exclusions (store))
    return FALSE;

  stub_target = gum_strip_code_pointer (
      _gum_stalker_resolve_indirect_jump (target));

  return stub_target != NULL &&
      gum_code_store_is_excluding (store, stub_target);
}

static gboolean
gum_code_store_is_excluding (GumCodeStore * store,
                             gconstpointer address)
{
  guint i;

  if (_gum_stalker_is_excluding (store->stalker, address))
    return TRUE;

  for (i = 0; i != store->key.n_exclusions; i++)
  {
    if (GUM_MEMORY_RANGE_INCLUDES (&store->key.exclusions[i],
        GUM_ADDRESS (address)))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_code_store_has_exclusions (GumCodeStore * store)
{
  return store->stalker->exclusions->len != 0 || store->key.n_exclusions != 0;
}

static gpointer
_gum_stalker_resolve_indirect_jump (gconstpointer code)
{
  return gum_arm64_reader_try_get_indirect_jump_target (code);
}

static GumIcEntry *
_gum_code_store_obtain_excluded_call_target (GumCodeStore * store,
                                             gpointer target)
{
  GumIcEntry * entry;

  gum_spinlock_acquire (&store->code_lock);

  entry = _gum_address_map_lookup (&store->excluded_call_targets, target);
  if (entry == NULL)
  {
    entry = gum_slab_try_reserve (&store->data_slab->slab, sizeof (GumIcEntry));
    if (entry != NULL)
    {
      entry->real_start = target;
      entry->code_start = GUM_STALKER_TAG_EXCLUDED_CALL (target);
      _gum_address_map_insert (&store->excluded_call_targets, target, entry);
    }
  }

  _gum_code_store_unlock (store);

  return entry;
}

#ifdef GUM_HAVE_STALKER_CACHE

static void
_gum_block_recorder_start (GumBlockRecorder * self,
                           const GumStalkerCacheUnit * unit)
{
  GumCodeStore * store = self->store;

  self->active = TRUE;
  self->cacheable = TRUE;
  self->unit = unit;
  self->pool_start = _gum_slab_cursor (&store->code_slab->pool->slab);
  self->pool_size = 0;
  self->flags = 0;
  self->call_target = NULL;

  gum_metal_array_remove_all (&self->ic_tables);
  gum_metal_array_remove_all (&self->excluded_calls);
  gum_metal_array_remove_all (&self->links);
  gum_metal_array_remove_all (&self->cache_data);
  gum_metal_array_remove_all (&self->fixups);
  gum_metal_array_remove_all (&self->units);
  gum_metal_array_remove_all (&self->regions);
  gum_metal_array_remove_all (&self->record);

  _gum_code_store_start_logging_references (store);
}

static void
_gum_code_store_start_logging_references (GumCodeStore * self)
{
  GumCodeStoreWriters * writers = &self->writers;

  gum_metal_array_remove_all (&writers->code_references);
  gum_metal_array_remove_all (&writers->slow_references);

  writers->code_writer.reference_log = &writers->code_references;
  writers->slow_writer.reference_log = &writers->slow_references;
}

static void
_gum_code_store_stop_logging_references (GumCodeStore * self,
                                         GumMetalArray * references)
{
  GumCodeStoreWriters * writers = &self->writers;

  writers->code_writer.reference_log = NULL;
  writers->slow_writer.reference_log = NULL;

  gum_metal_array_remove_all (references);
  gum_append_code_references (references, &writers->code_references);
  gum_append_code_references (references, &writers->slow_references);
}

static void
gum_append_code_references (GumMetalArray * references,
                            GumMetalArray * log)
{
  guint i;

  gum_metal_array_ensure_capacity (references,
      references->length + log->length);

  for (i = 0; i != log->length; i++)
  {
    const GumArm64Reference * entry = gum_metal_array_element_at (log, i);
    GumCodeReference * reference = gum_metal_array_append (references);

    switch (entry->kind)
    {
      case GUM_ARM64_REFERENCE_ADDRESS_LITERAL:
        reference->kind = GUM_CODE_REFERENCE_ADDRESS;
        reference->form = GUM_CACHED_FIXUP_FORM_SLOT;
        break;
      case GUM_ARM64_REFERENCE_INTEGER_LITERAL:
        reference->kind = GUM_CODE_REFERENCE_INTEGER;
        reference->form = GUM_CACHED_FIXUP_FORM_SLOT;
        break;
      case GUM_ARM64_REFERENCE_PC_RELATIVE:
        reference->kind = GUM_CODE_REFERENCE_PC_RELATIVE;
        reference->form = GUM_ARM64_FIXUP_FORM_INSN;
        break;
    }
    reference->field = entry->pc;
    reference->target = entry->target;
  }
}

static void
_gum_code_store_log_address (GumCodeStore * self,
                             GumAddress field,
                             GumAddress target)
{
  GumArm64Reference * reference;

  reference = gum_metal_array_append (&self->writers.code_references);
  reference->kind = GUM_ARM64_REFERENCE_ADDRESS_LITERAL;
  reference->pc = field;
  reference->target = target;
}

static gboolean
gum_block_recorder_classify_branch_target (GumBlockRecorder * self,
                                           GumExecBlock * block,
                                           GumCodePart part,
                                           const GumCodeReference * reference,
                                           GumCachedFixup * fixup)
{
  const GumAddress target = reference->target;
  GumCodePart target_part;
  gsize offset;
  guint index;
  const GumStalkerCacheUnit * unit;

  if (_gum_exec_block_find_code_part (block, target, &target_part, &offset))
  {
    if (target_part != part)
    {
      fixup->target = GUM_CACHED_FIXUP_TARGET_CODE;
      fixup->form = reference->form;
      fixup->arg = target_part;
      fixup->value = offset;
    }
    return TRUE;
  }

  if (gum_block_recorder_find_helper (self, target, &index))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_HELPER;
    fixup->form = reference->form;
    fixup->arg = index;
    return TRUE;
  }

  if (gum_block_recorder_find_cache_region (self, target, &index, &offset))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_REGION;
    fixup->form = reference->form;
    fixup->arg = index;
    fixup->value = offset;
    return TRUE;
  }

  unit = _gum_stalker_cache_find_unit (self->store->cache, target);
  if (unit != NULL)
  {
    if (!gum_block_recorder_index_cache_unit (self, unit, &index))
      return FALSE;

    fixup->target = GUM_CACHED_FIXUP_TARGET_IMAGE;
    fixup->form = reference->form;
    fixup->arg = index;
    fixup->value = target - unit->base;
    return TRUE;
  }

  return FALSE;
}

static gboolean
gum_block_recorder_find_ic_table (GumBlockRecorder * self,
                                  GumAddress address,
                                  guint * index,
                                  gsize * offset)
{
  GumMetalArray * tables = &self->ic_tables;
  const gsize ic_size = _gum_stalker_get_ic_entry_size (self->store->stalker);
  guint i;

  for (i = 0; i != tables->length; i++)
  {
    GumIcEntry *** element = gum_metal_array_element_at (tables, i);
    GumAddress table = GUM_ADDRESS (*element);

    if (address >= table && address - table <= ic_size)
    {
      *index = i;
      *offset = address - table;
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_block_recorder_find_cache_region (GumBlockRecorder * self,
                                      GumAddress address,
                                      guint * index,
                                      gsize * offset)
{
  GumCodeStore * store = self->store;
  GumMetalArray * regions = &self->regions;
  guint i, j;

  for (i = 0; i != store->key.n_cache_regions; i++)
  {
    const GumMemoryRange * range = &store->key.cache_regions[i].range;

    if (address < range->base_address ||
        address - range->base_address > range->size)
    {
      continue;
    }

    *offset = address - range->base_address;

    for (j = 0; j != regions->length; j++)
    {
      if (*((guint *) gum_metal_array_element_at (regions, j)) == i)
      {
        *index = j;
        return TRUE;
      }
    }

    if (regions->length == GUM_CACHED_BLOCK_MAX_REGIONS)
      return FALSE;

    *index = regions->length;
    *((guint *) gum_metal_array_append (regions)) = i;
    return TRUE;
  }

  return FALSE;
}

static gboolean
gum_block_recorder_index_cache_unit (GumBlockRecorder * self,
                                     const GumStalkerCacheUnit * unit,
                                     guint * index)
{
  GumMetalArray * units = &self->units;
  guint i;

  if (unit->duplicated && unit != self->unit &&
      unit != _gum_stalker_cache_get_own_unit (self->store->cache))
  {
    return FALSE;
  }

  for (i = 0; i != units->length; i++)
  {
    if (*((const GumStalkerCacheUnit **)
          gum_metal_array_element_at (units, i)) == unit)
    {
      *index = i;
      return TRUE;
    }
  }

  if (units->length == GUM_CACHED_BLOCK_MAX_UNITS)
    return FALSE;

  *index = units->length;
  *((const GumStalkerCacheUnit **) gum_metal_array_append (units)) = unit;
  return TRUE;
}

static gboolean
gum_block_recorder_find_helper (GumBlockRecorder * self,
                                GumAddress address,
                                guint * index)
{
  guint i;

  for (i = 0; i != GUM_STALKER_N_HELPERS; i++)
  {
    if (GUM_ADDRESS (self->store->helpers[i]) == address)
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static void
gum_block_recorder_serialize (GumBlockRecorder * self,
                              GumExecBlock * block)
{
  GumCodeStore * store = self->store;
  guint call_target_unit = 0;
  guint64 call_target_offset = 0;
  GumCachedBlockHeader header = { 0, };
  guint i;
  guint64 size;
  guint8 * cursor;
  guint8 * parts[GUM_N_CODE_PARTS];
  GumAddress part_starts[GUM_N_CODE_PARTS];

  if ((self->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    const GumStalkerCacheUnit * unit;

    unit = _gum_stalker_cache_find_unit (store->cache,
        GUM_ADDRESS (self->call_target));
    if (unit == NULL ||
        !gum_block_recorder_index_cache_unit (self, unit, &call_target_unit))
    {
      return;
    }
    call_target_offset = GUM_ADDRESS (self->call_target) - unit->base;
  }

  gum_block_recorder_resolve_links (self);

  header.real_size = block->real_size;
  header.code_size = block->code_size;
  header.slow_size = block->slow_size;
  header.pool_size = self->pool_size;
  header.last_callout_offset = (block->last_callout != NULL)
      ? (guint8 *) block->last_callout - self->pool_start
      : GUM_CACHED_BLOCK_NO_CALLOUT;
  header.flags = self->flags;
  header.n_ic_tables = self->ic_tables.length;
  header.n_units = self->units.length;
  header.n_regions = self->regions.length;
  header.region_names_size = 0;
  for (i = 0; i != self->regions.length; i++)
  {
    guint region_index =
        *((guint *) gum_metal_array_element_at (&self->regions, i));

    header.region_names_size +=
        strlen (store->key.cache_regions[region_index].name) + 1;
  }
  header.n_fixups = self->fixups.length;
  header.n_excluded_calls = self->excluded_calls.length;
  header.n_links = self->links.length;
  header.cache_data_size = self->cache_data.length;
  header.call_target_unit = call_target_unit;
  header.call_target_offset = call_target_offset;

  size = _gum_cached_block_measure (&header);
  if (size > G_MAXUINT32)
    return;

  gum_metal_array_ensure_capacity (&self->record, size);
  cursor = self->record.data;
  memset (cursor, 0, size);

  memcpy (cursor, &header, sizeof (header));
  cursor += sizeof (header);

  for (i = 0; i != self->units.length; i++)
  {
    const GumStalkerCacheUnit * unit = *((const GumStalkerCacheUnit **)
        gum_metal_array_element_at (&self->units, i));

    memcpy (cursor, unit->id, GUM_STALKER_CACHE_UNIT_ID_SIZE);
    cursor += GUM_STALKER_CACHE_UNIT_ID_SIZE;
  }

  for (i = 0; i != self->regions.length; i++)
  {
    guint region_index =
        *((guint *) gum_metal_array_element_at (&self->regions, i));
    const gchar * name = store->key.cache_regions[region_index].name;
    gsize length = strlen (name) + 1;

    memcpy (cursor, name, length);
    cursor += length;
  }
  cursor = GUM_ALIGN_POINTER (guint8 *, cursor, 8);

  memcpy (cursor, self->fixups.data,
      self->fixups.length * sizeof (GumCachedFixup));
  cursor += self->fixups.length * sizeof (GumCachedFixup);

  memcpy (cursor, self->excluded_calls.data,
      self->excluded_calls.length * sizeof (GumCachedExcludedCall));
  cursor += self->excluded_calls.length * sizeof (GumCachedExcludedCall);

  memcpy (cursor, self->links.data,
      self->links.length * sizeof (GumCachedLink));
  cursor += self->links.length * sizeof (GumCachedLink);

  memcpy (cursor, self->cache_data.data, self->cache_data.length);
  cursor += GUM_ALIGN_SIZE (self->cache_data.length, 8);

  memcpy (cursor, block->real_start, block->real_size);
  cursor += GUM_ALIGN_SIZE (block->real_size, 8);

  parts[GUM_CODE_PART_FAST] = cursor;
  part_starts[GUM_CODE_PART_FAST] = GUM_ADDRESS (block->code_start);
  memcpy (cursor, block->code_start, block->code_size);
  cursor += GUM_ALIGN_SIZE (block->code_size, 8);

  parts[GUM_CODE_PART_SLOW] = cursor;
  part_starts[GUM_CODE_PART_SLOW] = GUM_ADDRESS (block->slow_start);
  memcpy (cursor, block->slow_start, block->slow_size);
  cursor += GUM_ALIGN_SIZE (block->slow_size, 8);

  parts[GUM_CODE_PART_POOL] = cursor;
  part_starts[GUM_CODE_PART_POOL] = GUM_ADDRESS (self->pool_start);
  memcpy (cursor, self->pool_start, self->pool_size);

  for (i = 0; i != self->fixups.length; i++)
  {
    const GumCachedFixup * fixup =
        gum_metal_array_element_at (&self->fixups, i);
    guint8 * field = parts[fixup->part] + fixup->offset;

    if (_gum_cached_fixup_is_slot (fixup))
    {
      memset (field, 0, GUM_CACHE_SLOT_SIZE);
    }
    else
    {
      GumAddress field_address = part_starts[fixup->part] + fixup->offset;

      if (!_gum_stalker_apply_fixup_form (fixup->form, field, field_address,
          field_address))
      {
        return;
      }
    }
  }

  self->record.length = size;
}

static void
gum_block_recorder_resolve_links (GumBlockRecorder * self)
{
  GumMetalArray * links = &self->links;
  guint n, i;

  n = 0;
  for (i = 0; i != links->length; i++)
  {
    GumCachedLink link = *((GumCachedLink *)
        gum_metal_array_element_at (links, i));
    const GumStalkerCacheUnit * unit;

    unit = _gum_stalker_cache_find_unit (self->store->cache,
        link.target_offset);
    if (unit != self->unit ||
        !gum_block_recorder_index_cache_unit (self, unit, &link.target_unit))
    {
      continue;
    }
    link.target_offset -= unit->base;

    *((GumCachedLink *) gum_metal_array_element_at (links, n++)) = link;
  }
  links->length = n;
}

static void
_gum_block_recorder_maybe_store (GumBlockRecorder * self,
                                 GumExecBlock * block)
{
  GumCodeStore * store = self->store;

  if (store->cache == NULL || self->record.length == 0)
    return;

  _gum_stalker_cache_store (store->cache, store->cache_recipe, self->unit,
      GUM_ADDRESS (block->real_start) - self->unit->base,
      self->record.data, self->record.length);

  self->record.length = 0;
}

static void
_gum_code_store_withhold_block (GumCodeStore * store,
                                GumExecBlock * block)
{
  const GumStalkerCacheUnit * unit;
  GumCachedBlockHeader header;

  if (store->cache == NULL)
    return;

  unit = _gum_stalker_cache_find_unit (store->cache,
      GUM_ADDRESS (block->real_start));
  if (unit == NULL)
    return;

  memset (&header, 0, sizeof (header));
  header.flags = GUM_CACHED_BLOCK_WITHHELD;

  _gum_stalker_cache_store (store->cache, store->cache_recipe, unit,
      GUM_ADDRESS (block->real_start) - unit->base, &header, sizeof (header));

  if (_gum_code_store_lookup_image_block (store, block->real_start) != NULL)
    _gum_stalker_cache_outdate_image (store->cache, store->cache_recipe, unit);
}

static void
_gum_code_store_spread_exclusive_access (GumCodeStore * store,
                                         GumExecBlock * block)
{
  GumStoreImage * image;
  guint index;

  image = _gum_code_store_find_image_block (store, block->real_start, &index);
  if (image == NULL || _gum_store_image_get_block (image, index) != block)
    return;

  _gum_store_image_mark_exclusive_successors (image, index, 0);
}

static void
_gum_store_image_mark_exclusive_successors (GumStoreImage * self,
                                            guint index,
                                            guint depth)
{
  guint i;

  if (depth == GUM_EXCLUSIVE_ACCESS_MAX_DEPTH)
    return;

  for (i = gum_store_image_find_first_link (self, index);
      i != self->n_links && self->links[i].source == index;
      i++)
  {
    gum_store_image_mark_exclusive_successor (self,
        gum_store_image_follow_diversion (self, self->links[i].target), depth);
  }

  for (i = gum_store_image_find_first_late_link (self, index);
      i != self->n_late_links && self->late_links[i].source == index;
      i++)
  {
    const guint target = self->late_links[i].target;

    if (target != G_MAXUINT32)
      gum_store_image_mark_exclusive_successor (self, target, depth);
  }
}

static void
gum_store_image_mark_exclusive_successor (GumStoreImage * self,
                                          guint index,
                                          guint depth)
{
  GumExecBlock * successor = _gum_store_image_get_block (self, index);
  guint8 * flags = &self->block_flags[index];

  if ((successor->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  if ((*flags & GUM_IMAGE_BLOCK_DEFERRED) == 0 &&
      ((*flags & GUM_IMAGE_BLOCK_FAILED) != 0 ||
       successor->invalidated ||
       successor->storage_block != NULL))
  {
    return;
  }

  *flags &= ~GUM_IMAGE_BLOCK_DEFERRED;
  _gum_exec_block_add_flags (successor, GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS);
  _gum_exec_block_invalidate (successor);
  _gum_code_store_withhold_block (successor->store, successor);

  _gum_store_image_mark_exclusive_successors (self, index, depth + 1);
}

static guint
gum_store_image_follow_diversion (GumStoreImage * self,
                                  guint index)
{
  guint replacement;

  if (gum_store_image_find_replacement (self, index, &replacement))
    return replacement;

  return index;
}

static guint
gum_store_image_find_first_link (GumStoreImage * self,
                                 guint source)
{
  guint low, high;

  low = 0;
  high = self->n_links;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (self->links[mid].source < source)
      low = mid + 1;
    else
      high = mid;
  }

  return low;
}

static guint
gum_store_image_find_first_late_link (GumStoreImage * self,
                                      guint source)
{
  guint low, high;

  low = 0;
  high = self->n_late_links;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (self->late_links[mid].source < source)
      low = mid + 1;
    else
      high = mid;
  }

  return low;
}

static void
_gum_block_recorder_note_callout (GumBlockRecorder * self,
                                  GumAddress location,
                                  const GumCalloutEntry * entry)
{
  GumCodeStore * store = self->store;

  if (!self->active)
    return;

  if (entry->data_destroy != NULL)
  {
    self->cacheable = FALSE;
    return;
  }

  _gum_code_store_log_address (store,
      location + G_STRUCT_OFFSET (GumCalloutEntry, callout),
      GUM_ADDRESS (entry->callout));
  _gum_code_store_log_address (store,
      location + G_STRUCT_OFFSET (GumCalloutEntry, data),
      GUM_ADDRESS (entry->data));
  _gum_code_store_log_address (store,
      location + G_STRUCT_OFFSET (GumCalloutEntry, pc),
      GUM_ADDRESS (entry->pc));
  _gum_code_store_log_address (store,
      location + G_STRUCT_OFFSET (GumCalloutEntry, next),
      GUM_ADDRESS (entry->next));
}

#endif

static void
gum_code_store_write_prolog_with_loaded_ctx (GumCodeStore * store,
                                             GumPrologType type,
                                             GumArm64Writer * cw)
{
  gpointer helper;

  helper = (type == GUM_PROLOG_MINIMAL)
      ? store->helpers[GUM_HELPER_PROLOG_MINIMAL]
      : store->helpers[GUM_HELPER_PROLOG_FULL];

  gum_write_prolog_with_helper (helper, TRUE, cw);
}

static void
gum_write_prolog_with_helper (gpointer helper,
                              gboolean switch_stack,
                              GumArm64Writer * cw)
{
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X22, ARM64_REG_SP);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, prolog_sp));
  if (switch_stack)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
        G_STRUCT_OFFSET (GumExecCtx, stack_top));
    gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X22);
  }

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, prolog_sp));
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X22,
      ARM64_REG_X21, ARM64_REG_SP, -16, GUM_INDEX_PRE_ADJUST);
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_LR,
      ARM64_REG_XZR, ARM64_REG_SP, -16, GUM_INDEX_PRE_ADJUST);
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X19,
      ARM64_REG_X20, ARM64_REG_SP, -16, GUM_INDEX_PRE_ADJUST);

  gum_write_restore_prolog_scratch_regs (cw);

  gum_arm64_writer_put_bl_imm (cw, GUM_ADDRESS (helper));
}

static void
gum_code_store_write_epilog (GumCodeStore * store,
                             GumPrologType type,
                             GumArm64Writer * cw)
{
  gpointer helper;

  helper = (type == GUM_PROLOG_MINIMAL)
      ? store->helpers[GUM_HELPER_EPILOG_MINIMAL]
      : store->helpers[GUM_HELPER_EPILOG_FULL];

  gum_write_epilog_with_helper (helper, cw);
}

static void
gum_write_epilog_with_helper (gpointer helper,
                              GumArm64Writer * cw)
{
  gum_write_pop_prolog_frame (helper, cw);
  gum_write_restore_prolog_scratch_regs (cw);
}

static void
gum_code_store_write_epilog_loading_resume_at (GumCodeStore * store,
                                               GumPrologType type,
                                               gboolean spill_x16_x17,
                                               GumArm64Writer * cw)
{
  gpointer helper;

  helper = (type == GUM_PROLOG_MINIMAL)
      ? store->helpers[GUM_HELPER_EPILOG_MINIMAL]
      : store->helpers[GUM_HELPER_EPILOG_FULL];

  gum_write_pop_prolog_frame (helper, cw);

  if (spill_x16_x17)
  {
    gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
        gum_scratch_spill_offset (ARM64_REG_X16));
    gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
        gum_scratch_spill_offset (ARM64_REG_X17));
  }

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, resume_at));

  gum_write_restore_prolog_scratch_regs (cw);
}

static void
gum_write_pop_prolog_frame (gpointer epilog_helper,
                            GumArm64Writer * cw)
{
  gum_arm64_writer_put_bl_imm (cw, GUM_ADDRESS (epilog_helper));
  gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X19,
      ARM64_REG_X20, ARM64_REG_SP, 2 * 16, GUM_INDEX_POST_ADJUST);
  gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X22,
      ARM64_REG_X21, ARM64_REG_SP, 16, GUM_INDEX_POST_ADJUST);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X22);
}

static void
gum_write_restore_prolog_scratch_regs (GumArm64Writer * cw)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X22));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

static guint32
_gum_stalker_encode_jump (GumAddress field,
                          GumAddress target)
{
  if (target == 0)
    return GUINT32_TO_LE (GUM_NOP);

  return GUINT32_TO_LE (GUM_B_IMM |
      ((((gint64) target - (gint64) field) / 4) & GUM_INT26_MASK));
}

static gboolean
_gum_stalker_can_jump (GumAddress field,
                       GumAddress target)
{
  return GUM_IS_WITHIN_INT28_RANGE ((gint64) target - (gint64) field);
}

#ifdef GUM_HAVE_STALKER_CACHE

static GumAddress
_gum_stalker_decode_jump (guint32 value,
                          GumAddress field)
{
  gint32 imm = (gint32) (GUINT32_FROM_LE (value) << 6) >> 6;

  return field + ((gint64) imm * 4);
}

#endif

static gboolean
_gum_code_store_can_enter_directly (GumCodeStore * store,
                                    gconstpointer field,
                                    gconstpointer target)
{
  const gint64 distance = (gint64) GPOINTER_TO_SIZE (target) -
      (gint64) GPOINTER_TO_SIZE (field);

  return _gum_stalker_can_jump (GUM_ADDRESS (field), GUM_ADDRESS (target)) &&
      (guint64) ABS (distance) < store->stalker->entry_reach;
}

static void
_gum_code_store_update_field (GumCodeStore * store,
                              GumSlab * slab,
                              gpointer location,
                              guint32 value,
                              GumFieldWriteMode mode,
                              GumCodeWriteBatch * batch)
{
#ifdef GUM_HAVE_STALKER_CACHE
  if (batch != NULL && slab->is_mapped)
  {
    gum_code_write_batch_queue (batch, location, value);
    return;
  }
#endif

  switch (mode)
  {
    case GUM_FIELD_WRITE_PATCH:
      gum_code_store_patch_field (store, slab, location, value);
      break;
    case GUM_FIELD_WRITE_THAW:
      gum_code_store_write_field (store, slab, location, value);
      break;
    case GUM_FIELD_WRITE_DIRECT:
      gum_code_store_write_code (slab, location, value);
      break;
  }
}

static void
gum_code_store_patch_field (GumCodeStore * store,
                            GumSlab * slab,
                            gpointer location,
                            guint32 value)
{
  gum_code_store_write_field (store, slab, location, value);
  _gum_stalker_freeze (store->stalker, location, sizeof (value));
}

static void
gum_code_store_write_field (GumCodeStore * store,
                            GumSlab * slab,
                            gpointer location,
                            guint32 value)
{
#ifdef GUM_HAVE_STALKER_CACHE
  if (!slab->is_mapped)
#endif
    _gum_stalker_thaw (store->stalker, location, sizeof (value));
  gum_code_store_write_code (slab, location, value);
}

static void
gum_code_store_write_code (GumSlab * slab,
                           gconstpointer location,
                           guint32 value)
{
#ifdef GUM_HAVE_STALKER_CACHE
  if (slab->is_mapped)
  {
    const gsize page_size = gum_query_page_size ();
    GumStalkerCacheCodePatch patch;

    if (*((const guint32 *) location) == value)
      return;

    patch.location = (guint32 *) location;
    patch.value = value;

    _gum_stalker_cache_fs_patch_code (
        GSIZE_TO_POINTER (GPOINTER_TO_SIZE (location) & ~(page_size - 1)),
        page_size, &patch, 1);
    return;
  }
#endif

  g_atomic_int_set ((gint *) _gum_slab_writable (slab, (gpointer) location),
      value);
}

#ifdef GUM_HAVE_STALKER_CACHE

static void
_gum_code_write_batch_init (GumCodeWriteBatch * self)
{
  self->page_size = gum_query_page_size ();
  gum_metal_array_init (&self->patches, sizeof (GumStalkerCacheCodePatch));
}

static void
_gum_code_write_batch_write_code (GumCodeWriteBatch * self,
                                  GumSlab * slab,
                                  gconstpointer location,
                                  guint32 value)
{
  if (slab->is_mapped)
    gum_code_write_batch_queue (self, location, value);
  else
    gum_code_store_write_code (slab, location, value);
}

static void
gum_code_write_batch_queue (GumCodeWriteBatch * self,
                            gconstpointer location,
                            guint32 value)
{
  GumStalkerCacheCodePatch * patch;

  if (*((const guint32 *) location) == value)
    return;

  patch = gum_metal_array_append (&self->patches);
  patch->location = (guint32 *) location;
  patch->value = value;
}

static void
_gum_code_write_batch_finish (GumCodeWriteBatch * self)
{
  GumStalkerCacheCodePatch * patches = self->patches.data;
  const guint n_patches = self->patches.length;
  guint first, end;

  qsort (patches, n_patches, sizeof (GumStalkerCacheCodePatch),
      gum_compare_code_patches);

  for (first = 0; first != n_patches; first = end)
  {
    gpointer page = gum_code_write_batch_find_page (self, &patches[first]);

    end = first + 1;
    while (end != n_patches &&
        gum_code_write_batch_find_page (self, &patches[end]) == page)
    {
      end++;
    }

    _gum_stalker_cache_fs_patch_code (page, self->page_size, &patches[first],
        end - first);
  }

  gum_metal_array_free (&self->patches);
}

static gint
gum_compare_code_patches (gconstpointer a,
                          gconstpointer b)
{
  const GumStalkerCacheCodePatch * patch_a = a;
  const GumStalkerCacheCodePatch * patch_b = b;

  if (patch_a->location < patch_b->location)
    return -1;
  if (patch_a->location > patch_b->location)
    return 1;
  return 0;
}

static gpointer
gum_code_write_batch_find_page (GumCodeWriteBatch * self,
                                const GumStalkerCacheCodePatch * patch)
{
  return GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (patch->location) & ~(self->page_size - 1));
}

#endif

static gboolean
gum_code_store_ic_table_contains (GumCodeStore * store,
                                  GumIcEntry ** table,
                                  gconstpointer real_start)
{
  const guint n = store->stalker->ic_entries;
  guint i;

  for (i = 0; i != n && table[i] != NULL; i++)
  {
    if (table[i]->real_start == real_start)
      return TRUE;
  }

  return FALSE;
}

static void
gum_code_store_insert_ic_entry (GumCodeStore * store,
                                GumIcEntry ** table,
                                GumIcEntry * entry)
{
  guint i;

  for (i = store->stalker->ic_entries - 1; i != 0; i--)
  {
    if (table[i - 1] != NULL)
      g_atomic_pointer_set (&table[i], table[i - 1]);
  }

  g_atomic_pointer_set (&table[0], entry);
}

static void
_gum_code_store_await_activation (GumCodeStore * store,
                                  GumExecCtx * ctx,
                                  gconstpointer target)
{
  GumPendingActivation * activation;

  _gum_code_store_forget_activation (store, ctx);

  activation = gum_metal_array_append (&store->pending_activations);
  activation->ctx = ctx;
  activation->target = target;

  gum_code_store_update_entries_at (store, target);
}

static void
_gum_code_store_forget_activation (GumCodeStore * store,
                                   GumExecCtx * ctx)
{
  GumMetalArray * activations = &store->pending_activations;
  guint i;

  for (i = 0; i != activations->length; i++)
  {
    const GumPendingActivation * activation =
        gum_metal_array_element_at (activations, i);
    gconstpointer target = activation->target;

    if (activation->ctx != ctx)
      continue;

    gum_metal_array_remove_at (activations, i);
    gum_code_store_update_entries_at (store, target);
    return;
  }
}

static gboolean
_gum_code_store_awaits_activation_at (GumCodeStore * store,
                                      gconstpointer address)
{
  GumMetalArray * activations = &store->pending_activations;
  guint i;

  for (i = 0; i != activations->length; i++)
  {
    const GumPendingActivation * activation =
        gum_metal_array_element_at (activations, i);

    if (activation->target == address)
      return TRUE;
  }

  return FALSE;
}

static void
gum_code_store_update_entries_at (GumCodeStore * store,
                                  gconstpointer address)
{
  GumExecBlock * block;
#ifdef GUM_HAVE_STALKER_CACHE
  GumExecBlock * image_block;
#endif

  block = _gum_address_map_lookup (&store->mappings, address);
  if (block != NULL)
    _gum_exec_block_update_patch_point (block);

#ifdef GUM_HAVE_STALKER_CACHE
  image_block = _gum_code_store_lookup_image_block (store, address);
  if (image_block != NULL && image_block != block)
    _gum_exec_block_update_patch_point (image_block);
#endif
}

#ifdef GUM_HAVE_STALKER_CACHE

static void
_gum_block_recorder_note_call_check (GumBlockRecorder * self,
                                     gconstpointer target,
                                     gboolean is_excluded)
{

  if (!self->active)
    return;

  if ((self->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    self->cacheable = FALSE;
    return;
  }

  self->flags |= GUM_CACHED_BLOCK_CALL_CHECKED;
  if (is_excluded)
    self->flags |= GUM_CACHED_BLOCK_CALL_EXCLUDED;
  self->call_target = target;
}

static void
_gum_block_recorder_note_link (GumBlockRecorder * self,
                               GumExecBlock * block,
                               GumAddress field,
                               gconstpointer target)
{
  GumCachedLink * link;

  if (!self->active)
    return;

  link = gum_metal_array_append (&self->links);
  link->code_offset = field - GUM_ADDRESS (block->code_start);
  link->target_unit = 0;
  link->target_offset = GUM_ADDRESS (target);
}

#endif

static GumIcEntry **
_gum_code_store_new_ic_table (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  GumIcEntry ** table;
  guint i;

  table = _gum_slab_reserve (&store->data_slab->slab,
      _gum_stalker_get_ic_entry_size (stalker));

  for (i = 0; i != stalker->ic_entries; i++)
    table[i] = NULL;

  return table;
}

#ifdef GUM_HAVE_STALKER_CACHE

static void
_gum_block_recorder_note_ic_table (GumBlockRecorder * self,
                                   GumIcEntry ** table)
{

  if (!self->active)
    return;

  *((GumIcEntry ***) gum_metal_array_append (&self->ic_tables)) = table;
}

#endif

static void
_gum_code_store_key_init (GumCodeStoreKey * self,
                          GumStalker * stalker,
                          GumStalkerTransformer * transformer,
                          GumEventType sink_mask,
                          GumThreadId thread_id)
{
  GumStalkerTransformerInterface * iface;

  self->transformer = (transformer != NULL)
      ? g_object_ref (transformer)
      : gum_stalker_transformer_make_default ();
  iface = GUM_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  self->cache_key = gum_stalker_transformer_get_cache_key (self->transformer);

  self->cache_regions = NULL;
  self->n_cache_regions = 0;
  if (iface->get_cache_regions != NULL)
  {
    self->cache_regions = iface->get_cache_regions (self->transformer,
        &self->n_cache_regions);
  }

  self->exclusions = NULL;
  self->n_exclusions = 0;
  if (iface->get_exclusions != NULL)
  {
    self->exclusions = iface->get_exclusions (self->transformer, thread_id,
        &self->n_exclusions);
  }

  self->sink_mask = sink_mask &
      (GUM_EXEC | GUM_CALL | GUM_RET | GUM_BLOCK | GUM_COMPILE);

  self->user_data_use = (iface->get_user_data_use != NULL)
      ? iface->get_user_data_use (self->transformer)
      : GUM_STALKER_USER_DATA_EMBEDDED;
  self->user_data = (iface->get_user_data != NULL)
      ? iface->get_user_data (self->transformer, thread_id)
      : NULL;

  self->trust_class =
      gum_code_store_key_classify_trust (stalker->trust_threshold);

#ifdef GUM_HAVE_STALKER_CACHE
  GUM_STALKER_LOCK (stalker);
  self->cache = (stalker->cache != NULL)
      ? _gum_stalker_cache_ref (stalker->cache)
      : NULL;
  GUM_STALKER_UNLOCK (stalker);
#endif
}

static void
gum_code_store_key_clear (GumCodeStoreKey * self)
{
#ifdef GUM_HAVE_STALKER_CACHE
  if (self->cache != NULL)
    _gum_stalker_cache_unref (self->cache);
#endif

  g_object_unref (self->transformer);
}

static gboolean
gum_code_store_key_is_shareable (const GumCodeStoreKey * self,
                                 GumStalker * stalker)
{
  return self->cache_key != NULL &&
      _gum_stalker_generated_code_is_thread_agnostic () &&
      stalker->code_write_mode != GUM_CODE_WRITE_WHILE_THAWED;
}

static gboolean
gum_code_store_key_equals (const GumCodeStoreKey * self,
                           const GumCodeStoreKey * other)
{
  if (self->transformer != other->transformer &&
      (strcmp (self->cache_key, other->cache_key) != 0 ||
       !gum_code_store_key_cache_regions_equal (self->cache_regions,
          self->n_cache_regions, other->cache_regions,
          other->n_cache_regions)))
  {
    return FALSE;
  }

  return gum_code_store_key_exclusions_equal (self->exclusions,
          self->n_exclusions, other->exclusions, other->n_exclusions) &&
      self->sink_mask == other->sink_mask &&
      self->user_data_use == other->user_data_use &&
      (self->user_data_use == GUM_STALKER_USER_DATA_INDIRECT ||
       self->user_data == other->user_data) &&
      self->trust_class == other->trust_class
#ifdef GUM_HAVE_STALKER_CACHE
      && self->cache == other->cache
#endif
      ;
}

static gboolean
gum_code_store_key_cache_regions_equal (const GumStalkerCacheRegion * a,
                                        guint n_a,
                                        const GumStalkerCacheRegion * b,
                                        guint n_b)
{
  guint i;

  if (n_a != n_b)
    return FALSE;

  for (i = 0; i != n_a; i++)
  {
    if (strcmp (a[i].name, b[i].name) != 0 ||
        a[i].range.base_address != b[i].range.base_address ||
        a[i].range.size != b[i].range.size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_code_store_key_exclusions_equal (const GumMemoryRange * a,
                                     guint n_a,
                                     const GumMemoryRange * b,
                                     guint n_b)
{
  if (n_a != n_b)
    return FALSE;

  return n_a == 0 || memcmp (a, b, n_a * sizeof (GumMemoryRange)) == 0;
}

static gint
gum_code_store_key_classify_trust (gint trust_threshold)
{
  if (trust_threshold < 0)
    return -1;

  return (trust_threshold == 0) ? 0 : 1;
}

static GumExecBlock *
_gum_exec_block_new (GumExecCtx * ctx)
{
  GumCodeStore * store = ctx->store;
  GumStalker * stalker = store->stalker;
  GumExecBlock * block;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumDataSlab * data_slab;
  gpointer trampoline;
  gsize code_available, slow_available;

  _gum_code_store_maybe_create_new_code_slabs (store, ctx);
  _gum_code_store_maybe_create_new_data_slab (store);

  code_slab = store->code_slab;
  slow_slab = store->slow_slab;
  data_slab = store->data_slab;

  trampoline =
      _gum_slab_reserve (&code_slab->slab, GUM_STALKER_TRAMPOLINE_SIZE);

  code_available = _gum_slab_available (&code_slab->slab);
  slow_available = _gum_slab_available (&slow_slab->slab);

  block = _gum_slab_reserve (&data_slab->slab, sizeof (GumExecBlock));

  block->next = store->block_list;
  store->block_list = block;

  block->store = store;
  block->code_slab = code_slab;
  block->slow_slab = slow_slab;

  block->code_start = _gum_slab_cursor (&code_slab->slab);
  block->slow_start = _gum_slab_cursor (&slow_slab->slab);

  _gum_stalker_thaw (stalker, trampoline,
      GUM_STALKER_TRAMPOLINE_SIZE + code_available);
  _gum_stalker_thaw (stalker, block->slow_start, slow_available);

  _gum_exec_block_write_trampoline (block);

  return block;
}

static void
_gum_code_store_maybe_create_new_code_slabs (GumCodeStore * store,
                                             GumExecCtx * ctx)
{
  gsize code_available, pool_available, slow_available;
  gboolean enough_code, enough_pool, enough_slow;

  code_available = _gum_slab_available (&store->code_slab->slab);
  pool_available = _gum_slab_available (&store->code_slab->pool->slab);
  slow_available = _gum_slab_available (&store->slow_slab->slab);

  /*
   * Whilst we don't write the inline cache entry into the code slab any more,
   * we do write an unrolled loop which walks the table looking for the right
   * entry, so we need to ensure we have some extra space for that anyway.
   */
  enough_code = code_available >= GUM_STALKER_TRAMPOLINE_SIZE +
      GUM_STALKER_BLOCK_WORST_CASE_CAPACITY +
      _gum_stalker_get_ic_entry_size (store->stalker);
  enough_pool = pool_available >= GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY;
  enough_slow = slow_available >= GUM_STALKER_BLOCK_WORST_CASE_CAPACITY;
  if (enough_code && enough_pool && enough_slow)
    return;

  gum_code_store_add_code_slab (store, gum_code_slab_new (store));
  gum_code_store_add_slow_slab (store,
      _gum_slab_end (&store->code_slab->pool->slab));

  gum_code_store_write_helpers (store, ctx);
}

static void
_gum_code_store_maybe_create_new_data_slab (GumCodeStore * store)
{
  GumDataSlab * data_slab = store->data_slab;
  gsize data_available;

  data_available = _gum_slab_available (&data_slab->slab);

  if (data_available >= GUM_DATA_BLOCK_MIN_CAPACITY +
      _gum_stalker_get_ic_entry_size (store->stalker))
    return;

  gum_code_store_add_data_slab (store,
      gum_data_slab_new (store, store->stalker->data_slab_size_dynamic));
}

static void
_gum_exec_block_write_trampoline (GumExecBlock * block)
{
  GumArm64Writer * cw = &block->store->writers.code_writer;

  gum_reset_code_writer (cw, _gum_exec_block_get_trampoline (block),
      block->code_slab->slab.writable_delta, block->code_slab->pool);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X22, GUM_ADDRESS (block));
  gum_arm64_writer_put_b_imm (cw,
      GUM_ADDRESS (block->code_slab->invalidators[0]));
  gum_arm64_writer_flush (cw);
  gum_sync_literal_pool (cw, block->code_slab->pool);
}

static gpointer
_gum_exec_block_get_trampoline (GumExecBlock * block)
{
  return block->code_start - GUM_STALKER_TRAMPOLINE_SIZE;
}

static void
_gum_exec_block_clear (GumExecBlock * block)
{
  _gum_exec_block_release_callouts (block);

  block->storage_block = NULL;
}

static void
_gum_exec_block_release_callouts (GumExecBlock * block)
{
  const GumCalloutEntry * entry;

  for (entry = block->last_callout; entry != NULL; entry = entry->next)
  {
    if (entry->data_destroy != NULL)
      entry->data_destroy (entry->data);
  }
  block->last_callout = NULL;
}

static gconstpointer
gum_exec_ctx_check_address_for_exclusion (GumExecCtx * ctx,
                                          gconstpointer address)
{
  if (ctx->activation_target != NULL)
    return address;

  if (_gum_code_store_is_excluding_call (ctx->store, address))
    return NULL;

  return address;
}

static void
_gum_exec_block_commit (GumExecBlock * block)
{
  GumStalker * stalker = block->store->stalker;
  gsize snapshot_size;

  snapshot_size =
      _gum_stalker_snapshot_space_needed_for (stalker, block->real_size);
  memcpy (_gum_slab_writable (&block->code_slab->slab,
        _gum_exec_block_get_snapshot_start (block)),
      block->real_start, snapshot_size);

  block->capacity = block->code_size + snapshot_size;

  _gum_slab_reserve (&block->code_slab->slab, block->capacity);
  _gum_stalker_freeze (stalker, _gum_exec_block_get_trampoline (block),
      GUM_STALKER_TRAMPOLINE_SIZE + block->code_size);

  _gum_slab_reserve (&block->slow_slab->slab, block->slow_size);
  _gum_stalker_freeze (stalker, block->slow_start, block->slow_size);
}

static void
_gum_exec_block_invalidate (GumExecBlock * block)
{
  block->invalidated = TRUE;
  _gum_exec_block_update_patch_point (block);
}

static void
_gum_exec_block_update_patch_point (GumExecBlock * block)
{
  _gum_exec_block_route_entry (block,
      _gum_exec_block_compute_entry_target (block), GUM_FIELD_WRITE_PATCH,
      NULL);
}

static gconstpointer
_gum_exec_block_compute_entry_target (GumExecBlock * block)
{
  if (block->invalidated ||
      _gum_code_store_awaits_activation_at (block->store, block->real_start))
  {
    return _gum_exec_block_get_trampoline (block);
  }

  if (block->storage_block == NULL)
    return NULL;

  return _gum_exec_block_get_body (block->storage_block);
}

static void
_gum_exec_block_route_entry (GumExecBlock * block,
                             gconstpointer target,
                             GumFieldWriteMode mode,
                             GumCodeWriteBatch * batch)
{
  gpointer field = _gum_exec_block_get_patch_point (block);

  _gum_code_store_update_field (block->store, &block->code_slab->slab, field,
      _gum_stalker_encode_jump (GUM_ADDRESS (field),
        GUM_ADDRESS (_gum_exec_block_resolve_entry (block, target))),
      mode, batch);
}

static gconstpointer
_gum_exec_block_resolve_entry (GumExecBlock * block,
                               gconstpointer target)
{
  GumCodeStore * store = block->store;
  gpointer trampoline = _gum_exec_block_get_trampoline (block);
  gconstpointer far_target = NULL;

  if (target != NULL && target != trampoline &&
      !_gum_code_store_can_enter_directly (store,
        _gum_exec_block_get_patch_point (block), target))
  {
    far_target = target;
    target = trampoline;
  }

  g_atomic_pointer_set (&block->far_target, far_target);

  return target;
}

#ifdef GUM_HAVE_STALKER_CACHE

static gboolean
_gum_exec_block_enters_through (GumExecBlock * block,
                                gconstpointer target)
{
  const guint32 * field = _gum_exec_block_get_patch_point (block);

  return *field ==
      _gum_stalker_encode_jump (GUM_ADDRESS (field), GUM_ADDRESS (target));
}

#endif

static gpointer
_gum_exec_block_get_patch_point (GumExecBlock * block)
{
  return block->code_start + GUM_STALKER_ENTRY_FIELD_OFFSET;
}

static gpointer
_gum_exec_block_get_body (GumExecBlock * block)
{
  return block->code_start + GUM_STALKER_BODY_OFFSET;
}

static gpointer
_gum_exec_block_get_snapshot_start (GumExecBlock * block)
{
  return block->code_start + block->code_size;
}

static gboolean
_gum_exec_block_matches_real_code (GumExecBlock * block)
{
  GumExecBlock * version = (block->storage_block != NULL)
      ? block->storage_block
      : block;

  return memcmp (block->real_start,
      _gum_exec_block_get_snapshot_start (version), version->real_size) == 0;
}

static void
_gum_exec_block_add_flags (GumExecBlock * block,
                           GumExecBlockFlags flags)
{
  g_atomic_int_or (&block->flags, flags);
}

static void
gum_exec_block_backpatch_call (GumExecBlock * block,
                               GumExecCtx * ctx,
                               GumExecBlock * from,
                               gpointer from_insn,
                               gsize code_offset,
                               gpointer ret_real_address)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!gum_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (!_gum_code_store_link (ctx->store, ctx, from, code_offset, target))
    return;

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_CALL;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.call.code_offset = code_offset;
    p.call.opened_prolog = GUM_PROLOG_NONE;
    p.call.ret_real_address = ret_real_address;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_backpatch_jmp (GumExecBlock * block,
                              GumExecCtx * ctx,
                              GumExecBlock * from,
                              gpointer from_insn,
                              gsize code_offset)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!gum_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (!_gum_code_store_link (ctx->store, ctx, from, code_offset, target))
    return;

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_JMP;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.jmp.code_offset = code_offset;
    p.jmp.opened_prolog = GUM_PROLOG_NONE;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_backpatch_inline_cache (GumExecBlock * block,
                                       GumExecCtx * ctx,
                                       GumExecBlock * from,
                                       gpointer from_insn)
{
  gboolean just_unfollowed;
  gpointer target;
  gboolean published;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!gum_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (from->ic_entries == NULL)
    return;

  if (target == block->code_start)
  {
    published = _gum_code_store_publish_ic_entry (ctx->store, from->ic_entries,
        _gum_exec_block_get_ic_entry (block));
  }
  else
  {
    published = _gum_code_store_publish_new_ic_entry (ctx->store,
        from->ic_entries, block->real_start, target);
  }
  if (!published)
    return;

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_INLINE_CACHE;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_backpatch_jump_target (GumExecBlock * block,
                                      GumExecCtx * ctx,
                                      GumExecBlock * from,
                                      gpointer from_insn)
{
  gum_exec_block_backpatch_branch_target (block, ctx, from, from_insn,
      ctx->jump_targets, GUM_BACKPATCH_JUMP_TARGET);
}

static void
gum_exec_block_backpatch_call_target (GumExecBlock * block,
                                      GumExecCtx * ctx,
                                      GumExecBlock * from,
                                      gpointer from_insn)
{
  gboolean exclusions_suspended;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended)
    return;

  gum_exec_block_backpatch_branch_target (block, ctx, from, from_insn,
      ctx->call_targets, GUM_BACKPATCH_CALL_TARGET);
}

static void
gum_exec_block_backpatch_branch_target (GumExecBlock * block,
                                        GumExecCtx * ctx,
                                        GumExecBlock * from,
                                        gpointer from_insn,
                                        GumIcEntry ** targets,
                                        GumBackpatchType type)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_uses_branch_targets (ctx))
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!gum_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (target != block->code_start)
    return;

  if (!_gum_code_store_publish_branch_target (ctx->store, targets,
      _gum_exec_block_get_ic_entry (block)))
  {
    return;
  }

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = type;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static GumIcEntry *
_gum_exec_block_get_ic_entry (GumExecBlock * block)
{
  G_STATIC_ASSERT (G_STRUCT_OFFSET (GumExecBlock, code_start) ==
      G_STRUCT_OFFSET (GumExecBlock, real_start) +
      G_STRUCT_OFFSET (GumIcEntry, code_start));

  return (GumIcEntry *) &block->real_start;
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_branch_insn (GumExecBlock * block,
                                       GumGeneratorContext * gc)
{
  GumCodeStore * store = block->store;
  GumExecCtx * ctx = gc->ctx;
  GumInstruction * insn = gc->instruction;
  const guint id = insn->ci->id;
  GumArm64Writer * cw = gc->code_writer;
  cs_arm64 * arm64 = &insn->ci->detail->arm64;
  cs_arm64_op * op = &arm64->operands[0];
  cs_arm64_op * op2 = NULL;
  cs_arm64_op * op3 = NULL;
  arm64_cc cc = arm64->cc;
  gboolean is_conditional;
  GumBranchTarget target = { 0, };

  g_assert (arm64->op_count != 0);

  is_conditional = (id == ARM64_INS_B && cc != ARM64_CC_INVALID) ||
      (id == ARM64_INS_CBZ) || (id == ARM64_INS_CBNZ) ||
      (id == ARM64_INS_TBZ) || (id == ARM64_INS_TBNZ);

  target.origin_ip = insn->end;

  switch (id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BL:
      g_assert (op->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
      g_assert (op->type == ARM64_OP_REG);

      target.reg = op->reg;

      break;
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
      op2 = &arm64->operands[1];

      g_assert (op->type == ARM64_OP_REG);
      g_assert (op2->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op2->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
      op2 = &arm64->operands[1];
      op3 = &arm64->operands[2];

      g_assert (op->type == ARM64_OP_REG);
      g_assert (op2->type == ARM64_OP_IMM);
      g_assert (op3->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op3->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    default:
      g_assert_not_reached ();
  }

  switch (id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
    {
      gpointer is_false;
      GumExecCtxReplaceCurrentBlockFunc regular_entry_func, cond_entry_func;

      gum_arm64_relocator_skip_one (gc->relocator);

      is_false =
          GUINT_TO_POINTER ((GPOINTER_TO_UINT (insn->start) << 16) | 0xbeef);

      if (is_conditional)
      {
        gum_exec_block_close_prolog (block, gc, gc->code_writer);

        regular_entry_func = NULL;

        /* jump to is_false if is_false */
        switch (id)
        {
          case ARM64_INS_B:
          {
            arm64_cc not_cc;

            g_assert (cc != ARM64_CC_INVALID);
            g_assert (cc > ARM64_CC_INVALID);
            g_assert (cc <= ARM64_CC_NV);

            not_cc = cc + 2 * (cc % 2) - 1;
            gum_arm64_writer_put_b_cond_label (cw, not_cc, is_false);

            cond_entry_func = GUM_ENTRYGATE (jmp_cond_cc);

            break;
          }
          case ARM64_INS_CBZ:
            gum_arm64_writer_put_cbnz_reg_label (cw, op->reg, is_false);
            cond_entry_func = GUM_ENTRYGATE (jmp_cond_cbz);
            break;
          case ARM64_INS_CBNZ:
            gum_arm64_writer_put_cbz_reg_label (cw, op->reg, is_false);
            cond_entry_func = GUM_ENTRYGATE (jmp_cond_cbnz);
            break;
          case ARM64_INS_TBZ:
            gum_arm64_writer_put_tbnz_reg_imm_label (cw, op->reg, op2->imm,
                is_false);
            cond_entry_func = GUM_ENTRYGATE (jmp_cond_tbz);
            break;
          case ARM64_INS_TBNZ:
            gum_arm64_writer_put_tbz_reg_imm_label (cw, op->reg, op2->imm,
                is_false);
            cond_entry_func = GUM_ENTRYGATE (jmp_cond_tbnz);
            break;
          default:
            cond_entry_func = NULL;
            g_assert_not_reached ();
        }
      }
      else
      {
        if (target.reg != ARM64_REG_INVALID)
          regular_entry_func = GUM_ENTRYGATE (jmp_reg);
        else
          regular_entry_func = GUM_ENTRYGATE (jmp_imm);
        cond_entry_func = NULL;
      }

      gum_exec_block_write_jmp_transfer_code (block, &target,
          is_conditional ? cond_entry_func : regular_entry_func, gc);

      if (is_conditional)
      {
        GumBranchTarget cond_target = { 0, };

        cond_target.absolute_address = insn->end;
        cond_target.reg = ARM64_REG_INVALID;

        gum_arm64_writer_put_label (cw, is_false);

        gum_exec_block_write_jmp_transfer_code (block, &cond_target,
            cond_entry_func, gc);
      }

      break;
    }
    case ARM64_INS_BL:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
    {
      gboolean target_is_excluded = FALSE;

      if ((store->key.sink_mask & GUM_CALL) != 0)
      {
        gum_exec_block_write_call_event_code (block, &target, gc,
            GUM_CODE_INTERRUPTIBLE);
      }

      if (target.reg == ARM64_REG_INVALID)
      {
        gboolean call_is_excluded = _gum_code_store_is_excluding_call (store,
            target.absolute_address);

        if (gc->activation_target != NULL)
        {
          if (call_is_excluded)
            block->flags |= GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;
        }
        else
        {
          target_is_excluded = call_is_excluded;
#ifdef GUM_HAVE_STALKER_CACHE
          _gum_block_recorder_note_call_check (&store->recorder,
              target.absolute_address, target_is_excluded);
#endif
        }
      }

      if (target_is_excluded)
      {
        GumBranchTarget next_instruction = { 0, };

        gum_exec_block_close_prolog (block, gc, gc->code_writer);

        /*
         * Since write_begin_call() and write_end_call() are implemented as
         * generated code, we can make the necessary updates to the ExecCtx
         * without the overhead of opening and closing a prolog.
         */
        gum_exec_ctx_write_begin_call (ctx, cw, insn->end);
        gum_arm64_relocator_write_one (gc->relocator);
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
        _gum_exec_block_add_excluded_call (block, cw->pc,
            gum_arm64_writer_offset (cw), insn->end);
#endif
        gum_exec_ctx_write_end_call (ctx, cw);

        next_instruction.absolute_address = insn->end;
        next_instruction.reg = ARM64_REG_INVALID;
        gum_exec_block_write_jmp_transfer_code (block, &next_instruction,
            GUM_ENTRYGATE (excluded_call_imm), gc);

        return GUM_REQUIRE_NOTHING;
      }

      gum_arm64_relocator_skip_one (gc->relocator);
      gum_exec_block_write_call_invoke_code (block, &target, gc);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  return GUM_REQUIRE_NOTHING;
}

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION

static void
_gum_exec_block_add_excluded_call (GumExecBlock * block,
                                   GumAddress return_address,
                                   gsize code_offset,
                                   gpointer real_return_address)
{
  GumCodeStore * store = block->store;

  _gum_address_map_insert (&store->excluded_calls,
      GSIZE_TO_POINTER (return_address), real_return_address);

#ifdef GUM_HAVE_STALKER_CACHE
  if (store->recorder.active)
  {
    GumCachedExcludedCall * call;

    call = gum_metal_array_append (&store->recorder.excluded_calls);
    call->code_offset = code_offset;
    call->real_offset = (guint8 *) real_return_address - block->real_start;
  }
#endif
}

#endif

static GumVirtualizationRequirements
gum_exec_block_virtualize_ret_insn (GumExecBlock * block,
                                    GumGeneratorContext * gc)
{
  GumInstruction * insn;
  cs_arm64 * arm64;
  cs_arm64_op * op;
  arm64_reg ret_reg;

  if ((block->store->key.sink_mask & GUM_RET) != 0)
    gum_exec_block_write_ret_event_code (block, gc, GUM_CODE_INTERRUPTIBLE);

  insn = gc->instruction;
  arm64 = &insn->ci->detail->arm64;

  if (arm64->op_count == 0)
  {
    ret_reg = ARM64_REG_X30;
  }
  else
  {
    g_assert (arm64->op_count == 1);

    op = &arm64->operands[0];
    g_assert (op->type == ARM64_OP_REG);

    ret_reg = op->reg;
  }
  gum_arm64_relocator_skip_one (gc->relocator);
  gum_exec_block_write_ret_transfer_code (block, gc, ret_reg);

  return GUM_REQUIRE_NOTHING;
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_sysenter_insn (GumExecBlock * block,
                                         GumGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  return gum_exec_block_virtualize_linux_sysenter (block, gc);
#else
  return GUM_REQUIRE_RELOCATION;
#endif
}

#ifdef HAVE_LINUX

static GumVirtualizationRequirements
gum_exec_block_virtualize_linux_sysenter (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  GumArm64Writer * cw = gc->code_writer;
  const cs_insn * insn = gc->instruction->ci;
  gconstpointer perform_clone_syscall = cw->code + 1;
  gconstpointer perform_regular_syscall = cw->code + 2;
  gconstpointer perform_next_instruction = cw->code + 3;

  gum_arm64_relocator_skip_one (gc->relocator);

  if (gc->opened_prolog != GUM_PROLOG_NONE)
    gum_exec_block_close_prolog (block, gc, cw);

  gum_exec_ctx_write_spill_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  gum_arm64_writer_put_mov_reg_nzcv (cw, ARM64_REG_X15);

  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
      ARM64_REG_X8, __NR_clone);
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X17,
      perform_clone_syscall);
  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
      ARM64_REG_X8, __NR_clone3);
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X17,
      perform_clone_syscall);
  gum_arm64_writer_put_b_label (cw, perform_regular_syscall);

  gum_arm64_writer_put_label (cw, perform_clone_syscall);
  gum_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X15);
  gum_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  gum_exec_block_put_aligned_syscall (block, gc, insn);
  gum_arm64_writer_put_b_label (cw, perform_next_instruction);

  gum_arm64_writer_put_label (cw, perform_regular_syscall);
  gum_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X15);
  gum_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  gum_arm64_writer_put_bytes (cw, insn->bytes, 4);

  gum_arm64_writer_put_label (cw, perform_next_instruction);

  return GUM_REQUIRE_NOTHING;
}

static void
gum_exec_block_put_aligned_syscall (GumExecBlock * block,
                                    GumGeneratorContext * gc,
                                    const cs_insn * insn)
{
  GumArm64Writer * cw = gc->code_writer;
  gsize page_size, page_mask;
  guint page_offset_start, pad_start;
  guint page_offset_end, pad_end;
  guint i;
  gconstpointer start = cw->code + 1;
  gconstpointer not_child = cw->code + 2;
  gconstpointer end = cw->code + 3;

  /*
   * If we have reached this point, then we know that the syscall being
   * performed was a clone. This means that both the calling thread and the
   * newly spawned thread will begin execution from the point immediately after
   * the SVC instruction. However, this causes a potential race condition, if
   * the calling thread attempts to either compile a new block, or backpatch
   * an existing one in the same page. During patching the block may be thawed
   * leading to the target thread (which may be stalled at the mercy of the
   * scheduler) attempting to execute a non-executable page.
   */

  page_size = gum_query_page_size ();
  page_mask = page_size - 1;

  page_offset_start = GPOINTER_TO_SIZE (cw->code) & page_mask;
  g_assert ((page_offset_start % 4) == 0);
  pad_start = (page_size - page_offset_start) / 4;

  if (pad_start != 0)
  {
    gum_arm64_writer_put_b_label (cw, start);

    for (i = 0; i != pad_start; i++)
      gum_arm64_writer_put_brk_imm (cw, 15);

    gum_arm64_writer_put_label (cw, start);
  }

  gum_arm64_writer_put_bytes (cw, insn->bytes, insn->size);
  gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X0, not_child);

  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (gc->instruction->end));
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);

  gum_arm64_writer_put_label (cw, not_child);

  page_offset_end = GPOINTER_TO_SIZE (cw->code) & page_mask;
  g_assert ((page_offset_end % 4) == 0);
  pad_end = (page_size - page_offset_end) / 4;

  if (pad_end != 0)
  {
    gum_arm64_writer_put_b_label (cw, end);

    for (i = 0; i != pad_end; i++)
      gum_arm64_writer_put_brk_imm (cw, 16);

    gum_arm64_writer_put_label (cw, end);
  }
}

#endif

static void
gum_exec_block_write_call_invoke_code (GumExecBlock * block,
                                       const GumBranchTarget * target,
                                       GumGeneratorContext * gc)
{
  GumExecCtx * ctx = gc->ctx;
  GumStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  GumArm64Writer * cw = gc->code_writer;
  GumArm64Writer * cws = gc->slow_writer;
  GumAddress ret_real_address = GUM_ADDRESS (gc->instruction->end);
  gconstpointer is_excluded = cw->code + 1;
  gconstpointer keep_this_blr = cw->code + 2;
  gboolean can_backpatch_statically;
  GumAddress link_site;
  GumPrologType second_prolog;
  GumExecCtxReplaceCurrentBlockFunc entry_func;

  can_backpatch_statically =
      trust_threshold >= 0 &&
      target->reg == ARM64_REG_INVALID;

  if (can_backpatch_statically)
  {
    gum_exec_block_close_prolog (block, gc, cw);
    gum_exec_ctx_write_adjust_depth (ctx, cw, 1);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR, ret_real_address);

    link_site = cw->pc;
#ifdef GUM_HAVE_STALKER_CACHE
    _gum_block_recorder_note_link (&block->store->recorder, block, link_site,
        target->absolute_address);
#endif
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }
  else if (trust_threshold >= 0)
  {
    arm64_reg result_reg;

    gum_exec_ctx_write_adjust_depth (ctx, cw, 1);
    gum_exec_block_close_prolog (block, gc, cw);

    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     *
     * If the low bit of the target address is set, then this denotes an
     * excluded call and we therefore branch further down the fast slab to
     * handle it.
     */
    result_reg = gum_exec_block_write_inline_cache_code (block, target->reg,
        GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS, gc, cw, cws);

    gum_arm64_writer_put_tbnz_reg_imm_label (cw, result_reg, 0, is_excluded);

    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR, ret_real_address);
    gum_arm64_writer_put_br_reg_no_auth (cw, result_reg);

    /* Handle excluded call */
    gum_arm64_writer_put_label (cw, is_excluded);
    gum_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  }
  else
  {
    gum_exec_ctx_write_adjust_depth (ctx, cw, 1);
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }

  /* Slow Path */

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);
  second_prolog = gc->opened_prolog;

  if (target->reg == ARM64_REG_INVALID)
  {
    entry_func = GUM_ENTRYGATE (call_imm);
  }
  else
  {
    /*
     * Check if the call target is excluded, and branch further down the slow
     * slab to perform any necessary backpatching before it is called.
     */
    gum_exec_block_write_load_branch_target (block, target, gc, cws);
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_ctx_check_address_for_exclusion), 2,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X15);

    gum_arm64_writer_put_cbz_reg_label (cws, ARM64_REG_X0, keep_this_blr);

    entry_func = GUM_ENTRYGATE (call_reg);
  }

  /*
   * Fetch the relevant block using the entry gate.
   */
  gum_exec_block_write_load_branch_target (block, target, gc, cws);
  gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (cws,
      GUM_ADDRESS (entry_func), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X15,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  /* Perform any relevant backpatching */
  if (trust_threshold >= 0)
  {
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
  }

  if (can_backpatch_statically)
  {
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_call), 6,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
        GUM_ARG_ADDRESS, link_site - GUM_ADDRESS (block->code_start),
        GUM_ARG_ADDRESS, ret_real_address);
  }
  else if (trust_threshold >= 0)
  {
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_inline_cache), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_call_target), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  }

  /* Branch to the target block */
  gum_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  if (!can_backpatch_statically)
  {
    gum_arm64_writer_put_ldr_reg_address (cws, ARM64_REG_LR,
        ret_real_address);
  }
  gum_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);

  if (target->reg != ARM64_REG_INVALID)
  {
    GumInstruction * insn = gc->instruction;
    GumBranchTarget next_insn_as_target = { 0, };

    next_insn_as_target.absolute_address = insn->end;
    next_insn_as_target.reg = ARM64_REG_INVALID;

    /* Handle excluded calls */
    gum_arm64_writer_put_label (cws, keep_this_blr);

    gc->opened_prolog = second_prolog;

    if (trust_threshold >= 0)
    {
      gum_exec_block_write_load_branch_target (block, target, gc, cws);
      gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);

      /*
       * Backpatch the excluded call into the same inline cache used for
       * non-excluded calls above. We set the low bit of the code_address to
       * denote that this should be handled as an excluded call.
       */
      gum_arm64_writer_put_call_address_with_arguments (cws,
          GUM_ADDRESS (gum_exec_block_backpatch_excluded_call), 4,
          GUM_ARG_ADDRESS, GUM_ADDRESS (block),
          GUM_ARG_REGISTER, ARM64_REG_X1,
          GUM_ARG_REGISTER, ARM64_REG_X15,
          GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
    }

    gum_exec_block_close_prolog (block, gc, cws);

    /* Branch back to the fast slab to actually execute the target function */
    gum_exec_block_write_slab_transfer_code (cws, cw);

    /* Fast Path */
    gum_exec_ctx_write_adjust_depth (ctx, cw, -1);
    gum_exec_ctx_write_begin_call (ctx, cw, gc->instruction->end);

    /*
     * We use the original target register as the target for the branch and
     * therefore don't have to strip the low bit from the target address
     * returned from the inline cache code.
     */
    gum_arm64_writer_put_bytes (cw, insn->start, insn->ci->size);

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
    _gum_exec_block_add_excluded_call (block, cw->pc,
        gum_arm64_writer_offset (cw), insn->end);
#endif

    gum_exec_ctx_write_end_call (ctx, cw);

    /*
     * Write the standard jmp transfer code to vector to the instruction
     * immediately following the call.
     */
    gum_exec_block_write_jmp_transfer_code (block, &next_insn_as_target,
        GUM_ENTRYGATE (excluded_call_reg), gc);
  }
}

static void
gum_exec_ctx_write_begin_call (GumExecCtx * ctx,
                               GumArm64Writer * cw,
                               gpointer ret_addr)
{
  gum_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);

  /* ctx->pending_return_location = ret_addr; */
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (ret_addr));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, pending_return_location));

  /* ctx->pending_calls++ */
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X17, ARM64_REG_X17, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));

  gum_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
}

static void
gum_exec_ctx_write_end_call (GumExecCtx * ctx,
                             GumArm64Writer * cw)
{
  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      GUM_RED_ZONE_SIZE + 16);
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);

  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);
  gum_write_scratch_regs_to_shadow (cw, ARM64_REG_X16);

  /* ctx->pending_calls-- */
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));
  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17, ARM64_REG_X17, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));

  gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      GUM_RED_ZONE_SIZE + 16);
}

static void
gum_write_scratch_regs_to_shadow (GumArm64Writer * cw,
                                  arm64_reg ctx_reg)
{
  arm64_reg reg;

  for (reg = GUM_SCRATCH_REG_BOTTOM; reg <= GUM_SCRATCH_REG_TOP; reg += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, reg, reg + 1, ctx_reg,
        gum_scratch_shadow_offset (reg), GUM_INDEX_SIGNED_OFFSET);
  }
}

static void
gum_exec_block_write_load_branch_target (GumExecBlock * block,
                                         const GumBranchTarget * target,
                                         GumGeneratorContext * gc,
                                         GumArm64Writer * cw)
{
  if (target->reg == ARM64_REG_INVALID)
  {
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X15,
        GUM_ADDRESS (target->absolute_address));
  }
  else
  {
    gum_load_real_register_into (ARM64_REG_X15, target->reg, gc, cw);
    if ((block->store->stalker->cpu_features & GUM_CPU_PTRAUTH) != 0)
      gum_arm64_writer_put_xpaci_reg (cw, ARM64_REG_X15);
  }
}

static void
gum_load_real_register_into (arm64_reg target_register,
                             arm64_reg source_register,
                             GumGeneratorContext * gc,
                             GumArm64Writer * cw)
{
  if (gc->opened_prolog == GUM_PROLOG_MINIMAL)
  {
    gum_load_real_register_from_minimal_frame_into (target_register,
        source_register, gc, cw);
    return;
  }
  else if (gc->opened_prolog == GUM_PROLOG_FULL)
  {
    gum_load_real_register_from_full_frame_into (target_register,
        source_register, gc, cw);
    return;
  }

  g_assert_not_reached ();
}

/*
 * The layout of the MINIMAL context is actually the same as the FULL context,
 * except that the callee saved registers are not stored into the GumCpuContext.
 * Instead we must retrieve these directly from the register itself. With the
 * are not restored from the MINIMAL context. Since they are callee saved, any
 * C functions which are called from Stalker will be guaranteed not to clobber
 * them either.
 */
static void
gum_load_real_register_from_minimal_frame_into (arm64_reg target_register,
                                                arm64_reg source_register,
                                                GumGeneratorContext * gc,
                                                GumArm64Writer * cw)
{
  if (source_register >= ARM64_REG_X0 && source_register <= ARM64_REG_X18)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, x) +
        ((source_register - ARM64_REG_X0) * 8));
  }
  else if (source_register == ARM64_REG_X19 || source_register == ARM64_REG_X20)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        sizeof (GumCpuContext) + ((source_register - ARM64_REG_X19) * 8));
  }
  else if (source_register == ARM64_REG_X29)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, fp));
  }
  else if (source_register == ARM64_REG_X30)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, lr));
  }
  else
  {
    gum_arm64_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
gum_load_real_register_from_full_frame_into (arm64_reg target_register,
                                             arm64_reg source_register,
                                             GumGeneratorContext * gc,
                                             GumArm64Writer * cw)
{
  if (source_register >= ARM64_REG_X0 && source_register <= ARM64_REG_X28)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, x) +
        ((source_register - ARM64_REG_X0) * 8));
  }
  else if (source_register == ARM64_REG_X29)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, fp));
  }
  else if (source_register == ARM64_REG_X30)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, lr));
  }
  else
  {
    gum_arm64_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
gum_exec_block_backpatch_excluded_call (GumExecBlock * block,
                                        GumExecCtx * ctx,
                                        gpointer target,
                                        gpointer from_insn)
{
  gboolean just_unfollowed, published_to_ic, published_to_call_targets;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  published_to_ic = _gum_code_store_publish_new_ic_entry (ctx->store,
      block->ic_entries, target, (guint8 *) target + 1);
  published_to_call_targets =
      gum_exec_ctx_publish_excluded_call_target (ctx, target);
  if (!published_to_ic && !published_to_call_targets)
    return;

  /*
   * We can prefetch backpatches to excluded calls since we are dealing with
   * real rather than instrumented addresses. Whilst blocks may not necessarily
   * be instrumented in the same location in the forkserver and its child
   * (block may not be compiled in the same order for example, or allocators may
   * be non-deterministic), since the address space is the same for each, the
   * real addresses which we are dealing with here will be the same. Note that
   * this is contrary to backpatches for returns into the slab.
   */
  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_EXCLUDED_CALL;
    p.to = target;
    p.from = block->real_start;
    p.from_insn = from_insn;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_write_jmp_transfer_code (GumExecBlock * block,
                                        const GumBranchTarget * target,
                                        GumExecCtxReplaceCurrentBlockFunc func,
                                        GumGeneratorContext * gc)
{
  GumStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  GumArm64Writer * cw = gc->code_writer;
  GumArm64Writer * cws = gc->slow_writer;
  gboolean can_backpatch_statically;
  GumAddress link_site;

  can_backpatch_statically =
      trust_threshold >= 0 &&
      target->reg == ARM64_REG_INVALID;

  if (can_backpatch_statically)
  {
    gum_exec_block_close_prolog (block, gc, cw);

    link_site = cw->pc;
#ifdef GUM_HAVE_STALKER_CACHE
    _gum_block_recorder_note_link (&block->store->recorder, block, link_site,
        target->absolute_address);
#endif
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }
  else if (trust_threshold >= 0)
  {
    arm64_reg result_reg;

    gum_exec_block_close_prolog (block, gc, cw);

    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     */
    result_reg = gum_exec_block_write_inline_cache_code (block, target->reg,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);
    gum_arm64_writer_put_br_reg_no_auth (cw, result_reg);
  }
  else
  {
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);

  gum_exec_block_write_load_branch_target (block, target, gc, cws);
  gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (cws,
      GUM_ADDRESS (func), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X15,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  if (trust_threshold >= 0)
  {
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
  }

  if (can_backpatch_statically)
  {
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_jmp), 5,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
        GUM_ARG_ADDRESS, link_site - GUM_ADDRESS (block->code_start));
  }
  else if (trust_threshold >= 0)
  {
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_inline_cache), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_jump_target), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  }

  gum_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  gum_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);
}

static void
gum_exec_block_write_ret_transfer_code (GumExecBlock * block,
                                        GumGeneratorContext * gc,
                                        arm64_reg ret_reg)
{
  gum_exec_block_write_chaining_return_code (block, gc, ret_reg);
}

static void
gum_exec_block_write_chaining_return_code (GumExecBlock * block,
                                           GumGeneratorContext  * gc,
                                           arm64_reg ret_reg)
{
  GumArm64Writer * cw = gc->code_writer;
  GumArm64Writer * cws = gc->slow_writer;
  GumStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  GumExecCtx * ctx = gc->ctx;
  arm64_reg result_reg;

  gum_exec_ctx_write_adjust_depth (ctx, cw, -1);

  gum_exec_block_close_prolog (block, gc, cw);

  if (trust_threshold >= 0)
  {
    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     */
    result_reg = gum_exec_block_write_inline_cache_code (block, ret_reg,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);
    gum_arm64_writer_put_br_reg_no_auth (cw, result_reg);
  }
  else
  {
    /*
     * If we don't have an inline cache, or we have a cache miss, we branch to
     * to the slow slab, never to return.
     */
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }

  /* Slow Path */

  gum_exec_ctx_write_spill_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  if (ret_reg != ARM64_REG_X16)
    gum_arm64_writer_put_mov_reg_reg (cws, ARM64_REG_X16, ret_reg);

  if ((stalker->cpu_features & GUM_CPU_PTRAUTH) != 0)
    gum_arm64_writer_put_xpaci_reg (cws, ARM64_REG_X16);

  gum_exec_ctx_write_load_current_ctx (ctx, cws, ARM64_REG_X17);
  gum_arm64_writer_put_str_reg_reg_offset (cws, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (GumExecCtx, return_at));

   gum_exec_ctx_write_restore_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);

  gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);
  gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X2, ARM64_REG_X0,
      G_STRUCT_OFFSET (GumExecCtx, return_at));

  /* Fetch the target block */
  gum_arm64_writer_put_call_address_with_arguments (cws,
      GUM_ADDRESS (GUM_ENTRYGATE (ret)), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  if (trust_threshold >= 0)
  {
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));

    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_inline_cache), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_jump_target), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    /*
     * If the user emits a BL instruction from within their transformer, then
     * this will result in control flow returning back to the code slab when
     * that function returns. The target address for this RET is therefore not
     * an instrumented block (e.g. a real address within the application which
     * has been instrumented), but actually a code address within an
     * instrumented block itself. This therefore needs to be treated as a
     * special case.
     *
     * Also since we cannot guarantee that code addresses between a Stalker
     * instance and an observer are identical (hence prefetched backpatches are
     * communicated in terms of their real address), whilst these can be
     * backpatched by adding them to the inline cache, they cannot be
     * prefetched.
     *
     * This block handles the backpatching of the entry into the inline cache,
     * but the block is still fetched by the call to `ret_slow_path` above, but
     * since ctx->current_block is not set and therefore the block is not
     * backpatched by backpatch_inline_cache() in the traditional way.
     */
    gum_load_real_register_into (ARM64_REG_X2, ret_reg, gc, cws);
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_slab), 3,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_REGISTER, ARM64_REG_X2);
  }

  gum_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  gum_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);
}

static void
gum_exec_block_write_slab_transfer_code (GumArm64Writer * from,
                                         GumArm64Writer * to)
{
  /*
   * We ensure that our code (fast) and slow slabs are allocated so that we can
   * perform an immediate branch between them. Otherwise Arm64Writer is forced
   * to perform an indirect branch and clobber a register (which is obviously
   * undesirable).
   */
  g_assert (gum_arm64_writer_can_branch_directly_between (from, from->pc,
      to->pc));
  gum_arm64_writer_put_branch_address (from, to->pc);
}

/*
 * This function is responsible for backpatching code_slab addresses into the
 * inline cache. This may be encountered, for example when control flow returns
 * following execution of a CALL instruction emitted by a transformer. Note that
 * these cannot be prefetched, since there is no guarantee that the address of
 * instrumented blocks will be the same between the forkserver and its child.
 * This may be because, for example, blocks are compiled in a different order,
 * or the allocators are non-deterministic.
 */
static void
gum_exec_block_backpatch_slab (GumExecBlock * block,
                               GumExecCtx * ctx,
                               gpointer target)
{
  gboolean just_unfollowed;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;
  if (!_gum_code_store_contains (block->store, target))
    return;

  _gum_code_store_publish_new_ic_entry (ctx->store, block->ic_entries, target,
      target);
}

static GumExecBlockFlags
gum_exec_block_query_inherited_flags (GumExecBlock * reference,
                                      gconstpointer real_address)
{
  GumExecBlock * cur;

  for (cur = reference; cur != NULL; cur = cur->next)
  {
    if ((cur->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
      return 0;

    if ((const guint8 *) real_address >= cur->real_start &&
        (const guint8 *) real_address < cur->real_start + cur->real_size)
    {
      return GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS;
    }
  }

  return 0;
}

static void
gum_exec_block_propagate_exclusive_access_state (GumExecBlock * block)
{
  GumExecBlock * block_containing_load, * cur;
  guint i;

  if ((block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  if ((block->flags & GUM_EXEC_BLOCK_HAS_EXCLUSIVE_STORE) == 0)
    return;

  block_containing_load = NULL;
  for (cur = block, i = 0;
      cur != NULL && i != GUM_EXCLUSIVE_ACCESS_MAX_DEPTH;
      cur = cur->next, i++)
  {
    if ((cur->flags & GUM_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD) != 0)
    {
      block_containing_load = cur;
      break;
    }
  }
  if (block_containing_load == NULL)
    return;

  for (cur = block; TRUE; cur = cur->next)
  {
    _gum_exec_block_add_flags (cur, GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS);
    _gum_exec_block_invalidate (cur);
#ifdef GUM_HAVE_STALKER_CACHE
    _gum_code_store_withhold_block (cur->store, cur);
    _gum_code_store_spread_exclusive_access (cur->store, cur);
#endif

    if (cur == block_containing_load)
      break;
  }
}

static void
gum_exec_ctx_write_adjust_depth (GumExecCtx * ctx,
                                 GumArm64Writer * cw,
                                 gssize adj)
{
  /* ctx->depth += adj */
  if ((ctx->store->key.sink_mask & (GUM_CALL | GUM_RET)) == 0)
    return;

  gum_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);

  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, depth));
  if (adj > 0)
  {
    gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X17,
        ARM64_REG_X17, adj);
  }
  else
  {
    gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
        ARM64_REG_X17, -adj);
  }
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, depth));

  gum_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
}

/*
 * This function generates code required to search the inline cache stored in
 *
 * If there is a cache miss, however, control passes to the slow slab, and the
 */
static arm64_reg
gum_exec_block_write_inline_cache_code (GumExecBlock * block,
                                        arm64_reg target_reg,
                                        GumInlineCacheFallback fallback,
                                        GumGeneratorContext * gc,
                                        GumArm64Writer * cw,
                                        GumArm64Writer * cws)
{
  GumCodeStore * store = block->store;
  GumStalker * stalker = store->stalker;
  GumExecCtx * ctx = gc->ctx;
  GumIcEntry ** table;
  gconstpointer miss, hit;
  arm64_reg lookup_reg;
  guint i;

  table = _gum_code_store_new_ic_table (store);
  block->ic_entries = table;
#ifdef GUM_HAVE_STALKER_CACHE
  _gum_block_recorder_note_ic_table (&store->recorder, table);
#endif

  miss = table;
  hit = (guint8 *) table + 1;

  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));

  lookup_reg = target_reg;
  if (target_reg == ARM64_REG_X21)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
        gum_scratch_shadow_offset (ARM64_REG_X21));
    lookup_reg = ARM64_REG_X17;
  }
  else if (target_reg == ARM64_REG_X16 || target_reg == ARM64_REG_X22 ||
      (stalker->cpu_features & GUM_CPU_PTRAUTH) != 0)
  {
    gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, target_reg);
    lookup_reg = ARM64_REG_X17;
  }
  if ((stalker->cpu_features & GUM_CPU_PTRAUTH) != 0)
    gum_arm64_writer_put_xpaci_reg (cw, ARM64_REG_X17);

  for (i = 0; i != stalker->ic_entries; i++)
  {
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
        GUM_ADDRESS (&table[i]));
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16,
        ARM64_REG_X16, 0);
    gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X16, miss);
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22,
        ARM64_REG_X16, G_STRUCT_OFFSET (GumIcEntry, real_start));
    gum_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X22, ARM64_REG_X22,
        lookup_reg);
    gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X22, hit);
  }

  gum_arm64_writer_put_label (cw, miss);
  gum_write_branch_target_lookup (store->branch_target_index_bits, fallback,
      lookup_reg, hit, cw);
  gum_write_restore_ic_scratch_regs (cw);
  gum_exec_block_write_slab_transfer_code (cw, cws);
  gum_exec_ctx_write_restore_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  gum_arm64_writer_put_label (cw, hit);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumIcEntry, code_start));
  gum_write_restore_ic_scratch_regs (cw);

  return ARM64_REG_X17;
}

static void
gum_write_branch_target_lookup (guint index_bits,
                                GumInlineCacheFallback fallback,
                                arm64_reg lookup_reg,
                                gconstpointer hit,
                                GumArm64Writer * cw)
{
  gconstpointer miss = cw->code + 1;
  gsize targets_offset;

  targets_offset = (fallback == GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS)
      ? G_STRUCT_OFFSET (GumExecCtx, call_targets)
      : G_STRUCT_OFFSET (GumExecCtx, jump_targets);

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      targets_offset);
  gum_arm64_writer_put_ubfm (cw, ARM64_REG_X16, lookup_reg, 2,
      2 + index_bits - 1);
  gum_arm64_writer_put_lsl_reg_imm (cw, ARM64_REG_X16, ARM64_REG_X16, 3);
  gum_arm64_writer_put_add_reg_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X22,
      ARM64_REG_X16);
  gum_arm64_writer_put_ldr_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X16);
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X16, miss);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumIcEntry, real_start));
  gum_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X22, ARM64_REG_X22,
      lookup_reg);
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X22, hit);
  gum_arm64_writer_put_label (cw, miss);
}

static void
gum_write_restore_ic_scratch_regs (GumArm64Writer * cw)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X22));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

static void
gum_exec_block_write_call_event_code (GumExecBlock * block,
                                      const GumBranchTarget * target,
                                      GumGeneratorContext * gc,
                                      GumCodeContext cc)
{
  GumArm64Writer * cw = gc->code_writer;

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, cw);

  gum_exec_block_write_load_branch_target (block, target, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_emit_call_event), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM64_REG_X15,
      GUM_ARG_REGISTER, ARM64_REG_X20);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
gum_exec_block_write_ret_event_code (GumExecBlock * block,
                                     GumGeneratorContext * gc,
                                     GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);

  gum_load_real_register_into (ARM64_REG_X2, ARM64_REG_LR, gc,
      gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_ret_event), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM64_REG_X2,
      GUM_ARG_REGISTER, ARM64_REG_X20);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
gum_exec_block_write_exec_event_code (GumExecBlock * block,
                                      GumGeneratorContext * gc,
                                      GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_exec_event), 3,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM64_REG_X20);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
gum_exec_block_write_block_event_code (GumExecBlock * block,
                                       GumGeneratorContext * gc,
                                       GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_block_event), 3,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X20);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
gum_exec_block_write_unfollow_check_code (GumExecBlock * block,
                                          GumGeneratorContext * gc,
                                          GumCodeContext cc)
{
  GumArm64Writer * cw = gc->code_writer;
  gconstpointer beach = cw->code + 1;

  if (cc != GUM_CODE_INTERRUPTIBLE)
    return;

  if (gum_arm64_relocator_is_ip_reg_live_at (gc->relocator,
        GUM_ADDRESS (gc->instruction->start)))
  {
    return;
  }

  gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  gum_arm64_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_maybe_unfollow), 2,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X0, beach);

  gum_code_store_write_epilog_loading_resume_at (block->store,
      gc->opened_prolog, FALSE, cw);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);

  gum_arm64_writer_put_label (cw, beach);
}

static void
gum_exec_block_maybe_write_call_probe_code (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  GumStalker * stalker = block->store->stalker;

  if (!stalker->any_probes_attached)
    return;

  gum_spinlock_acquire (&stalker->probe_lock);

  if (g_hash_table_contains (stalker->probe_array_by_address,
          block->real_start))
  {
    gum_exec_block_write_call_probe_code (block, gc);
  }

  gum_spinlock_release (&stalker->probe_lock);
}

static void
gum_exec_block_write_call_probe_code (GumExecBlock * block,
                                      GumGeneratorContext * gc)
{
  g_assert (gc->opened_prolog == GUM_PROLOG_NONE);

#ifdef GUM_HAVE_STALKER_CACHE
  block->store->recorder.cacheable = FALSE;
#endif

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X1);

  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_exec_block_invoke_call_probes), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X1,
      GUM_ARG_REGISTER, ARM64_REG_X20);
}

static void
gum_exec_block_invoke_call_probes (GumExecBlock * block,
                                   GumExecCtx * ctx,
                                   GumCpuContext * cpu_context)
{
  GumStalker * stalker = ctx->stalker;
  const gpointer target_address = block->real_start;
  GumCallProbe ** probes_copy;
  guint num_probes, i;
  GumCallDetails d;

  probes_copy = NULL;
  num_probes = 0;
  {
    GPtrArray * probes;

    gum_spinlock_acquire (&stalker->probe_lock);

    probes =
        g_hash_table_lookup (stalker->probe_array_by_address, target_address);
    if (probes != NULL)
    {
      num_probes = probes->len;
      probes_copy = g_newa (GumCallProbe *, num_probes);
      for (i = 0; i != num_probes; i++)
      {
        probes_copy[i] = gum_call_probe_ref (g_ptr_array_index (probes, i));
      }
    }

    gum_spinlock_release (&stalker->probe_lock);
  }
  if (num_probes == 0)
    return;

  d.target_address = target_address;
  d.return_address = GSIZE_TO_POINTER (cpu_context->lr);
  d.stack_data = GSIZE_TO_POINTER (cpu_context->sp);
  d.cpu_context = cpu_context;

  cpu_context->pc = GPOINTER_TO_SIZE (target_address);

  for (i = 0; i != num_probes; i++)
  {
    GumCallProbe * probe = probes_copy[i];

    probe->callback (&d, probe->user_data);

    gum_call_probe_unref (probe);
  }
}

static void
gum_exec_block_open_prolog (GumExecBlock * block,
                            GumPrologType type,
                            GumGeneratorContext * gc,
                            GumArm64Writer * cw)
{
  if (gc->opened_prolog >= type)
    return;

  /* We don't want to handle this case for performance reasons */
  g_assert (gc->opened_prolog == GUM_PROLOG_NONE);

  if (type == GUM_PROLOG_FULL)
    gum_generator_context_release_user_data_reg (gc, cw);

  gc->opened_prolog = type;

  gum_exec_ctx_write_prolog (gc->ctx, type, cw);
}

static void
gum_exec_block_close_prolog (GumExecBlock * block,
                             GumGeneratorContext * gc,
                             GumArm64Writer * cw)
{
  if (gc->opened_prolog == GUM_PROLOG_NONE)
    return;

  gum_code_store_write_epilog (block->store, gc->opened_prolog, cw);

  gc->opened_prolog = GUM_PROLOG_NONE;
}

static void
gum_exec_block_close_prolog_loading_resume_at (GumExecBlock * block,
                                               GumGeneratorContext * gc,
                                               GumArm64Writer * cw)
{
  gum_code_store_write_epilog_loading_resume_at (block->store,
      gc->opened_prolog, TRUE, cw);

  gc->opened_prolog = GUM_PROLOG_NONE;
}

static GumCodeSlab *
gum_code_slab_new (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  guint8 * base;
  gssize writable_delta;
  GumDataSlab * pool_slab;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;

  base = gum_code_store_take_code (store, stalker->unit_size);
  writable_delta = store->range->writable_delta;

  pool_slab = (GumDataSlab *) (base + stalker->code_slab_size_dynamic);
  gum_data_slab_init (pool_slab, stalker->pool_slab_size_dynamic);

  code_slab = (GumCodeSlab *) base;
  gum_code_slab_init (code_slab, stalker->code_slab_size_dynamic,
      writable_delta, pool_slab, stalker);

  slow_slab = _gum_slab_end (&pool_slab->slab);
  gum_slow_slab_init (slow_slab, stalker->slow_slab_size_dynamic,
      writable_delta, pool_slab, stalker);

  return code_slab;
}

static void
gum_code_slab_init (GumCodeSlab * code_slab,
                    gsize slab_size,
                    gssize writable_delta,
                    GumDataSlab * pool,
                    GumStalker * stalker)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size =
      GUM_ALIGN_SIZE (sizeof (GumCodeSlab), stalker->page_size);
  GumSlab * slab = &code_slab->slab;

  gum_slab_init (slab, slab_size, header_size);
  slab->writable_delta = writable_delta;
  _gum_stalker_seal_code (stalker, gum_slab_start (slab), slab->size);

  code_slab->pool = pool;
  memset (code_slab->invalidators, 0, sizeof (code_slab->invalidators));
}

static void
gum_slow_slab_init (GumSlowSlab * slow_slab,
                    gsize slab_size,
                    gssize writable_delta,
                    GumDataSlab * pool,
                    GumStalker * stalker)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size =
      GUM_ALIGN_SIZE (sizeof (GumCodeSlab), stalker->page_size);
  GumSlab * slab = &slow_slab->slab;

  gum_slab_init (slab, slab_size, header_size);
  slab->writable_delta = writable_delta;
  _gum_stalker_seal_code (stalker, gum_slab_start (slab), slab->size);

  slow_slab->pool = pool;
  memset (slow_slab->invalidators, 0, sizeof (slow_slab->invalidators));
}

static GumDataSlab *
gum_data_slab_new (GumCodeStore * store,
                   gsize slab_size)
{
  GumDataSlab * slab;

  slab = gum_code_store_take_data (store, slab_size);
  gum_data_slab_init (slab, slab_size);

  return slab;
}

static void
gum_data_slab_init (GumDataSlab * data_slab,
                    gsize slab_size)
{
  GumSlab * slab = &data_slab->slab;
  const gsize header_size = sizeof (GumDataSlab);

  gum_slab_init (slab, slab_size, header_size);
}

static void
_gum_code_slab_init_scratch (GumCodeSlab * scratch_slab,
                             gsize slab_size)
{
  const gsize header_size = sizeof (GumCodeSlab);

  gum_slab_init (&scratch_slab->slab, slab_size, header_size);

  scratch_slab->pool = NULL;
  memset (scratch_slab->invalidators, 0, sizeof (scratch_slab->invalidators));
}

static void
gum_slab_init (GumSlab * slab,
               gsize slab_size,
               gsize header_size)
{
  slab->data = (guint8 *) slab + header_size;
  slab->writable_delta = 0;
  slab->offset = 0;
  slab->size = slab_size - header_size;
  slab->next = NULL;
#ifdef GUM_HAVE_STALKER_CACHE
  slab->is_mapped = FALSE;
#endif
}

static gsize
_gum_slab_available (GumSlab * self)
{
  return self->size - self->offset;
}

static gpointer
gum_slab_start (GumSlab * self)
{
  return self->data;
}

static gpointer
_gum_slab_end (GumSlab * self)
{
  return self->data + self->size;
}

static gpointer
_gum_slab_cursor (GumSlab * self)
{
  return self->data + self->offset;
}

static gpointer
_gum_slab_writable (GumSlab * self,
                    gconstpointer code)
{
  return (guint8 *) code + self->writable_delta;
}

static gpointer
_gum_slab_reserve (GumSlab * self,
                   gsize size)
{
  gpointer cursor;

  cursor = gum_slab_try_reserve (self, size);
  g_assert (cursor != NULL);

  return cursor;
}

static gpointer
gum_slab_try_reserve (GumSlab * self,
                      gsize size)
{
  gpointer cursor;

  if (_gum_slab_available (self) < size)
    return NULL;

  cursor = _gum_slab_cursor (self);
  self->offset += size;

  return cursor;
}

static gboolean
_gum_slab_list_enumerate (GumSlab * head,
                          GumFoundRangeFunc func,
                          gpointer user_data)
{
  GumSlab * cur;

  for (cur = head; cur != NULL; cur = cur->next)
  {
    GumMemoryRange range;
    GumRangeDetails details;

    range.base_address = GUM_ADDRESS (gum_slab_start (cur));
    range.size = cur->offset;

    details.range = &range;
    details.protection = GUM_PAGE_RX;
    details.file = NULL;

    if (!func (&details, user_data))
      return FALSE;
  }

  return TRUE;
}

static void
gum_address_map_init (GumAddressMap * self,
                      GumCodeStore * store)
{
  self->store = store;
  self->buckets = NULL;
  self->mask = 0;
  self->size = 0;
  self->spare_entries = NULL;
  self->n_spare_entries = 0;
}

static gpointer
_gum_address_map_lookup (GumAddressMap * self,
                         gconstpointer key)
{
  GumAddressMapEntry * entry;

  entry = gum_address_map_find (self, key);
  if (entry == NULL)
    return NULL;

  return entry->value;
}

static void
_gum_address_map_insert (GumAddressMap * self,
                         gconstpointer key,
                         gpointer value)
{
  GumAddressMapEntry * entry;
  GumAddressMapEntry ** bucket;

  entry = gum_address_map_find (self, key);
  if (entry != NULL)
  {
    entry->value = value;
    return;
  }

  if (self->buckets == NULL || self->size > self->mask)
    gum_address_map_grow (self);

  bucket = &self->buckets[gum_address_map_hash (self, key)];

  entry = gum_address_map_new_entry (self);
  entry->key = key;
  entry->value = value;
  entry->next = *bucket;
  *bucket = entry;

  self->size++;
}

static GumAddressMapEntry *
gum_address_map_find (GumAddressMap * self,
                      gconstpointer key)
{
  GumAddressMapEntry * entry;

  if (self->buckets == NULL)
    return NULL;

  for (entry = self->buckets[gum_address_map_hash (self, key)];
      entry != NULL;
      entry = entry->next)
  {
    if (entry->key == key)
      return entry;
  }

  return NULL;
}

static void
gum_address_map_grow (GumAddressMap * self)
{
  GumAddressMapEntry ** old_buckets = self->buckets;
  gsize old_n_buckets = (old_buckets != NULL) ? self->mask + 1 : 0;
  gsize page_size = self->store->stalker->page_size;
  gsize n_buckets, i;

  n_buckets = MAX (old_n_buckets * 2,
      page_size / sizeof (GumAddressMapEntry *));

  self->buckets = gum_code_store_take_data (self->store,
      n_buckets * sizeof (GumAddressMapEntry *));
  self->mask = n_buckets - 1;

  for (i = 0; i != old_n_buckets; i++)
  {
    GumAddressMapEntry * entry = old_buckets[i];

    while (entry != NULL)
    {
      GumAddressMapEntry * next = entry->next;
      GumAddressMapEntry ** bucket =
          &self->buckets[gum_address_map_hash (self, entry->key)];

      entry->next = *bucket;
      *bucket = entry;

      entry = next;
    }
  }
}

static GumAddressMapEntry *
gum_address_map_new_entry (GumAddressMap * self)
{
  if (self->n_spare_entries == 0)
  {
    gsize page_size = self->store->stalker->page_size;

    self->spare_entries = gum_code_store_take_data (self->store, page_size);
    self->n_spare_entries = page_size / sizeof (GumAddressMapEntry);
  }

  self->n_spare_entries--;

  return self->spare_entries++;
}

static gsize
gum_address_map_hash (GumAddressMap * self,
                      gconstpointer key)
{
  guint64 hash;

  hash = (GPOINTER_TO_SIZE (key) >> 2) *
      G_GUINT64_CONSTANT (0x9e3779b97f4a7c15);

  return (hash >> 32) & self->mask;
}

static GumStoreRange *
_gum_store_range_new (GumStalker * stalker,
                      gsize code_size)
{
  GumStoreRange * range;
  GumPageProtection code_prot, reservation_prot;
  gsize data_size;
  guint8 * base;

  code_prot = (stalker->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
      ? GUM_PAGE_RWX
      : GUM_PAGE_RW;
  reservation_prot = _gum_memory_is_allocation_hooked (code_prot)
      ? code_prot
      : GUM_PAGE_NO_ACCESS;
  data_size = code_size / 2;

  base = gum_memory_allocate (NULL, code_size + data_size, stalker->page_size,
      reservation_prot);

  range = (GumStoreRange *) (base + code_size);
  gum_store_range_commit (range, stalker->range_header_size, GUM_PAGE_RW);

  range->base = base;
  range->code_size = code_size;
  range->data_size = data_size;
  range->writable_delta = _gum_stalker_alias_code (stalker, base, code_size);
  range->code_prot = code_prot;
  range->code_used = 0;
  range->data_used = stalker->range_header_size;
#ifdef GUM_HAVE_STALKER_CACHE
  range->view.base = NULL;
  range->view.size = 0;
#endif
  range->next = NULL;

  return range;
}

static void
gum_store_range_free (GumStoreRange * self)
{
  guint8 * base = self->base;
  gsize code_size = self->code_size;
  gsize data_size = self->data_size;

#ifdef GUM_HAVE_STALKER_CACHE
  if (self->view.base != NULL)
  {
    _gum_stalker_cache_fs_unmap (self->view.base, self->view.size);
    gum_internal_free (self);
    return;
  }
#endif

  _gum_stalker_unalias_code (base, code_size, self->writable_delta);
  gum_memory_free (base, code_size + data_size);
}

static gpointer
_gum_store_range_take_code (GumStoreRange * self,
                            gsize size)
{
  guint8 * code;

  if (self->code_size - self->code_used < size)
    return NULL;

  code = self->base + self->code_used;
  gum_store_range_commit (code, size, self->code_prot);
  self->code_used += size;

  return code;
}

static gpointer
_gum_store_range_take_data (GumStoreRange * self,
                            gsize size)
{
  guint8 * data;

  if (self->data_size - self->data_used < size)
    return NULL;

  data = self->base + self->code_size + self->data_used;
  gum_store_range_commit (data, size, GUM_PAGE_RW);
  self->data_used += size;

  return data;
}

static void
gum_store_range_commit (gpointer address,
                        gsize size,
                        GumPageProtection prot)
{
  gum_memory_recommit (address, size, prot);
  gum_mprotect (address, size, prot);
}

static gboolean
_gum_store_range_contains_code (GumStoreRange * self,
                                gconstpointer address)
{
  return (const guint8 *) address >= self->base &&
      (const guint8 *) address < self->base + self->code_size;
}

static gpointer
gum_find_thread_exit_implementation (void)
{
#if defined (HAVE_DARWIN)
  return gum_arm64_reader_find_next_bl_target (GSIZE_TO_POINTER (
        gum_strip_code_address (gum_module_find_export_by_name (
            gum_process_get_libc_module (), "pthread_exit"))));
#elif defined (HAVE_GLIBC)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "__call_tls_dtors"));
#elif defined (HAVE_ANDROID)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "pthread_exit"));
#elif defined (HAVE_FREEBSD)
  GumAddress result;
  GumModule * libthr;

  libthr = gum_process_find_module_by_name ("/lib/libthr.so.3");
  g_assert (libthr != NULL);
  result = gum_module_find_export_by_name (libthr, "_pthread_exit");
  g_object_unref (libthr);

  return GSIZE_TO_POINTER (result);
#elif defined (HAVE_WINDOWS)
  GumAddress result;
  GumModule * ntdll;

  ntdll = gum_process_find_module_by_name ("ntdll.dll");
  g_assert (ntdll != NULL);
  result = gum_module_find_export_by_name (ntdll, "RtlExitUserThread");
  g_object_unref (ntdll);

  return GSIZE_TO_POINTER (result);
#else
  return NULL;
#endif
}

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

static GumTlsKey
gum_claim_exec_ctx_key (void)
{
  GumTlsKey key;
  GArray * skipped;
  GumTlsKey candidate;
  gboolean claimed;
  guint i;

  skipped = g_array_new (FALSE, FALSE, sizeof (GumTlsKey));

  while ((claimed = gum_try_create_tls_key (&candidate)) &&
      GUM_TLS_KEY_INDEX (candidate) < GUM_PREFERRED_EXEC_CTX_KEY)
  {
    g_array_append_val (skipped, candidate);
  }

  if (claimed && GUM_TLS_KEY_INDEX (candidate) < GUM_EXEC_CTX_KEY_LIMIT)
  {
    key = candidate;
  }
  else if (skipped->len != 0)
  {
    key = g_array_index (skipped, GumTlsKey, skipped->len - 1);
    g_array_set_size (skipped, skipped->len - 1);

    if (claimed)
      gum_tls_key_free (candidate);
  }
  else
  {
    key = claimed ? candidate : gum_tls_key_new ();
  }

  for (i = 0; i != skipped->len; i++)
    gum_tls_key_free (g_array_index (skipped, GumTlsKey, i));
  g_array_free (skipped, TRUE);

  return key;
}

static gboolean
gum_try_create_tls_key (GumTlsKey * key)
{
#ifdef HAVE_WINDOWS
  *key = TlsAlloc ();

  return *key != TLS_OUT_OF_INDEXES;
#else
  pthread_key_t candidate;

  if (pthread_key_create (&candidate, NULL) != 0)
    return FALSE;

  *key = candidate;

  return TRUE;
#endif
}

#endif

#if defined (HAVE_WINDOWS)

static gboolean
gum_discover_exec_ctx_slot_layout (GumExecCtxSlot * slot)
{
  slot->layout.base_offset = 0;
  slot->layout.value_offset =
      GUM_TEB_TLS_SLOTS_OFFSET + (slot->key * sizeof (gpointer));

  return TRUE;
}

#elif defined (HAVE_DARWIN)

static gboolean
gum_discover_exec_ctx_slot_layout (GumExecCtxSlot * slot)
{
  slot->layout.base_offset = 0;
  slot->layout.value_offset = slot->key * sizeof (gpointer);

  return TRUE;
}

#elif defined (HAVE_GLIBC) || defined (HAVE_ANDROID)

static gboolean
gum_discover_exec_ctx_slot_layout (GumExecCtxSlot * slot)
{
  gboolean found;
  GumTlsKey helper;

  if (!gum_try_create_tls_key (&helper))
    return FALSE;

  gum_tls_key_set_value (slot->key, GSIZE_TO_POINTER (GUM_TLS_KEY_SENTINEL));
  gum_tls_key_set_value (helper,
      GSIZE_TO_POINTER (GUM_TLS_HELPER_KEY_SENTINEL));

  found = gum_locate_tls_key_value (slot->key, helper, &slot->layout);
  if (found)
  {
    slot->key_sequence =
        gum_tls_key_data_from_layout (&slot->layout)->sequence;
  }

  gum_tls_key_set_value (helper, NULL);
  gum_tls_key_set_value (slot->key, NULL);
  gum_tls_key_free (helper);

  return found;
}

#endif

#if defined (HAVE_GLIBC)

static gboolean
gum_locate_tls_key_value (GumTlsKey key,
                          GumTlsKey helper,
                          GumExecCtxSlotLayout * layout)
{
  const guint8 * thread_pointer, * descriptor, * value;

  thread_pointer = __builtin_thread_pointer ();
  descriptor = (const guint8 *) pthread_self ();

  value = gum_find_tls_key_value (descriptor, thread_pointer - descriptor, key,
      helper);
  if (value == NULL)
    return FALSE;

  layout->value_offset = GUM_TLS_KEY_INDEX (key) * GUM_TLS_KEY_DATA_STRIDE;
  layout->base_offset = (thread_pointer - value) + layout->value_offset;

  return layout->base_offset < GUM_SUB_IMM_LIMIT;
}

#elif defined (HAVE_ANDROID)

static gboolean
gum_locate_tls_key_value (GumTlsKey key,
                          GumTlsKey helper,
                          GumExecCtxSlotLayout * layout)
{
  const guint8 * thread_pointer, * bionic_tls, * value;

  thread_pointer = __builtin_thread_pointer ();
  bionic_tls = *((const guint8 * const *)
      (thread_pointer + GUM_BIONIC_TLS_SLOT_OFFSET));

  value = gum_find_tls_key_value (bionic_tls, GUM_BIONIC_TLS_SEARCH_SIZE, key,
      helper);
  if (value == NULL)
    return FALSE;

  layout->base_offset = 0;
  layout->value_offset = value - bionic_tls;

  return TRUE;
}

#endif

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)

static const guint8 *
gum_find_tls_key_value (const guint8 * start,
                        gsize size,
                        GumTlsKey key,
                        GumTlsKey helper)
{
  const guint8 * value = NULL;
  gssize helper_delta;
  guint8 * copy;
  gsize n_bytes_read, offset;

  helper_delta = ((gssize) GUM_TLS_KEY_INDEX (helper) -
      (gssize) GUM_TLS_KEY_INDEX (key)) * GUM_TLS_KEY_DATA_STRIDE;

  copy = gum_memory_read (start, size, &n_bytes_read);
  if (copy == NULL)
    return NULL;

  for (offset = 0;
      value == NULL && offset + sizeof (guint64) <= n_bytes_read;
      offset += sizeof (guint64))
  {
    gssize helper_offset = offset + helper_delta;

    if (*((guint64 *) (copy + offset)) == GUM_TLS_KEY_SENTINEL &&
        helper_offset >= 0 &&
        helper_offset + sizeof (guint64) <= n_bytes_read &&
        *((guint64 *) (copy + helper_offset)) == GUM_TLS_HELPER_KEY_SENTINEL)
    {
      value = start + offset;
    }
  }

  g_free (copy);

  return value;
}

#endif

static void
gum_reset_code_writer (GumArm64Writer * cw,
                       gpointer code,
                       gssize writable_delta,
                       GumDataSlab * pool)
{
  gum_arm64_writer_reset (cw, (guint8 *) code + writable_delta);
  cw->pc = GUM_ADDRESS (code);

  if (pool != NULL)
  {
    cw->literal_pool = _gum_slab_cursor (&pool->slab);
    cw->literal_pool_pc = GUM_ADDRESS (cw->literal_pool);
  }
  else
  {
    cw->literal_pool = NULL;
    cw->literal_pool_pc = 0;
  }
}

static void
gum_sync_literal_pool (GumArm64Writer * cw,
                       GumDataSlab * pool)
{
  gsize used = (guint8 *) cw->literal_pool - pool->slab.data;

  pool->slab.offset = GUM_ALIGN_SIZE (used, 8);
}

static gpointer
gum_reserve_literal_pool_data (GumArm64Writer * cw,
                               gsize size,
                               GumAddress * address)
{
  guint8 * location;

  location = GUM_ALIGN_POINTER (guint8 *, cw->literal_pool, 8);
  *address = cw->literal_pool_pc + (location - (guint8 *) cw->literal_pool);

  cw->literal_pool = location + size;
  cw->literal_pool_pc = *address + size;

  return location;
}

static gboolean
_gum_code_store_publish_branch_target (GumCodeStore * store,
                                       GumIcEntry ** targets,
                                       GumIcEntry * entry)
{
  GumIcEntry ** slot;

  slot =
      &targets[_gum_code_store_branch_target_index (store, entry->real_start)];
  if (g_atomic_pointer_get (slot) == entry)
    return FALSE;

  g_atomic_pointer_set (slot, entry);

  return TRUE;
}

static gsize
_gum_code_store_branch_target_index (GumCodeStore * store,
                                     gconstpointer real_address)
{
  return (GPOINTER_TO_SIZE (real_address) >>
      GUM_STALKER_BRANCH_TARGET_SHIFT) &
      (((gsize) 1 << store->branch_target_index_bits) - 1);
}

static gsize
_gum_code_store_compute_branch_targets_size (guint index_bits)
{
  return GUM_ALIGN_SIZE ((((gsize) 1 << index_bits) + 1) *
      sizeof (GumIcEntry *), gum_query_page_size ());
}
