/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2017 Antonio Ken Iannillo <ak.iannillo@gmail.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 Christopher Pruijsen <christopher.pruijsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "stalker-cache-fixture.c"

#include "gumstalkerbackend-priv.h"
#ifdef HAVE_DARWIN
# include "gummachomodule-priv.h"

# include <CommonCrypto/CommonDigest.h>
#else
# include "gumelfmodule-priv.h"
#endif
#ifdef HAVE_FREEBSD
# include "backend-freebsd/gumfreebsd-priv.h"
#endif

#include <lzma.h>
#include <glib/gstdio.h>
#ifdef HAVE_WINDOWS
# include <errno.h>
# include <windows.h>
# include <psapi.h>
#else
# include <fcntl.h>
# include <unistd.h>
# include <sys/mman.h>
#endif
#if defined (HAVE_DARWIN) && defined (HAVE_I386)
# include <sys/sysctl.h>
#endif
#if defined (HAVE_ARM) && __ARM_ARCH < 7 && defined (HAVE_GETAUXVAL)
# include <sys/auxv.h>
#endif
#ifdef HAVE_QNX
# include <errno.h>
# include <utime.h>
# include <sys/stat.h>
#endif
#ifdef HAVE_LINUX
# include <errno.h>
# include <link.h>
# include <sys/prctl.h>
# include <sys/stat.h>
# include <sys/syscall.h>
# include <sys/sysmacros.h>
# include <sys/wait.h>
# ifndef UTIME_OMIT
#  define UTIME_OMIT ((1l << 30) - 2l)
# endif
# if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
#  ifndef __NR_utimensat
#   define __NR_utimensat 280
#  endif
#  ifndef __NR_memfd_create
#   define __NR_memfd_create 319
#  endif
# elif defined (HAVE_I386)
#  ifndef __NR_utimensat
#   define __NR_utimensat 320
#  endif
#  ifndef __NR_memfd_create
#   define __NR_memfd_create 356
#  endif
# elif defined (HAVE_ARM)
#  ifndef __NR_utimensat
#   define __NR_utimensat 348
#  endif
#  ifndef __NR_memfd_create
#   define __NR_memfd_create 385
#  endif
# elif defined (HAVE_ARM64)
#  ifndef __NR_utimensat
#   define __NR_utimensat 88
#  endif
#  ifndef __NR_memfd_create
#   define __NR_memfd_create 279
#  endif
# endif
#endif
#ifdef HAVE_FREEBSD
# include <dlfcn.h>
# include <link.h>
# include <sys/stat.h>
#endif
#ifdef HAVE_PROSPERO
# define ElfW(type) Elf_##type
#endif

#if defined (HAVE_FREEBSD) && !defined (GUM_HAVE_SEGMENT_BASE_CELLS) && \
    ((defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8) || defined (HAVE_ARM64))
# define CACHE_HAVE_RESERVED_THREAD_CELLS 1
#endif

#define CACHE_WORKLOAD_ITERATIONS 100
#define EXCLUSIVE_WORKLOAD_ITERATIONS 1000
#define EXCLUSIVE_WORKLOAD_TIMEOUT 30
#define CACHE_TEST_FRAME_SIZE (128 + 32)
#define CACHE_HELPER_DIR_ENV "GUM_STALKER_CACHE_TEST_DIR"
#define CACHE_HELPER_LZMA_DIR_ENV "GUM_STALKER_CACHE_TEST_LZMA_DIR"
#define CACHE_HELPER_WARM_ENV "GUM_STALKER_CACHE_TEST_WARM"
#define CACHE_HELPER_MODULE_ENV "GUM_STALKER_CACHE_TEST_MODULE"
#define CACHE_HELPER_PRESET_ENV "GUM_STALKER_CACHE_TEST_PRESET"
#define CACHE_HELPER_MAP_ENV "GUM_STALKER_CACHE_TEST_MAP"
#define CACHE_HELPER_DUPLICATE_ENV "GUM_STALKER_CACHE_TEST_DUPLICATE"
#define CACHE_HELPER_THRESHOLD_ENV "GUM_STALKER_CACHE_TEST_THRESHOLD"
#define CACHE_HELPER_STATIC_TLS_ENV "GUM_STALKER_CACHE_TEST_STATIC_TLS"
#define CACHE_HELPER_LOCK_ENV "GUM_STALKER_CACHE_TEST_LOCK"
#define CACHE_HELPER_ABANDON_ENV "GUM_STALKER_CACHE_TEST_ABANDON"
#define CACHE_LOCK_HELPER_IDLE 0
#define CACHE_LOCK_HELPER_WAITING 1
#define CACHE_LOCK_HELPER_ACQUIRED 2
#define CACHE_LOCK_HELPER_TIMEOUT (10 * G_USEC_PER_SEC)
#define CACHE_LOCK_CONTENTION_TIME (100 * G_TIME_SPAN_MILLISECOND)
#define CACHE_RECORDS_SUFFIX ".journal"
#define CACHE_HEAD_SUFFIX ".head"
#define CACHE_HEAD_MAGIC 0x64616568
#define CACHE_HEAD_VERSION 1
#define CACHE_HEAD_SLOT_STRIDE 512
#define CACHE_HEAD_N_SLOTS 2
#define CACHE_RECORD_MAGIC 0x64726372
#define CACHE_INDEX_MAGIC 0x78646e69
#define CACHE_IMAGE_SUFFIX ".image"
#define CACHE_IMAGE_SECTION_CODE 16
#define CACHE_IMAGE_BLOCK_DEAD (1 << 3)
#define CACHE_IMAGE_BLOCK_THUMB (1 << 4)
#define CACHE_IMAGE_SPAN_SIZE (128 * 1024)
#define CACHE_FAR_ENTRY_REACH 4
#define CACHE_BASE_PRESET 1
#define CACHE_DELTA_PRESET (4 | LZMA_PRESET_EXTREME)
#define CACHE_EXTRA_PRESET 0
#define CACHE_KEEP_JOURNAL G_MAXSIZE
#define CACHE_FILE_RELEASE_TIMEOUT G_USEC_PER_SEC
#define CACHE_BUILD_IMAGES 0
#define KUSER_HELPER_ITERATIONS 100
#define CACHE_HELPER_RESULT_FORMAT "lzma_transforms=%u transforms=%u " \
    "blocks=%" G_GUINT64_FORMAT " callouts=%" G_GUINT64_FORMAT
#define CACHE_MODULE_HELPER_RESULT_FORMAT "module_transforms=%u"
#define CACHE_STATIC_TLS_HELPER_RESULT "private_stores"
#define STATIC_TLS_N_THREADS 4
#define STATIC_TLS_GARBAGE G_GUINT64_CONSTANT (0xa5a5a5a5a5a5a5a5)
#define CACHE_MAP_HELPER_RESULT_FORMAT "result=%u spans=%u mapped_spans=%u"
#define CACHE_DUPLICATE_HELPER_RESULT_FORMAT "copy_transforms=%u,%u"
#if defined (HAVE_WINDOWS)
# define CACHE_DUPLICATE_FILENAME "stalker-cache-target.dll"
#elif defined (HAVE_DARWIN)
# define CACHE_DUPLICATE_FILENAME "stalker-cache-target.dylib"
#else
# define CACHE_DUPLICATE_FILENAME "stalker-cache-target.so"
#endif
#define CACHE_DUPLICATE_FUNCTION "stalker_cache_target_get_counter"
#define CACHE_DUPLICATE_N_COPIES 2
#define PAGEMAP_PRESENT (G_GUINT64_CONSTANT (1) << 63)
#define PAGEMAP_FILE (G_GUINT64_CONSTANT (1) << 61)
#define CACHE_DOOR_STRESS_PASSES 50
#define CACHE_DOOR_STRESS_INVALIDATIONS 1000
#if defined (HAVE_WINDOWS)
# define CACHE_TARGET_FILENAME "stalker-cache-target-without-build-id.dll"
# define MODIFICATION_TIME_UNITS_PER_SECOND G_GUINT64_CONSTANT (10000000)
#elif defined (HAVE_QNX)
# define CACHE_TARGET_FILENAME "stalker-cache-target-without-build-id.so"
# define MODIFICATION_TIME_UNITS_PER_SECOND G_GUINT64_CONSTANT (1)
#else
# define CACHE_TARGET_FILENAME "stalker-cache-target-without-build-id.so"
# define MODIFICATION_TIME_UNITS_PER_SECOND G_GUINT64_CONSTANT (1000000000)
#endif
#define CACHE_TARGET_FUNCTION "stalker_cache_target_function"
#if defined (HAVE_I386)
# define CACHE_IMAGE_CPU_TYPE GUM_CPU_AMD64
# define CACHE_IMAGE_ELF_MACHINE GUM_ELF_MACHINE_X86_64
# define CACHE_IMAGE_N_HELPERS 7
# define CACHE_TEST_MAX_INSN_SIZE 15
#elif defined (HAVE_ARM64)
# define CACHE_IMAGE_CPU_TYPE GUM_CPU_ARM64
# define CACHE_IMAGE_ELF_MACHINE GUM_ELF_MACHINE_AARCH64
# define CACHE_IMAGE_N_HELPERS 5
# define CACHE_TEST_MAX_INSN_SIZE 4
#elif defined (HAVE_ARM)
# define CACHE_IMAGE_CPU_TYPE GUM_CPU_ARM
# define CACHE_IMAGE_ELF_MACHINE GUM_ELF_MACHINE_ARM
# define CACHE_IMAGE_N_HELPERS 6
# define CACHE_TEST_MAX_INSN_SIZE 4
# define CACHE_IMAGE_CODE_HOLDS_SLOTS 1
#endif
#ifdef CACHE_IMAGE_CODE_HOLDS_SLOTS
# define CACHE_INVALIDATION_DATA_WORDS 1
#else
# define CACHE_INVALIDATION_DATA_WORDS 0
#endif
#if defined (HAVE_ARM) && defined (__GNUC__) && !defined (__clang__) && \
    __GNUC__ < 5
# define COMPILER_EMITS_INDIRECT_SIBLING_CALLS 0
#else
# define COMPILER_EMITS_INDIRECT_SIBLING_CALLS 1
#endif

TESTLIST_BEGIN (stalker_cache)
  TESTENTRY (cached_compile_performance)

  TESTGROUP_BEGIN ("Cache")
    TESTENTRY (cache_own_unit_should_match_module_tracker)
    TESTENTRY (cache_support_should_be_reported)
    TESTENTRY (cache_dir_should_be_refused_without_exec_ctx_slot_layout)
#ifdef CACHE_HAVE_RESERVED_THREAD_CELLS
    TESTENTRY (cache_dir_should_be_refused_without_spare_static_tls)
    TESTENTRY (reserved_cells_should_stay_clear_of_late_static_tls)
    TESTENTRY (reserved_cells_should_ignore_recycled_thread_blocks)
#endif
    TESTENTRY (cache_dir_should_be_refused_without_own_unit)
    TESTENTRY (cache_dir_should_be_refused_when_uncreatable)
    TESTENTRY (cache_dir_should_be_created_when_missing)
    TESTENTRY (cache_should_serve_each_copy_of_duplicated_module)
    TESTENTRY (cache_should_serve_each_copy_of_duplicated_module_from_image)
    TESTENTRY (cache_should_serve_blocks_to_later_follow)
    TESTENTRY (cache_should_keep_returns_off_slow_path)
    TESTENTRY (cache_should_keep_indirect_branches_off_slow_path)
    TESTENTRY (cache_should_ignore_stale_blocks)
    TESTENTRY (cache_should_not_change_events)
    TESTENTRY (cache_should_not_serve_blocks_across_event_masks)
    TESTENTRY (cache_should_serve_custom_transformer)
    TESTENTRY (cache_should_serve_indirect_user_data_to_later_run)
    TESTENTRY (cache_should_not_serve_blocks_across_user_data_uses)
    TESTENTRY (cache_should_leave_out_transformer_without_key)
    TESTENTRY (cache_should_leave_out_blocks_referencing_heap)
    TESTENTRY (cache_should_leave_out_blocks_embedding_indirect_user_data)
    TESTENTRY (cache_should_find_address_keeping_block_out)
    TESTENTRY (cache_should_leave_out_blocks_branching_outside_units)
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
    TESTENTRY (cache_should_leave_out_blocks_branching_into_segment_gap)
#endif
    TESTENTRY (cache_should_serve_other_processes)
    TESTENTRY (cache_should_not_duplicate_blocks_committed_by_other_process)
    TESTENTRY (cache_lock_should_exclude_other_process)
    TESTENTRY (cache_lock_should_be_taken_over_from_dead_owner)
    TESTENTRY (cache_should_serve_blocks_from_image)
    TESTENTRY (cache_should_resume_excluded_indirect_call_from_image)
    TESTENTRY (cache_image_should_not_embed_addresses)
    TESTENTRY (cache_should_not_serve_changed_blocks_from_image)
    TESTENTRY (cache_should_ignore_image_with_damaged_header)
    TESTENTRY (cache_should_rebuild_image_after_growth)
    TESTENTRY (cache_should_look_up_image_blocks_in_creation_order)
    TESTENTRY (cache_should_not_serve_dead_image_blocks)
    TESTENTRY (cache_should_derive_image_id_from_blocks)
    TESTENTRY (cache_should_keep_unresolved_image_links)
    TESTENTRY (cache_should_take_late_links_through_data_cells)
    TESTENTRY (cache_should_leave_image_code_pages_unmodified)
    TESTENTRY (cache_should_only_patch_invalidated_image_blocks)
    TESTENTRY (cache_should_patch_image_page_while_it_executes)
    TESTENTRY (cache_should_keep_image_data_in_data_runs)
    TESTENTRY (cache_should_map_image_spans_when_system_allows)
    TESTENTRY (cache_should_copy_image_spans_for_store_that_must_not_link)
    TESTENTRY (cache_should_map_image_spans_into_each_store)
    TESTENTRY (cache_should_map_image_spans_in_other_process_meanwhile)
    TESTENTRY (cache_should_keep_running_mapped_image_after_replacement)
    TESTENTRY (cache_should_reach_far_invalidated_replacement)
#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS
    TESTENTRY (cache_should_reach_far_withheld_replacement)
#endif
    TESTENTRY (cache_should_reach_far_dead_block_diversion)
    TESTENTRY (cache_should_split_image_into_spans)
    TESTENTRY (cache_should_extend_image_in_steps)
    TESTENTRY (cache_should_replace_changed_image_blocks)
    TESTENTRY (cache_should_link_blocks_across_image_steps)
    TESTENTRY (cache_should_not_rewrite_unchanged_image)
    TESTENTRY (cache_should_empty_journal_after_build)
    TESTENTRY (cache_should_advance_generations)
    TESTENTRY (cache_should_retry_failed_generation_removal)
    TESTENTRY (cache_should_carry_blocks_across_generations)
    TESTENTRY (cache_should_overwrite_orphaned_generation)
    TESTENTRY (cache_should_fall_back_to_older_head_slot)
    TESTENTRY (cache_should_ignore_torn_journal_tail)
    TESTENTRY (cache_should_ignore_index_with_oversized_count)
    TESTENTRY (cache_should_tell_apart_keys_sharing_low_half)
    TESTENTRY (cache_should_rebuild_when_head_image_is_unusable)
#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS
    TESTENTRY (cache_should_keep_residue_across_builds)
#endif
#ifdef HAVE_DARWIN
    TESTENTRY (cache_should_write_image_as_mach_o_bundle)
    TESTENTRY (cache_should_sign_image_for_the_kernel)
    TESTENTRY (cache_should_copy_image_with_damaged_signature)
#else
    TESTENTRY (cache_should_write_image_as_elf_shared_object)
#endif
    TESTENTRY (cache_should_restore_image_blocks_in_one_call)
    TESTENTRY (cache_should_restore_blocks_from_image)
    TESTENTRY (cache_should_serve_image_block_once_accepted)
    TESTENTRY (cache_should_transform_deferred_image_block_once_rejected)
    TESTENTRY (cache_should_keep_asking_about_deferred_image_block)
    TESTENTRY (cache_should_keep_deferred_image_block_for_later_run)
    TESTENTRY (cache_should_keep_deferred_journal_block_for_later_run)
    TESTENTRY (cache_should_transform_rejected_requested_block)
    TESTENTRY (cache_should_name_prefetched_block_on_restore)
    TESTENTRY (cache_should_recompile_invalidated_image_blocks)
    TESTENTRY (cache_should_not_change_events_when_serving_from_image)
    TESTENTRY (cache_should_link_blocks_in_image)
    TESTENTRY (cache_should_keep_returns_off_slow_path_in_image)
    TESTENTRY (cache_should_keep_indirect_branches_off_slow_path_in_image)
#if defined (HAVE_ARM) && defined (HAVE_LINUX)
    TESTENTRY (cache_should_keep_kuser_helpers_off_slow_path_in_image)
#endif
    TESTENTRY (cache_should_widen_branch_target_table_of_shared_store)
    TESTENTRY (cache_should_summon_thread_spinning_in_linked_code)
    TESTENTRY (cache_should_refollow_thread_waiting_in_syscall)
    TESTENTRY (cache_should_refollow_thread_waiting_in_excluded_call)
    TESTENTRY (cache_should_drop_refollow_unfollowed_before_thread_wakes)
    TESTENTRY (cache_should_let_latest_refollow_take_over)
#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS
    TESTENTRY (cache_should_not_instrument_exclusive_access_from_image)
    TESTENTRY (cache_should_not_instrument_exclusive_access_from_records)
    TESTENTRY (cache_should_not_instrument_exclusive_access_from_stale_image)
#endif
#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)
    TESTENTRY (cache_should_serve_module_without_build_id_to_other_process)
    TESTENTRY (cache_should_not_serve_module_replaced_by_other_file)
    TESTENTRY (cache_should_not_serve_module_rewritten_with_other_size)
    TESTENTRY (cache_should_not_serve_module_rewritten_with_other_mtime)
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX)
    TESTENTRY (cache_should_leave_out_module_deleted_after_loading)
#endif
#ifdef HAVE_LINUX
    TESTENTRY (cache_should_identify_mapped_file_by_its_own_device)
#endif
#if (defined (HAVE_LINUX) && !defined (HAVE_ANDROID)) || \
    (defined (HAVE_FREEBSD) && !defined (HAVE_PROSPERO))
    TESTENTRY (cache_should_leave_out_module_in_memfd)
#endif
#if (defined (HAVE_LINUX) && !defined (HAVE_ANDROID)) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)
    TESTENTRY (cache_should_serve_module_with_nonzero_vaddr)
#endif
    TESTENTRY (cache_should_serve_blocks_from_image_when_copying)
    TESTENTRY (cache_should_not_serve_dead_image_blocks_when_copying)
    TESTENTRY (cache_should_keep_unresolved_image_links_when_copying)
    TESTENTRY (cache_should_take_late_links_through_data_cells_when_copying)
    TESTENTRY (cache_should_only_patch_invalidated_image_blocks_when_copying)
    TESTENTRY (cache_should_split_image_into_spans_when_copying)
    TESTENTRY (cache_should_extend_image_in_steps_when_copying)
    TESTENTRY (cache_should_link_blocks_across_image_steps_when_copying)
#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS
    TESTENTRY (cache_should_keep_residue_across_builds_when_copying)
#endif
    TESTENTRY (cache_should_recompile_invalidated_image_blocks_when_copying)
    TESTENTRY (cache_should_link_blocks_in_image_when_copying)
    TESTENTRY (cache_should_reach_far_invalidated_replacement_when_copying)
#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS
    TESTENTRY (cache_should_reach_far_withheld_replacement_when_copying)
#endif
    TESTENTRY (cache_should_reach_far_dead_block_diversion_when_copying)
    TESTENTRY (cache_should_serve_image_block_once_accepted_when_copying)
    TESTENTRY (cache_should_keep_asking_about_deferred_image_block_when_copying)
    TESTENTRY (cache_should_transform_rejected_requested_block_when_copying)
    TESTENTRY (cache_should_summon_thread_spinning_in_linked_code_when_copying)
    TESTENTRY (cache_helper)
    TESTENTRY (cache_preset_helper)
    TESTENTRY (cache_map_helper)
    TESTENTRY (cache_duplicate_helper)
    TESTENTRY (cache_lock_helper)
#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)
    TESTENTRY (cache_module_helper)
#endif
#ifdef CACHE_HAVE_RESERVED_THREAD_CELLS
    TESTENTRY_SIMPLE ("Core/Stalker", test_stalker_cache,
        static_tls_exhaustion_helper)
#endif
  TESTGROUP_END ()
TESTLIST_END ()

typedef struct _OwnUnitMatch OwnUnitMatch;
typedef struct _CacheTestState CacheTestState;
typedef struct _InvalidationTestState InvalidationTestState;
typedef struct _SpinLoop SpinLoop;
typedef struct _ParkedThread ParkedThread;
typedef struct _CacheWorker CacheWorker;
typedef struct _CacheRefollow CacheRefollow;
typedef struct _CachePeerRun CachePeerRun;
typedef guint (* CacheWorkloadRunFunc) (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink);
typedef enum _HeapReferenceKind HeapReferenceKind;
typedef struct _CacheHelperResult CacheHelperResult;
typedef struct _CacheHelperRun CacheHelperRun;
typedef struct _HeapReferenceState HeapReferenceState;
typedef struct _UncacheableAddressState UncacheableAddressState;
typedef struct _OutsideBranchState OutsideBranchState;
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
typedef struct _SegmentGapSearch SegmentGapSearch;
#endif
#ifdef HAVE_LINUX
typedef struct _KernelTimespec KernelTimespec;
#endif
#ifdef HAVE_FREEBSD
typedef struct _FileIdentityCheck FileIdentityCheck;
typedef struct _PrivatePageCount PrivatePageCount;
#endif
#ifdef CACHE_HAVE_RESERVED_THREAD_CELLS
typedef struct _LateStaticTlsThread LateStaticTlsThread;
typedef struct _RecycledTlsThread RecycledTlsThread;
typedef guint8 * (* StaticTlsBlockFunc) (void);
typedef guint (* StaticTlsSizeFunc) (void);
#endif
typedef struct _CacheHeadSlot CacheHeadSlot;
typedef struct _CacheRecordsHeader CacheRecordsHeader;
typedef struct _CacheRecordHeader CacheRecordHeader;
typedef struct _CacheIndexHeader CacheIndexHeader;
typedef struct _CacheIndexEntry CacheIndexEntry;
typedef struct _CacheImageFileHeader CacheImageFileHeader;
typedef struct _CacheImageSection CacheImageSection;
typedef struct _CacheImageHeader CacheImageHeader;
typedef struct _CacheImageBlock CacheImageBlock;
typedef struct _CacheImageLookupEntry CacheImageLookupEntry;
typedef struct _CacheImageSpan CacheImageSpan;
typedef struct _CacheImageDataGroup CacheImageDataGroup;
typedef struct _CacheImageLink CacheImageLink;
typedef struct _CacheImageLinkStub CacheImageLinkStub;
typedef struct _CacheImageLateLink CacheImageLateLink;
typedef struct _CacheImageDataRun CacheImageDataRun;
typedef struct _CacheImageSlotGroup CacheImageSlotGroup;
typedef struct _CacheManifestEntry CacheManifestEntry;
typedef struct _CacheImageView CacheImageView;
typedef struct _CacheImageSnapshot CacheImageSnapshot;
typedef struct _LateLinkRun LateLinkRun;
typedef struct _CacheSpanSnapshot CacheSpanSnapshot;
typedef struct _FarExclusiveRun FarExclusiveRun;
typedef struct _DoorHammer DoorHammer;
#ifdef HAVE_DARWIN
typedef struct _CacheImageSignature CacheImageSignature;
#endif
typedef void (* CacheTestFunc) (TestCacheFixture * fixture,
    gconstpointer data);
typedef void (* CacheHeadDamageFunc) (const gchar * prefix);
typedef gint * (* CounterFunc) (void);
#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)
typedef void (* ModuleChangeFunc) (const gchar * path);
typedef gint (* DataModuleFunc) (void);
#endif

struct _OwnUnitMatch
{
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumAddress base;
  gsize size;
  GArray * segments;
  GumStalkerCacheModuleTracker * tracker;
  guint n_matches;
};

struct _InvalidationTestState
{
  guint n_transforms;
  gboolean mark_leaf;
  guint n_marked_runs;
};

struct _CachePeerRun
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  GumEventSink * sink;
  guint result;
};

struct _SpinLoop
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;

  GThread * thread;
  volatile GumThreadId thread_id;
  volatile gint stop;
  volatile guint rounds;
  volatile gboolean followed;
};

struct _ParkedThread
{
  GMutex mutex;
  GCond cond;
  volatile GumThreadId thread_id;
  gboolean released;
};

struct _CacheTestState
{
  guint64 insn_count;
  guint64 last_insn_address;
  guint64 callout_count;
  guint result;
  guint n_transforms;
  guint n_rejected_transforms;
  guint n_uncacheable_transforms;
  guint n_restore_calls;
  guint n_single_block_restore_calls;
  guint n_requested_restore_calls;
  guint n_misplaced_requested_blocks;
  guint n_rejected_block_requests;
  guint n_restores;
  guint n_rejected_restores;
  guint n_malformed_restores;
  const GumStalkerRestoreResult * verdicts;
  guint n_verdicts;
  gboolean vary_rejected_block;
  gboolean reject_first_requested_block;
  gconstpointer first_transformed_block;
  gconstpointer first_requested_block;
  guint n_first_requested_transforms;
  gconstpointer last_requested_block;
  gconstpointer prefetch_target;
  guint n_prefetch_restore_calls;
  gconstpointer block_requested_by_prefetch;
  guint cached_block_loads;
  gconstpointer rejected_block;
  gconstpointer uncacheable_block;
  GumAddress bump_insn_count;
  GumAddress count_callout;
};

enum _HeapReferenceKind
{
  HEAP_REFERENCE_DATA,
  HEAP_REFERENCE_DESTROY_NOTIFY,
};

struct _CacheHelperResult
{
  guint n_lzma_transforms;
  guint n_transforms;
  guint64 insn_count;
  guint64 callout_count;
};

struct _CacheHelperRun
{
  gchar * cache_dir;
  gchar * lzma_cache_dir;
  CacheHelperResult result;
};

struct _HeapReferenceState
{
  HeapReferenceKind kind;
  guint n_transforms;
  guint n_callouts;
  guint * heap_counter;
};

struct _UncacheableAddressState
{
  guint * heap_counter;
  guint n_transforms;
  guint n_mismatches;
};

struct _OutsideBranchState
{
  gconstpointer entry;
  guint n_transforms;
  guint n_entry_transforms;
  guint n_found;
};

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
struct _SegmentGapSearch
{
  GumAddress code;
  gpointer page;
};
#endif

#ifdef HAVE_LINUX
struct _KernelTimespec
{
  glong tv_sec;
  glong tv_nsec;
};
#endif

#ifdef HAVE_FREEBSD
struct _FileIdentityCheck
{
  GumAddress address;
  gboolean has_identity;
};

struct _PrivatePageCount
{
  GumAddress start;
  GumAddress end;
  gsize page_size;
  guint n;
};
#endif

#ifdef CACHE_HAVE_RESERVED_THREAD_CELLS
struct _LateStaticTlsThread
{
  GumStalker * stalker;
  StaticTlsBlockFunc get_block;
  guint size;
  guint8 pattern;
  gssize block_offset;
  gboolean followed;
  gboolean intact;
  guint result;
};

struct _RecycledTlsThread
{
  GumStalker * stalker;
  guint n_stale_cells;
  gboolean followed_before;
  gboolean followed_during;
  gboolean followed_after;
  guint result;
};
#endif

struct _CacheHeadSlot
{
  guint32 magic;
  guint32 version;
  guint64 seq;
  guint64 generation;
  guint64 oldest_generation;
  guint8 image_id[16];
  guint64 checksum;
};

struct _CacheRecordsHeader
{
  guint32 magic;
  guint32 version;
  guint64 generation;
  guint64 residue_size;
  guint64 committed_size;
  guint64 last_index;
};

struct _CacheRecordHeader
{
  guint32 magic;
  guint32 size;
  guint64 key;
  guint64 checksum;
};

struct _CacheIndexHeader
{
  guint32 magic;
  guint32 n_entries;
  guint64 previous;
  guint32 depth;
  guint32 padding;
  guint64 checksum;
};

struct _CacheIndexEntry
{
  guint64 key;
  guint64 position;
};

struct _CacheImageFileHeader
{
  guint32 magic;
  guint32 version;
  guint64 payload_offset;
  guint64 payload_size;
  guint64 manifest_offset;
  guint32 n_live_entries;
  guint32 n_dead_entries;
  guint8 id[16];
};

struct _CacheImageSection
{
  guint32 offset;
  guint32 size;
};

struct _CacheImageHeader
{
  guint32 magic;
  guint32 format_version;
  guint32 code_version;
  guint32 page_size;
  guint32 helpers[CACHE_IMAGE_N_HELPERS];
  guint32 helpers_size;
  guint32 helpers_literals;
  guint32 invalidator_literal;
  guint32 far_link_stub_size;
  guint32 n_ic_tables;
  CacheImageSection sections[CACHE_IMAGE_SECTION_CODE + 1];
};

struct _CacheImageBlock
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

struct _CacheImageLookupEntry
{
  guint32 real_offset;
  guint32 block;
};

struct _CacheImageSpan
{
  guint32 code_offset;
  guint32 code_size;
  guint32 first_data_run;
  guint32 n_data_runs;
};

struct _CacheImageDataGroup
{
  guint32 first_block;
  guint32 n_blocks;
  guint32 first_ic_table;
  guint32 n_ic_tables;
};

struct _CacheImageLink
{
  guint32 site;
  guint32 insn;
  guint32 source;
  guint32 target;
};

struct _CacheImageLinkStub
{
  guint32 offset;
  guint32 target;
};

struct _CacheImageLateLink
{
  guint32 source;
  guint32 site;
  guint32 cell;
  guint32 target_offset;
  guint32 target;
};

struct _CacheImageDataRun
{
  guint32 offset;
  guint32 size;
};

struct _CacheImageSlotGroup
{
  guint16 kind;
  guint16 span;
  guint32 arg;
  guint32 n_slots;
};

struct _CacheManifestEntry
{
  guint64 key;
  guint64 checksum;
};

struct _CacheImageView
{
  gchar * content;
  goffset blocks_offset;
  const CacheImageBlock * blocks;
  guint n_blocks;
  const CacheImageLookupEntry * lookup;
  guint n_lookup_entries;
  const CacheImageSpan * spans;
  guint n_spans;
  const CacheImageDataGroup * data_groups;
  guint n_data_groups;
  const CacheImageLink * links;
  guint n_links;
  const CacheImageLateLink * late_links;
  guint n_late_links;
  const CacheImageLinkStub * link_stubs;
  guint n_link_stubs;
  const CacheImageDataRun * data_runs;
  guint n_data_runs;
  const CacheImageSlotGroup * slot_groups;
  guint n_slot_groups;
  const guint32 * slots;
  guint n_slots;
  const CacheManifestEntry * manifest;
  guint n_manifest_entries;
  const CacheImageHeader * header;
  const guint8 * code;
};

struct _CacheImageSnapshot
{
  GBytes * content;
  gchar * id;
};

struct _LateLinkRun
{
  const CacheImageView * view;
  gboolean invalidate_leaf;
  gboolean hammer_leaf;
  gboolean cache_everything;
  gboolean compile_events;
  GThreadFunc midway;
  LateLinkRun * peer;
  const gchar * prefix;

  const gchar * cache_dir;
  GumAddress unit_base;

  guint result;
  guint n_transforms;
  guint n_uncacheable_transforms;
  guint n_second_pass_transforms;
  guint64 n_second_pass_static_branches;

  guint n_spans;
  guint n_mapped_spans;
  gconstpointer first_code;
  guint n_code_pages;
  guint n_differing_words;
  guint n_differing_data_words;
  guint n_private_code_pages;
  GArray * snapshots;
  guint n_hammer_invalidations;
  guint n_hammer_gate_visits;
  guint64 generation_after_midway;
};

struct _CacheSpanSnapshot
{
  gconstpointer code;
  guint8 * copy;
};

#ifdef HAVE_DARWIN

struct _CacheImageSignature
{
  guint64 text_end;
  guint64 code_offset;
  guint64 linkedit_end;
  guint32 offset;
  guint32 size;
};

#endif

struct _DoorHammer
{
  GumStalker * stalker;
  GumThreadId target;
  volatile gint stop;
  volatile gint n_invalidations;
  guint gate_visits_before;
  GThread * thread;
};

struct _FarExclusiveRun
{
  gboolean invalidate;

  guint64 results[3];
  guint gate_visits_before_last_pass;
  guint gate_visits_in_last_pass;
  guint n_spans;
  guint n_mapped_spans;
};

struct _CacheWorker
{
  WaitLoop loop;
  GThread * thread;
  guint result;
};

struct _CacheRefollow
{
  guint expected_result;
  gchar * cache_dir;
  GumStalker * stalker;
  CacheTestState runtime_state;
  GumStalkerCacheRegion region;
  gpointer runtime;
  CacheWorker worker;
};

static guint64 run_cached_return_site_workload (const gchar * cache_dir,
    gsize journal_threshold, guint * n_transforms, guint * result);
static guint64 run_cached_indirect_branch_workload (const gchar * cache_dir,
    gsize journal_threshold, guint * n_transforms, guint * result,
    guint64 * n_call_regs, guint64 * n_jmp_regs);
#if defined (HAVE_ARM) && defined (HAVE_LINUX)
static guint64 run_cached_kuser_helper_workload (const gchar * cache_dir,
    guint * n_transforms, guint * result);
static gboolean skip_if_kuser_get_tls_is_unavailable (void);
#endif
static void test_cache_events (GumEventType mask,
    CacheWorkloadRunFunc run_first, CacheWorkloadRunFunc run_second);
static void assert_events_equal (const GumEvent * actual,
    const GumEvent * expected);
static void test_cache_itrace (GumStalkerUserDataUse user_data_use);
static void test_cache_image_deferral (
    const GumStalkerRestoreResult * verdicts, guint n_verdicts,
    CacheTestState * state);
static void test_cache_user_data_use_mismatch (
    GumStalkerUserDataUse recorded_use, GumStalkerUserDataUse loading_use);
static void test_cache_heap_reference (HeapReferenceKind kind);
static void run_heap_reference_workload (const gchar * cache_dir,
    HeapReferenceKind kind, guint expected_result, HeapReferenceState * state);
static void add_heap_referencing_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void bump_heap_counter (GumCpuContext * cpu_context,
    gpointer user_data);
static void bump_callout_count (GumCpuContext * cpu_context,
    gpointer user_data);
static void forget_callout_data (gpointer data);
static guint run_user_data_embedding_workload (const gchar * cache_dir,
    GumStalkerUserDataUse user_data_use);
static void embed_user_data_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_address_reference (GumStalkerOutput * output,
    gconstpointer address);
static void reference_heap_and_find_it (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void assert_outside_branch_left_out (TestOutsideDetour * detour);
static void run_outside_branch_workload (const gchar * cache_dir,
    OutsideBranchState * state);
static void keep_and_find_outside_branch (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
static gpointer allocate_page_in_segment_gap (gconstpointer code);
static int find_segment_gap (struct dl_phdr_info * info, size_t size,
    void * data);
#endif
static void run_cache_helper (const gchar * cache_dir,
    const gchar * lzma_cache_dir, gboolean warm, CacheHelperResult * result);
static gpointer run_cold_cache_helper (gpointer data);
static gpointer run_contending_lock_helper (gpointer data);
static void run_cache_lock_helper (const gchar * path, gboolean abandon);
static void wait_for_lock_helper_to_start (GumStalkerCacheFsHandle handle);
static guint8 read_lock_helper_state (GumStalkerCacheFsHandle handle);
static void write_lock_helper_state (GumStalkerCacheFsHandle handle,
    guint8 state);
static void run_cache_preset_helper (const gchar * cache_dir, guint32 preset);
static void cache_test_state_init (CacheTestState * state);
static void run_itrace_workload (const gchar * cache_dir,
    GumStalkerUserDataUse user_data_use, CacheTestState * state);
static void run_itrace_workload_keeping_images (const gchar * cache_dir,
    GumStalkerUserDataUse user_data_use, CacheTestState * state);
static void run_judged_itrace_workload (const gchar * cache_dir,
    gsize journal_threshold, const GumStalkerRestoreResult * verdicts,
    guint n_verdicts, CacheTestState * state);
static void run_itrace_workload_rejecting_request (const gchar * cache_dir,
    CacheTestState * state);
static void run_prefetching_itrace_workload (const gchar * cache_dir,
    CacheTestState * state);
static void perform_itrace_workload (const gchar * cache_dir,
    GumStalkerUserDataUse user_data_use, gsize journal_threshold,
    CacheTestState * state);
static void prefetch_itrace_block (GumStalker * stalker,
    CacheTestState * state);
static gpointer make_itrace_runtime (CacheTestState * state,
    GumStalkerCacheRegion * region);
static GumStalkerTransformer * make_itrace_transformer (CacheTestState * state,
    const GumStalkerCacheRegion * region, GumStalkerUserDataUse user_data_use);
static void transform_itrace_style (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
#ifdef HAVE_ARM
static void put_arm_itrace_count (GumArmWriter * cw, arm_reg reg,
    CacheTestState * state, const cs_insn * insn);
static void put_thumb_itrace_count (GumThumbWriter * cw, arm_reg reg,
    CacheTestState * state, const cs_insn * insn);
#endif
static void count_itrace_callout (GumCpuContext * cpu_context,
    gpointer user_data);
static void restore_itrace_blocks (
    const GumStalkerCachedBlock * available_blocks, guint n_blocks,
    const GumStalkerCachedBlock * requested_block,
    GumStalkerRestoreResult * results, gpointer user_data);
static void note_itrace_requested_block (CacheTestState * state,
    const GumStalkerCachedBlock * available_blocks, guint n_blocks,
    const GumStalkerCachedBlock * requested_block);
static void assert_itrace_cold_run (const CacheTestState * state);
static void assert_itrace_warm_run (const CacheTestState * state);
static guint32 run_cached_workload (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    const GumMemoryRange * input);
static guint32 run_workload_keeping_images (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    const GumMemoryRange * input);
static guint32 run_workload (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    const GumMemoryRange * input, gsize journal_threshold);
static guint32 run_workload_in_spans (const gchar * cache_dir,
    gsize span_size, guint32 preset, GumStalkerTransformer * transformer,
    GumStalkerObserver * observer, const GumMemoryRange * input);
static guint32 run_growing_workload_in_spans (const gchar * cache_dir,
    gsize span_size, guint32 preset, GumStalkerTransformer * transformer,
    const GumMemoryRange * input);
static guint32 run_workload_in_spans_with_growth_limit (
    const gchar * cache_dir, gsize span_size, guint32 preset,
    GumStalkerTransformer * transformer, GumStalkerObserver * observer,
    const GumMemoryRange * input, gsize image_growth_limit);
static GumStalker * make_span_stalker (const gchar * cache_dir,
    gsize span_size);
static void resolve_workload_imports (const GumMemoryRange * input);
static GumStalkerTransformer * make_sealable_transformer (
    const gboolean * sealed);
static void keep_unless_sealed (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static gchar * build_image_in_two_steps (const gchar * cache_dir,
    gsize span_size, const GumMemoryRange * input);
static void build_image_in_one_step (const gchar * cache_dir, gsize span_size,
    const GumMemoryRange * input);
static guint run_workload_presets_in_spans (const gchar * cache_dir,
    gsize span_size, GumStalkerTransformer * transformer,
    GumStalkerObserver * observer, const GumMemoryRange * input);
static void assert_image_extends_base (const CacheImageView * image,
    const CacheImageView * base);
static guint run_cached_cache_workload (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static guint run_cache_workload_keeping_images (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static guint run_cache_workload (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    gsize journal_threshold);
static guint follow_cache_workload (GumStalker * stalker,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static guint run_cache_workload_from_image (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static guint run_cache_workload_from_image_beside_peer (
    const gchar * cache_dir, GumStalkerTransformer * transformer,
    GumEventSink * sink);
static gpointer run_cache_peer (gpointer data);
static guint run_observed_cache_workload (const gchar * cache_dir,
    gsize journal_threshold, GumStalkerTransformer * transformer,
    GumStalkerObserver * observer, const volatile guint64 * counter,
    guint64 * n_counted);
static guint query_branch_target_index_bits (GumStalker * stalker,
    GumStalkerTransformer * transformer);
static void spin_loop_start (SpinLoop * self, const gchar * cache_dir,
    GumStalkerTransformer * transformer);
static void spin_loop_await_progress (SpinLoop * self);
static void spin_loop_stop (SpinLoop * self);
static gpointer run_spin_loop (gpointer data);
static void cache_spin (volatile gint * stop, volatile guint * rounds);
static void test_cache_refollow (TestWaitKind kind);
static void cache_refollow_init (CacheRefollow * self, TestWaitKind kind);
static void cache_refollow_finalize (CacheRefollow * self);
static void cache_refollow_follow (CacheRefollow * self,
    CacheTestState * state);
static void cache_refollow_serve (CacheRefollow * self);
static void cache_refollow_unfollow (CacheRefollow * self);
static void cache_worker_start (CacheWorker * self, TestWaitKind kind);
static void cache_worker_serve (CacheWorker * self);
static void cache_worker_stop (CacheWorker * self);
static gpointer run_cache_worker (gpointer data);
static void serve_cache_workloads (CacheWorker * self);
#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS
static void test_exclusive_access_events (gsize journal_threshold);
static void assert_sinks_equal (GumFakeEventSink * actual,
    GumFakeEventSink * expected);
static guint64 run_exclusive_workload (const gchar * cache_dir,
    gsize journal_threshold, GumStalkerTransformer * transformer,
    GumEventSink * sink, guint32 abort);
#endif
static guint64 exclusive_workload (guint n, guint32 abort);
static void exclusive_increment (guint64 * value, guint32 abort);
static guint return_site_workload (guint n);
static guint return_site_leaf (guint x);
static guint indirect_branch_workload (guint n);
static guint indirect_branch_tail_call (guint (* leaf) (guint x), guint x);
static guint indirect_branch_add (guint x);
static guint indirect_branch_mul (guint x);
static guint indirect_branch_xor (guint x);
static guint indirect_branch_rotate (guint x);
#if defined (HAVE_ARM) && defined (HAVE_LINUX)
static guint kuser_helper_workload (guint n);
static gpointer kuser_get_tls_through_tail_jump (void);
#endif
static guint run_excluded_call_workload (const gchar * cache_dir,
    guint * n_transforms);
static guint excluded_call_workload (guint n);
static guint excluded_call_middle (guint x);
static guint excluded_call_leaf (guint x);
static guint count_addresses_in_cache_images (const gchar * cache_dir,
    GArray * ranges);
static GHashTable * collect_relocated_cache_image_words (
    const CacheImageView * view);
static gboolean collect_mapped_range (const GumRangeDetails * details,
    gpointer user_data);
static void count_leaf_call (GumInvocationContext * ic, gpointer user_data);
static void assert_cache_growth (goffset size_before, goffset size_after,
    guint n_transforms);
static void capture_own_module (const GumStalkerCacheModule * module,
    gpointer user_data);
static void check_own_unit_match (const GumStalkerCacheModule * module,
    gpointer user_data);
static void assert_cache_dir_refused (GumStalkerCacheObstacle obstacle,
    const gchar * reason);
#ifdef CACHE_HAVE_RESERVED_THREAD_CELLS
static void get_reserved_cell_range (gssize * start, gssize * end);
static gssize load_late_static_tls (GumStalker * stalker, gssize cells_start,
    gssize cells_end);
static gpointer fill_late_static_tls_while_followed (gpointer data);
static gpointer scribble_on_reserved_cells (gpointer data);
static gpointer follow_on_recycled_block (gpointer data);
static guint static_tls_workload (void);
#endif
static void test_cache_of_duplicated_module (gsize journal_threshold);
static void copy_duplicated_module (const gchar * directory);
static gchar * make_duplicate_path (const gchar * directory, guint index);
static void run_cache_duplicate_helper (const gchar * cache_dir,
    gsize journal_threshold, const gchar * module_dir, guint * n_transforms);
static void run_duplicated_module_workload (const gchar * cache_dir,
    gsize journal_threshold, const gchar * module_dir, guint * n_transforms);
static gchar * make_cache_dir (void);
static GumStalker * make_cache_stalker (const gchar * cache_dir,
    gsize journal_threshold);
static void remove_cache_dir (gchar * cache_dir);
static void remove_file_once_released (const gchar * path);
static void remove_cache_records (const gchar * cache_dir);
static void clear_cache_dir (const gchar * cache_dir);
static gchar * copy_cache_dir (const gchar * cache_dir);
static void reverse_cache_journals (const gchar * cache_dir);
static void reverse_cache_journal (const gchar * path);
static void remove_cache_files (const gchar * cache_dir, const gchar * suffix);
static gboolean is_current_cache_file (const gchar * cache_dir,
    const gchar * name, const gchar * suffix);
static gboolean parse_cache_file_name (const gchar * name,
    const gchar * suffix, gchar ** prefix, guint64 * generation);
static gchar * make_cache_file_key (const gchar * name);
static gchar * get_cache_file_prefix (const gchar * path);
static gchar * make_cache_file_path (const gchar * prefix, guint64 generation,
    const gchar * suffix);
static void make_blocker_dir (const gchar * path);
static void remove_blocker_dir (const gchar * path);
static guint read_cache_head (const gchar * path, CacheHeadSlot * current);
static void set_cache_head (const gchar * path, guint64 generation,
    const guint8 * image_id);
static void write_cache_head_slot (const gchar * path, guint index,
    CacheHeadSlot * slot);
static void write_file_at (const gchar * path, goffset offset,
    gconstpointer data, gsize size);
static gboolean cache_head_slot_is_valid (const CacheHeadSlot * slot);
static guint64 compute_cache_checksum (gconstpointer data, gsize size);
static gchar * find_cache_prefix (const gchar * cache_dir, gconstpointer code);
static guint64 read_cache_generation (const gchar * prefix);
static void assert_cache_generation_exists (const gchar * prefix,
    guint64 generation, gboolean exists);
static void assert_cache_generation_superseded (const gchar * prefix,
    guint64 generation, guint64 oldest_generation,
    gboolean journal_still_mapped);
static gboolean cache_can_remove_mapped_files (const gchar * directory);
static void pad_current_cache_journal (const gchar * prefix);
static void damage_cache_head_slot (const gchar * path, guint index);
static void read_file_at (const gchar * path, goffset offset, gpointer buffer,
    gsize size);
static goffset tear_cache_journal (const gchar * path);
static guint count_journal_records_after (const gchar * path, goffset offset);
static void read_cache_journal_header (const gchar * path,
    CacheRecordsHeader * header);
static GHashTable * collect_cache_journal_keys (const gchar * path,
    guint64 start, guint64 end);
#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS
static GHashTable * collect_cache_residue_keys (const gchar * path);
#endif
static GHashTable * collect_cache_appended_keys (const gchar * path);
#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS
static void append_cache_record (const gchar * path, guint64 key,
    gconstpointer data, gsize size);
#endif
static GumStalkerCache * open_record_cache (const gchar * cache_dir,
    GumStalkerCacheRecipe ** recipe, const GumStalkerCacheUnit ** unit);
static void assert_cache_record_absent (GumStalkerCache * cache,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit,
    guint64 key);
static void assert_cache_record_equals (GumStalkerCache * cache,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit,
    guint64 key, const gchar * expected);
static void test_unusable_head_image (CacheHeadDamageFunc damage);
static void remove_current_cache_image (const gchar * prefix);
static void mismatch_current_cache_image_id (const gchar * prefix);
static void damage_cache_images (const gchar * cache_dir);
static goffset locate_cache_image_header (const gchar * path);
static goffset locate_cache_image_table (const gchar * path,
    const gchar * name, gsize * size);
static gchar * find_cache_image_with_code (const gchar * cache_dir,
    gconstpointer code, guint64 * real_offset);
static void run_late_link_workload (const gchar * cache_dir,
    LateLinkRun * run);
static void start_door_hammer (DoorHammer * hammer, GumStalker * stalker);
static gpointer hammer_leaf (gpointer data);
static void stop_door_hammer (DoorHammer * hammer, LateLinkRun * run);
static void leave_uncacheable_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void snapshot_cache_spans (GumCpuContext * cpu_context,
    gpointer user_data);
static gboolean snapshot_cache_span (
    const GumStalkerCacheSpanDetails * details, gpointer user_data);
static gboolean inspect_cache_span (
    const GumStalkerCacheSpanDetails * details, gpointer user_data);
static void compare_cache_span_with_file (
    const GumStalkerCacheSpanDetails * details, LateLinkRun * run);
static const guint8 * find_cache_span_snapshot (LateLinkRun * run,
    gconstpointer code);
static void free_cache_span_snapshots (LateLinkRun * run);
static guint count_private_pages (gconstpointer start, gsize size);
#ifdef HAVE_FREEBSD
static gboolean count_private_pages_in_vm_entry (
    const struct kinfo_vmentry * entry, gpointer user_data);
#endif
static gboolean cache_spans_should_map (const gchar * cache_dir);
static gboolean cache_image_code_may_be_mapped (void);
static gboolean probe_private_executable_mapping (const gchar * cache_dir);
static gboolean swapped_code_pages_are_seen (void);
static gpointer run_peer_late_link_workload (gpointer data);
static gpointer run_peer_map_helper (gpointer data);
static gpointer replace_cache_generation (gpointer data);
static void run_when_copying (CacheTestFunc func,
    TestCacheFixture * fixture, gconstpointer data);
static guint64 build_far_exclusive_image (const gchar * cache_dir,
    guint32 abort);
static void assert_far_exclusive_run (const FarExclusiveRun * run,
    const gchar * cache_dir);
static void run_far_exclusive_workload (const gchar * cache_dir,
    FarExclusiveRun * run);
static gboolean count_far_cache_span (
    const GumStalkerCacheSpanDetails * details, gpointer user_data);
static gpointer find_exclusive_add_block (void);
static GumStalker * make_far_stalker (const gchar * cache_dir);
static void build_image_with_diverted_leaf (const gchar * cache_dir,
    InvalidationTestState * state);
static void cache_image_view_open (CacheImageView * self, const gchar * path);
static gconstpointer cache_image_view_read_table (CacheImageView * self,
    const gchar * path, const gchar * name, gsize element_size,
    guint * n_elements);
static void cache_image_view_close (CacheImageView * self);
static gboolean cache_image_view_find_block (const CacheImageView * self,
    guint64 real_offset, guint * index);
static guint64 cache_image_late_link_get_real_offset (
    const CacheImageLateLink * link);
static gsize find_cache_image_page (const CacheImageView * view,
    gconstpointer function, GumAddress unit_base);
static gboolean function_runs_on_cache_image_page (const CacheImageView * view,
    gconstpointer function, GumAddress unit_base, gsize page);
static guint cache_image_view_count_dead_blocks (const CacheImageView * self);
static guint cache_image_view_count_links_to (const CacheImageView * self,
    guint target);
static guint cache_image_view_count_unresolved_late_links (
    const CacheImageView * self);
static gboolean cache_image_view_has_data_at (const CacheImageView * self,
    guint32 location, guint32 size);
static gboolean cache_image_view_span_has_data_at (
    const CacheImageView * self, guint span, guint32 location, guint32 size);
static guint32 cache_image_view_find_stub_literal (const CacheImageView * self,
    guint32 stub);
static const CacheManifestEntry * cache_image_view_find_manifest_entry (
    const CacheImageView * self, guint64 key);
static gboolean cache_image_view_blocks_are_sorted (
    const CacheImageView * self);
static void mark_cache_image_block_dead (const gchar * path, guint index);
static void append_cache_index (const gchar * cache_dir, guint32 n_entries);
static void pad_cache_journal (const gchar * path, gsize gap,
    guint32 n_entries);
static GHashTable * snapshot_cache_image_generations (
    const gchar * cache_dir);
static GHashTable * snapshot_cache_images (const gchar * cache_dir);
static void cache_image_snapshot_free (CacheImageSnapshot * snapshot);
static void compare_cache_image_snapshots (GHashTable * before,
    GHashTable * after, guint * n_identical, guint * n_changed);
static void assert_cache_images_are_wrapped (const gchar * cache_dir);
#ifdef HAVE_DARWIN
static void read_cache_image_signature (const guint8 * file, gsize size,
    CacheImageSignature * signature);
static guint64 attach_cache_image_signature (const gchar * path,
    const CacheImageSignature * signature);
static gchar * read_cache_image_id (const gchar * path);
static GumMachoModule * load_cache_image (const gchar * path);
static gboolean find_cache_image_section (GumMachoModule * module,
    const gchar * segment_name, const gchar * section_name,
    GumMachoSectionDetails * details);
static gboolean match_cache_image_section (
    const GumMachoSectionDetails * details, gpointer user_data);
static void assert_cache_image_is_mach_o_bundle (const gchar * path);
static void assert_cache_image_segment (GumMachoModule * module, gsize index,
    const gchar * name, GumDarwinPageProtection protection);
static void assert_cache_image_section (GumMachoModule * module,
    const gchar * segment_name, const gchar * section_name,
    GumDarwinPageProtection protection);
static void assert_cache_image_function_starts (GumMachoModule * module,
    const guint8 * file);
static gboolean collect_function_starts (
    const GumMachoFunctionStartsDetails * details, gpointer user_data);
static gint compare_function_starts (gconstpointer a, gconstpointer b);
#else
static gchar * read_cache_image_id (const gchar * path);
static GBytes * read_cache_image_note (const gchar * path,
    const gchar * section_name, const gchar * owner, guint32 type);
static GumElfModule * load_cache_image (const gchar * path);
static gboolean find_cache_image_section (GumElfModule * module,
    const gchar * name, GumElfSectionDetails * details);
static gboolean match_cache_image_section (
    const GumElfSectionDetails * details, gpointer user_data);
static void assert_cache_image_is_elf_shared_object (const gchar * path);
static gboolean collect_cache_image_segment (
    const GumElfSegmentDetails * details, gpointer user_data);
static void assert_cache_image_section (GumElfModule * module,
    const gchar * name, GumElfSectionType type, guint64 flags,
    GumPageProtection protection);
static void assert_cache_image_mapping_symbols (GumElfModule * module,
    const guint8 * file);
static gboolean collect_mapping_symbol (const GumElfSymbolDetails * details,
    gpointer user_data);
static gboolean mapping_symbols_mark_data (GArray * symbols,
    GumAddress address, gsize size);
static const gchar * cache_image_block_mapping_symbol (
    const CacheImageBlock * block);
static const gchar * mapping_symbol_at (GArray * symbols,
    GumAddress address);
#endif
static goffset measure_cache_records (const gchar * cache_dir);
static goffset measure_cache_files (const gchar * cache_dir,
    const gchar * suffix);
static guint count_duplicate_cache_records (const gchar * cache_dir);
static GumStalkerTransformer * make_recording_transformer (GArray * starts);
static void record_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static gboolean block_starts_contain (GArray * starts, gconstpointer address);
static gconstpointer cache_code_start (gconstpointer function);
static GumStalkerTransformer * make_marking_transformer (
    InvalidationTestState * state);
static void mark_leaf_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_marked_run (GumCpuContext * cpu_context, gpointer user_data);
static gboolean skip_if_cache_is_unavailable (void);
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
static gboolean own_module_has_identity (void);
static gboolean module_has_build_id (GumModule * module);
static gboolean find_build_id_section (const GumSectionDetails * details,
    gpointer user_data);
static gboolean mapping_has_file_identity (GumAddress address);
#endif
#ifdef HAVE_FREEBSD
static gboolean check_vm_entry_file_identity (
    const struct kinfo_vmentry * entry, gpointer user_data);
#endif
static gboolean skip_if_cache_is_unsupported (void);
static void assert_cache_refusal_is_explained (const GError * error);
#if defined (HAVE_ARM) && __ARM_ARCH < 7
static gboolean cpu_has_thread_register (void);
#endif
static gboolean skip_if_threads_cannot_be_modified (void);
static gpointer park_until_released (gpointer data);
static void leave_thread_unmodified (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)
static void test_cache_of_module_copy (ModuleChangeFunc change);
static gchar * copy_module_without_build_id (const gchar * directory);
# if defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX)
static gboolean skip_if_file_identity_is_unavailable (const gchar * path);
# endif
static void test_cache_of_module_file (const gchar * module_path,
    ModuleChangeFunc change);
static guint run_cache_module_helper (const gchar * cache_dir,
    const gchar * module_path);
static void replace_module_with_copy (const gchar * path);
static guint64 query_modification_time (const gchar * path);
# ifdef HAVE_WINDOWS
static HANDLE open_file_attributes (const gchar * path, DWORD access);
# endif
static void set_modification_time (const gchar * path, guint64 mtime);
static void append_to_module (const gchar * path);
static void touch_module (const gchar * path);
static GumModule * load_module (const gchar * path);
static guint run_module_helper_workload (const gchar * cache_dir,
    GumModule * module);
#endif
#if (defined (HAVE_LINUX) && !defined (HAVE_ANDROID)) || \
    (defined (HAVE_FREEBSD) && !defined (HAVE_PROSPERO))
static gint create_anonymous_file (const gchar * name);
static GumModule * load_module_from_fd (gint fd);
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX)
static void test_cache_of_module (GumModule * module,
    const gchar * function_name, gboolean expect_cached);
static GArray * run_data_module_workload (const gchar * cache_dir,
    DataModuleFunc func, gint expected_result);
static void test_cache_of_data_module (const gchar * filename,
    const gchar * function_name, gboolean expect_cached);
#endif

static volatile guint excluded_call_leaf_calls;

TESTCASE (cached_compile_performance)
{
  gchar * cache_dir;
  GumEventSink * sink;
  gdouble duration_cold, duration_cached;
  guint i;
  gdouble duration;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  fixture->sink->mask = GUM_NOTHING;
  sink = GUM_EVENT_SINK (fixture->sink);

  pretend_workload (fixture->runner_range);

  duration_cold = G_MAXDOUBLE;
  for (i = 0; i != 3; i++)
  {
    duration = measure_cold_workload (fixture->runner_range, sink);
    duration_cold = MIN (duration_cold, duration);
  }

  measure_cold_workload_with_cache (fixture->runner_range, sink, cache_dir);

  duration_cached = G_MAXDOUBLE;
  for (i = 0; i != 3; i++)
  {
    duration = measure_cold_workload_with_cache (fixture->runner_range, sink,
        cache_dir);
    duration_cached = MIN (duration_cached, duration);
  }

  g_print ("<duration_cold=%f duration_cached=%f ratio=%f> ",
      duration_cold, duration_cached, duration_cached / duration_cold);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_own_unit_should_match_module_tracker)
{
  OwnUnitMatch match;
  GumModule * module;

  match.segments = g_array_new (FALSE, FALSE, sizeof (GumStalkerCacheSegment));
  g_assert_true (_gum_stalker_cache_describe_own_module (capture_own_module,
      &match));
  g_assert_cmpuint (match.segments->len, !=, 0);

  module = gum_process_find_module_by_address (GUM_ADDRESS (gum_stalker_new));
  g_assert_cmphex (match.base, ==,
      gum_module_get_range (module)->base_address);
  g_object_unref (module);

  match.tracker = _gum_stalker_cache_module_tracker_new ();
  match.n_matches = 0;
  g_assert_true (_gum_stalker_cache_module_tracker_enumerate_modules (
      match.tracker, check_own_unit_match, &match));
  _gum_stalker_cache_module_tracker_free (match.tracker);

  g_assert_cmpuint (match.n_matches, ==, 1);

  g_array_unref (match.segments);
}

TESTCASE (cache_support_should_be_reported)
{
  GumStalker * stalker;
  GError * error = NULL;

  if (skip_if_cache_is_unavailable ())
    return;

  stalker = gum_stalker_new ();

  g_assert_true (gum_stalker_check_cache_support (stalker, &error));
  g_assert_no_error (error);

  g_assert_true (gum_stalker_set_cache_dir (stalker, NULL, &error));
  g_assert_no_error (error);
  g_assert_null (gum_stalker_get_cache_dir (stalker));

  g_object_unref (stalker);
}

TESTCASE (cache_dir_should_be_refused_without_exec_ctx_slot_layout)
{
  assert_cache_dir_refused (GUM_STALKER_CACHE_OBSTACLE_EXEC_CTX_SLOT_LAYOUT,
      "unable to discover the thread-local storage layout");
}

#ifdef CACHE_HAVE_RESERVED_THREAD_CELLS

TESTCASE (cache_dir_should_be_refused_without_spare_static_tls)
{
  gchar ** envp;
  gchar * output;

  envp = g_environ_setenv (g_get_environ (), CACHE_HELPER_STATIC_TLS_ENV, "1",
      TRUE);

  output = run_test_helper ("/Core/Stalker/Cache/static_tls_exhaustion_helper",
      envp);
  g_assert_nonnull (strstr (output, "<" CACHE_STATIC_TLS_HELPER_RESULT ">"));

  g_free (output);
  g_strfreev (envp);
}

TESTCASE (reserved_cells_should_stay_clear_of_late_static_tls)
{
  gssize cells_start, cells_end, first_offset, second_offset;

  g_assert_true (_gum_stalker_exec_ctx_slot.has_layout);
  get_reserved_cell_range (&cells_start, &cells_end);

  first_offset = load_late_static_tls (fixture->stalker, cells_start,
      cells_end);
  second_offset = load_late_static_tls (fixture->stalker, cells_start,
      cells_end);

  g_assert_cmpint (second_offset, ==, first_offset);
}

TESTCASE (reserved_cells_should_ignore_recycled_thread_blocks)
{
  guint expected_result, i, n_stale_cells;

  g_assert_true (_gum_stalker_exec_ctx_slot.has_layout);
  expected_result = static_tls_workload ();

  n_stale_cells = 0;
  for (i = 0; i != STATIC_TLS_N_THREADS; i++)
  {
    RecycledTlsThread thread;

    g_thread_join (g_thread_new ("stalker-scribbler",
        scribble_on_reserved_cells, NULL));

    thread.stalker = fixture->stalker;
    g_thread_join (g_thread_new ("stalker-recycler", follow_on_recycled_block,
        &thread));

    n_stale_cells += thread.n_stale_cells;
    g_assert_false (thread.followed_before);
    g_assert_true (thread.followed_during);
    g_assert_false (thread.followed_after);
    g_assert_cmpuint (thread.result, ==, expected_result);
  }
  g_assert_cmpuint (n_stale_cells, >, 0);
}

#endif

TESTCASE (cache_dir_should_be_refused_without_own_unit)
{
  assert_cache_dir_refused (GUM_STALKER_CACHE_OBSTACLE_OWN_UNIT,
      "unable to identify the image containing Gum");
}

TESTCASE (cache_dir_should_be_refused_when_uncreatable)
{
  gchar * cache_dir, * blocker, * path;
  GumStalker * stalker;
  GError * error = NULL;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  blocker = g_build_filename (cache_dir, "blocker", NULL);
  test_util_set_file_contents (blocker, "", 0);
  path = g_build_filename (blocker, "cache", NULL);

  stalker = gum_stalker_new ();

  g_assert_false (gum_stalker_set_cache_dir (stalker, path, &error));
  g_assert_error (error, GUM_ERROR, GUM_ERROR_FAILED);
  g_assert_true (g_str_has_prefix (error->message,
      "Unable to create cache directory"));
  g_assert_null (gum_stalker_get_cache_dir (stalker));
  g_clear_error (&error);

  g_object_unref (stalker);

  g_free (path);
  g_assert_cmpint (g_unlink (blocker), ==, 0);
  g_free (blocker);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_dir_should_be_created_when_missing)
{
  gchar * parent_dir, * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  parent_dir = make_cache_dir ();
  cache_dir = g_build_filename (parent_dir, "missing", NULL);
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_object_unref (transformer);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <, n_transforms_first);

  remove_cache_dir (cache_dir);
  remove_cache_dir (parent_dir);
}

TESTCASE (cache_should_serve_each_copy_of_duplicated_module)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_duplicated_module (CACHE_KEEP_JOURNAL);
}

TESTCASE (cache_should_serve_each_copy_of_duplicated_module_from_image)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_duplicated_module (CACHE_BUILD_IMAGES);
}

TESTCASE (cache_should_serve_blocks_to_later_follow)
{
  gchar * cache_dir;
  GumMemoryRange input;
  guint32 expected_checksum;
  guint n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;
  goffset size_after_first, size_after_second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cached_workload (cache_dir, transformer, NULL, &input),
      ==, expected_checksum);
  g_object_unref (transformer);
  size_after_first = measure_cache_records (cache_dir);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cached_workload (cache_dir, transformer, NULL, &input),
      ==, expected_checksum);
  g_object_unref (transformer);
  size_after_second = measure_cache_records (cache_dir);

  g_assert_cmpint (size_after_first, >, 0);
  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);
  assert_cache_growth (size_after_first, size_after_second,
      n_transforms_second);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_returns_off_slow_path)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, result, n_transforms_second;
  guint64 n_slow_returns_first, n_slow_returns_second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = return_site_workload (RETURN_SITE_ITERATIONS);

  n_transforms_first = 0;
  n_slow_returns_first = run_cached_return_site_workload (cache_dir,
      CACHE_KEEP_JOURNAL, &n_transforms_first, &result);
  g_assert_cmpuint (result, ==, expected_result);

  n_transforms_second = 0;
  n_slow_returns_second = run_cached_return_site_workload (cache_dir,
      CACHE_KEEP_JOURNAL, &n_transforms_second, &result);
  g_assert_cmpuint (result, ==, expected_result);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 2);
  g_assert_cmpuint (n_slow_returns_first, ==, RETURN_SITE_COUNT);
  g_assert_cmpuint (n_slow_returns_second, ==, RETURN_SITE_COUNT);

  remove_cache_dir (cache_dir);
}

static guint64
run_cached_return_site_workload (const gchar * cache_dir,
                                 gsize journal_threshold,
                                 guint * n_transforms,
                                 guint * result)
{
  guint64 n_slow_returns;
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  GumStalker * stalker;

  transformer = make_counting_transformer (n_transforms, TRUE);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  stalker = make_cache_stalker (cache_dir, journal_threshold);
  gum_stalker_set_trust_threshold (stalker, 0);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  n_slow_returns = count_slow_paths (return_site_workload,
      RETURN_SITE_ITERATIONS, &test_observer->n_rets, result);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (test_observer);
  g_object_unref (transformer);

  return n_slow_returns;
}

TESTCASE (cache_should_keep_indirect_branches_off_slow_path)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, result, n_transforms_second;
  guint64 n_slow_paths_first, n_slow_paths_second, n_call_regs, n_jmp_regs;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = indirect_branch_workload (INDIRECT_SITE_ITERATIONS);

  n_transforms_first = 0;
  n_slow_paths_first = run_cached_indirect_branch_workload (cache_dir,
      CACHE_KEEP_JOURNAL, &n_transforms_first, &result, &n_call_regs,
      &n_jmp_regs);
  g_assert_cmpuint (n_call_regs, >, 0);
#if COMPILER_EMITS_INDIRECT_SIBLING_CALLS
  g_assert_cmpuint (n_jmp_regs, >, 0);
#else
  g_assert_cmpuint (n_jmp_regs, ==, 0);
#endif
  g_assert_cmpuint (result, ==, expected_result);

  n_transforms_second = 0;
  n_slow_paths_second = run_cached_indirect_branch_workload (cache_dir,
      CACHE_KEEP_JOURNAL, &n_transforms_second, &result, &n_call_regs,
      &n_jmp_regs);
  g_assert_cmpuint (result, ==, expected_result);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 2);
  g_assert_cmpuint (n_slow_paths_first, ==, 0);
  g_assert_cmpuint (n_slow_paths_second, ==, 0);

  remove_cache_dir (cache_dir);
}

static guint64
run_cached_indirect_branch_workload (const gchar * cache_dir,
                                     gsize journal_threshold,
                                     guint * n_transforms,
                                     guint * result,
                                     guint64 * n_call_regs,
                                     guint64 * n_jmp_regs)
{
  guint64 n_slow_paths[INDIRECT_SITE_SETTLING_ROUNDS];
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  GumStalker * stalker;
  guint i;

  transformer = make_counting_transformer (n_transforms, TRUE);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  stalker = make_cache_stalker (cache_dir, journal_threshold);
  gum_stalker_set_trust_threshold (stalker, 0);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  for (i = 0; i != INDIRECT_SITE_SETTLING_ROUNDS; i++)
  {
    guint64 n_before = test_observer->n_call_regs + test_observer->n_jmp_regs;

    *result = indirect_branch_workload (INDIRECT_SITE_ITERATIONS);
    n_slow_paths[i] =
        test_observer->n_call_regs + test_observer->n_jmp_regs - n_before;
  }
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  *n_call_regs = test_observer->n_call_regs;
  *n_jmp_regs = test_observer->n_jmp_regs;

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (test_observer);
  g_object_unref (transformer);

  return n_slow_paths[INDIRECT_SITE_SETTLING_ROUNDS - 1];
}

TESTCASE (cache_should_ignore_stale_blocks)
{
  gchar * cache_dir;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  GumInterceptor * interceptor;
  GumInvocationListener * listener;
  guint n_leaf_calls = 0;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);

  interceptor = gum_interceptor_obtain ();
  listener = gum_make_call_listener (count_leaf_call, NULL, &n_leaf_calls,
      NULL);
  g_assert_cmpint (gum_interceptor_attach (interceptor, cache_workload_leaf,
      listener, NULL), ==, GUM_ATTACH_OK);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_assert_cmpuint (n_leaf_calls, ==, CACHE_WORKLOAD_ITERATIONS);

  gum_interceptor_detach (interceptor, listener);
  g_object_unref (listener);
  g_object_unref (interceptor);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_assert_cmpuint (n_leaf_calls, ==, CACHE_WORKLOAD_ITERATIONS);

  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_change_events)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_events (GUM_CALL | GUM_RET, run_cached_cache_workload,
      run_cached_cache_workload);
  test_cache_events (GUM_BLOCK, run_cached_cache_workload,
      run_cached_cache_workload);
}

TESTCASE (cache_should_not_serve_blocks_across_event_masks)
{
  gchar * cache_dir;
  guint expected_result;
  GumFakeEventSink * silent_sink, * compiled_sink, * cached_sink;
  guint n_transforms, n_silent_transforms;
  GumStalkerTransformer * transformer;
  guint i;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  silent_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  silent_sink->mask = GUM_NOTHING;
  compiled_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  compiled_sink->mask = GUM_CALL | GUM_RET;
  cached_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  cached_sink->mask = GUM_CALL | GUM_RET;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer,
      GUM_EVENT_SINK (silent_sink)), ==, expected_result);
  n_silent_transforms = n_transforms;
  g_assert_cmpuint (n_silent_transforms, >, 0);

  n_transforms = 0;
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer,
      GUM_EVENT_SINK (compiled_sink)), ==, expected_result);
  g_assert_cmpuint (n_transforms, ==, n_silent_transforms);

  n_transforms = 0;
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer,
      GUM_EVENT_SINK (cached_sink)), ==, expected_result);
  g_assert_cmpuint (n_transforms, ==, 0);

  g_assert_cmpuint (compiled_sink->events->length, >, 0);
  g_assert_cmpuint (cached_sink->events->length, ==,
      compiled_sink->events->length);
  for (i = 0; i != compiled_sink->events->length; i++)
  {
    assert_events_equal (
        gum_metal_array_element_at (cached_sink->events, i),
        gum_metal_array_element_at (compiled_sink->events, i));
  }

  g_object_unref (cached_sink);
  g_object_unref (compiled_sink);
  g_object_unref (silent_sink);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_serve_custom_transformer)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_itrace (GUM_STALKER_USER_DATA_EMBEDDED);
}

TESTCASE (cache_should_serve_indirect_user_data_to_later_run)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_itrace (GUM_STALKER_USER_DATA_INDIRECT);
}

TESTCASE (cache_should_not_serve_blocks_across_user_data_uses)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_user_data_use_mismatch (GUM_STALKER_USER_DATA_EMBEDDED,
      GUM_STALKER_USER_DATA_INDIRECT);
  test_cache_user_data_use_mismatch (GUM_STALKER_USER_DATA_INDIRECT,
      GUM_STALKER_USER_DATA_EMBEDDED);
}

TESTCASE (cache_should_leave_out_transformer_without_key)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, FALSE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_object_unref (transformer);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, FALSE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, ==, n_transforms_first);
  g_assert_cmpint (measure_cache_records (cache_dir), ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_leave_out_blocks_referencing_heap)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_heap_reference (HEAP_REFERENCE_DATA);
  test_cache_heap_reference (HEAP_REFERENCE_DESTROY_NOTIFY);
}

TESTCASE (cache_should_leave_out_blocks_embedding_indirect_user_data)
{
  gchar * embedded_cache_dir, * indirect_cache_dir;
  guint n_embedded_first, n_embedded_second;
  guint n_indirect_first, n_indirect_second;

  if (skip_if_cache_is_unavailable ())
    return;

  embedded_cache_dir = make_cache_dir ();
  indirect_cache_dir = make_cache_dir ();

  n_embedded_first = run_user_data_embedding_workload (embedded_cache_dir,
      GUM_STALKER_USER_DATA_EMBEDDED);
  n_embedded_second = run_user_data_embedding_workload (embedded_cache_dir,
      GUM_STALKER_USER_DATA_EMBEDDED);
  n_indirect_first = run_user_data_embedding_workload (indirect_cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT);
  n_indirect_second = run_user_data_embedding_workload (indirect_cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT);

  g_assert_cmpuint (n_embedded_first, >, 0);
  g_assert_cmpuint (n_embedded_second, ==, 0);
  g_assert_cmpuint (n_indirect_first, >, 0);
  g_assert_cmpuint (n_indirect_second, ==, n_indirect_first);

  remove_cache_dir (indirect_cache_dir);
  remove_cache_dir (embedded_cache_dir);
}

TESTCASE (cache_should_find_address_keeping_block_out)
{
  gchar * cache_dir;
  UncacheableAddressState state;
  GumStalkerTransformer * inner, * transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  state.heap_counter = g_new0 (guint, 1);
  state.n_transforms = 0;
  state.n_mismatches = 0;

  inner = gum_stalker_transformer_make_from_callback (
      reference_heap_and_find_it, &state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "uncacheable-address", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL,
      NULL, NULL);
  g_object_unref (inner);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));

  g_assert_cmpuint (state.n_transforms, >=, 4);
  g_assert_cmpuint (state.n_mismatches, ==, 0);

  g_object_unref (transformer);
  g_free (state.heap_counter);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_leave_out_blocks_branching_outside_units)
{
  TestOutsideDetour detour;

  if (skip_if_cache_is_unavailable ())
    return;

  test_util_add_outside_detour (&detour, GUM_FUNCPTR_TO_POINTER (
      cache_workload));

  assert_outside_branch_left_out (&detour);
}

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)

TESTCASE (cache_should_leave_out_blocks_branching_into_segment_gap)
{
  gpointer gap;
  TestOutsideDetour detour;

  if (skip_if_cache_is_unavailable ())
    return;

  gap = allocate_page_in_segment_gap (GUM_FUNCPTR_TO_POINTER (cache_workload));
  if (gap == NULL)
  {
    g_print ("<skipping, no unmapped gap between segments> ");
    return;
  }

  test_util_add_outside_detour_at (&detour, GUM_FUNCPTR_TO_POINTER (
      cache_workload), gap);

  assert_outside_branch_left_out (&detour);
}

#endif

TESTCASE (cache_should_serve_other_processes)
{
  gchar * cache_dir, * lzma_cache_dir;
  CacheHelperResult cold, warm;
  goffset size_after_cold, size_after_warm;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  lzma_cache_dir = make_cache_dir ();

  run_cache_helper (cache_dir, lzma_cache_dir, FALSE, &cold);
  size_after_cold = measure_cache_records (cache_dir);
  run_cache_helper (cache_dir, lzma_cache_dir, TRUE, &warm);
  size_after_warm = measure_cache_records (cache_dir);

  g_assert_cmpint (size_after_cold, >, 0);
  g_assert_cmpuint (cold.n_transforms, >, 0);
  g_assert_cmpuint (warm.n_transforms, ==, 0);
  g_assert_cmpuint (cold.n_lzma_transforms, >, 0);
  g_assert_cmpuint (warm.n_lzma_transforms, <=, cold.n_lzma_transforms / 10);
  assert_cache_growth (size_after_cold, size_after_warm,
      warm.n_lzma_transforms);
  g_assert_cmpuint (warm.insn_count, ==, cold.insn_count);
  g_assert_cmpuint (warm.callout_count, ==, cold.callout_count);

  remove_cache_dir (lzma_cache_dir);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_duplicate_blocks_committed_by_other_process)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  CacheHelperRun helper;
  guint n_transforms, result;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  GThread * thread;

  if (skip_if_cache_is_unavailable ())
    return;

  helper.cache_dir = make_cache_dir ();
  helper.lzma_cache_dir = make_cache_dir ();

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  stalker = make_cache_stalker (helper.cache_dir, CACHE_KEEP_JOURNAL);

  gum_stalker_follow_me (stalker, transformer, NULL);
  result = cache_workload (iterations);
  thread = g_thread_new ("stalker-test-helper", run_cold_cache_helper,
      &helper);
  g_thread_join (thread);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (result, ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (n_transforms, >, 0);
  g_assert_cmpuint (helper.result.n_transforms, >, 0);
  g_assert_cmpuint (count_duplicate_cache_records (helper.cache_dir), ==, 0);

  remove_cache_dir (helper.lzma_cache_dir);
  remove_cache_dir (helper.cache_dir);
}

TESTCASE (cache_lock_should_exclude_other_process)
{
  gchar * cache_dir, * path;
  GumStalkerCacheFsHandle handle;
  GThread * thread;

  cache_dir = make_cache_dir ();
  path = g_build_filename (cache_dir, "lock" CACHE_HEAD_SUFFIX, NULL);

  handle = _gum_stalker_cache_fs_open (path, GUM_STALKER_CACHE_FS_UPDATE);
  g_assert_true (handle != GUM_STALKER_CACHE_FS_INVALID_HANDLE);
  write_lock_helper_state (handle, CACHE_LOCK_HELPER_IDLE);
  _gum_stalker_cache_fs_lock (handle);

  thread = g_thread_new ("stalker-test-lock-helper",
      run_contending_lock_helper, path);
  wait_for_lock_helper_to_start (handle);
  g_usleep (CACHE_LOCK_CONTENTION_TIME);
  g_assert_cmpuint (read_lock_helper_state (handle), ==,
      CACHE_LOCK_HELPER_WAITING);

  _gum_stalker_cache_fs_unlock (handle);
  g_thread_join (thread);
  g_assert_cmpuint (read_lock_helper_state (handle), ==,
      CACHE_LOCK_HELPER_ACQUIRED);

  _gum_stalker_cache_fs_close (handle);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_lock_should_be_taken_over_from_dead_owner)
{
  gchar * cache_dir, * path;
  GumStalkerCacheFsHandle handle;

  cache_dir = make_cache_dir ();
  path = g_build_filename (cache_dir, "lock" CACHE_HEAD_SUFFIX, NULL);

  run_cache_lock_helper (path, TRUE);

  handle = _gum_stalker_cache_fs_open (path, GUM_STALKER_CACHE_FS_UPDATE);
  g_assert_true (handle != GUM_STALKER_CACHE_FS_INVALID_HANDLE);
  g_assert_cmpuint (read_lock_helper_state (handle), ==,
      CACHE_LOCK_HELPER_ACQUIRED);
  _gum_stalker_cache_fs_lock (handle);
  _gum_stalker_cache_fs_unlock (handle);

  _gum_stalker_cache_fs_close (handle);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_serve_blocks_from_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  remove_cache_records (cache_dir);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_resume_excluded_indirect_call_from_image)
{
  gchar * cache_dir;
  guint expected_result, expected_leaf_calls;
  guint n_transforms_first, n_transforms_second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  excluded_call_leaf_calls = 0;
  expected_result = excluded_call_workload (CACHE_WORKLOAD_ITERATIONS);
  expected_leaf_calls = excluded_call_leaf_calls;

  excluded_call_leaf_calls = 0;
  n_transforms_first = 0;
  g_assert_cmpuint (run_excluded_call_workload (cache_dir,
      &n_transforms_first), ==, expected_result);
  g_assert_cmpuint (excluded_call_leaf_calls, ==, expected_leaf_calls);

  remove_cache_records (cache_dir);

  excluded_call_leaf_calls = 0;
  n_transforms_second = 0;
  g_assert_cmpuint (run_excluded_call_workload (cache_dir,
      &n_transforms_second), ==, expected_result);
  g_assert_cmpuint (excluded_call_leaf_calls, ==, expected_leaf_calls);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, ==, 0);

  remove_cache_dir (cache_dir);
}

static guint
run_excluded_call_workload (const gchar * cache_dir,
                            guint * n_transforms)
{
  guint result;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;

  transformer = make_counting_transformer (n_transforms, TRUE);
  stalker = make_cache_stalker (cache_dir, CACHE_BUILD_IMAGES);

  gum_stalker_follow_me (stalker, transformer, NULL);
  result = excluded_call_workload (CACHE_WORKLOAD_ITERATIONS);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  return result;
}

STALKED_CODE static guint
excluded_call_workload (guint n)
{
  guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
    acc = excluded_call_middle (acc);

  return acc;
}

STALKED_CODE static guint
excluded_call_middle (guint x)
{
  static guint (* volatile leaf) (guint x) = excluded_call_leaf;

  return leaf (x) + 1;
}

GUM_NOINLINE static guint
excluded_call_leaf (guint x)
{
  excluded_call_leaf_calls++;

  return (x * 3) + 1;
}

TESTCASE (cache_image_should_not_embed_addresses)
{
  gchar * cache_dir;
  guint n_transforms;
  GArray * ranges;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  n_transforms = 0;
  run_excluded_call_workload (cache_dir, &n_transforms);
  g_assert_cmpuint (n_transforms, >, 0);

  ranges = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  gum_process_enumerate_ranges (GUM_PAGE_READ, collect_mapped_range, ranges);
  g_assert_cmpuint (count_addresses_in_cache_images (cache_dir, ranges), ==,
      0);
  g_array_free (ranges, TRUE);

  remove_cache_dir (cache_dir);
}

static guint
count_addresses_in_cache_images (const gchar * cache_dir,
                                 GArray * ranges)
{
  guint n_addresses = 0, n_images = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;
    CacheImageView view;
    GHashTable * relocated;
    guint32 size, offset;
    guint i;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    cache_image_view_open (&view, path);
    relocated = collect_relocated_cache_image_words (&view);
    size = view.header->sections[CACHE_IMAGE_SECTION_CODE].size;

    for (offset = 0; offset + sizeof (gpointer) <= size;
        offset += sizeof (gpointer))
    {
      gsize value;

      if (!cache_image_view_has_data_at (&view, offset, sizeof (gpointer)) ||
          g_hash_table_contains (relocated, GUINT_TO_POINTER (offset)))
      {
        continue;
      }

      memcpy (&value, view.code + offset, sizeof (value));
      value = GSIZE_FROM_LE (value);

      for (i = 0; i != ranges->len; i++)
      {
        const GumMemoryRange * r = &g_array_index (ranges, GumMemoryRange, i);

        if (GUM_MEMORY_RANGE_INCLUDES (r, value))
        {
          n_addresses++;
          break;
        }
      }
    }

    g_hash_table_unref (relocated);
    cache_image_view_close (&view);
    g_free (path);
    n_images++;
  }
  g_dir_close (dir);

  g_assert_cmpuint (n_images, !=, 0);

  return n_addresses;
}

static GHashTable *
collect_relocated_cache_image_words (const CacheImageView * view)
{
  GHashTable * words;
  const guint32 * slots;
  guint i, j;

  words = g_hash_table_new (NULL, NULL);

  for (i = 0; i != view->n_spans; i++)
  {
    g_hash_table_add (words, GUINT_TO_POINTER (view->spans[i].code_offset +
        view->header->invalidator_literal));
  }

  slots = view->slots;
  for (i = 0; i != view->n_slot_groups; i++)
  {
    const CacheImageSlotGroup * group = &view->slot_groups[i];

    for (j = 0; j != group->n_slots; j++)
      g_hash_table_add (words, GUINT_TO_POINTER (slots[j]));

    slots += group->n_slots;
  }

  for (i = 0; i != view->n_links; i++)
    g_hash_table_add (words, GUINT_TO_POINTER (view->links[i].site));

  return words;
}

static gboolean
collect_mapped_range (const GumRangeDetails * details,
                      gpointer user_data)
{
  GArray * ranges = user_data;

  g_array_append_val (ranges, *details->range);

  return TRUE;
}

TESTCASE (cache_should_not_serve_changed_blocks_from_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  GumInterceptor * interceptor;
  GumInvocationListener * listener;
  guint n_leaf_calls = 0;
  GArray * starts;
  GumTestStalkerObserver * observer;
  guint64 n_static_branches;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  remove_cache_records (cache_dir);

  interceptor = gum_interceptor_obtain ();
  listener = gum_make_call_listener (count_leaf_call, NULL, &n_leaf_calls,
      NULL);
  g_assert_cmpint (gum_interceptor_attach (interceptor, cache_workload_leaf,
      listener, NULL), ==, GUM_ATTACH_OK);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_target =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (cache_workload_leaf));

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);
  g_assert_cmpuint (run_observed_cache_workload (cache_dir,
      CACHE_BUILD_IMAGES, transformer, GUM_STALKER_OBSERVER (observer),
      &observer->n_static_branches, &n_static_branches), ==, expected_result);
  g_object_unref (transformer);

  gum_interceptor_detach (interceptor, listener);
  g_object_unref (listener);
  g_object_unref (interceptor);

  g_assert_cmpuint (n_leaf_calls, ==, CACHE_WORKLOAD_ITERATIONS);
  g_assert_true (block_starts_contain (starts, cache_workload_leaf));
  g_assert_false (block_starts_contain (starts, cache_workload));
  g_assert_cmpuint (observer->n_backpatches_to_target, ==, 0);

  g_object_unref (observer);

  g_array_free (starts, TRUE);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_ignore_image_with_damaged_header)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second,
      n_transforms_third;
  GumStalkerTransformer * transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  damage_cache_images (cache_dir);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  n_transforms_third = 0;
  transformer = make_counting_transformer (&n_transforms_third, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, ==, n_transforms_first);
  g_assert_cmpuint (n_transforms_third, <=, n_transforms_first / 10);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_rebuild_image_after_growth)
{
  gchar * cache_dir;
  guint n_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  GHashTable * before_growth, * after_growth, * after_rerun;
  gchar * path, * key;
  guint64 real_offset;
  gpointer generation;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  before_growth = snapshot_cache_image_generations (cache_dir);

  g_assert_cmpuint (run_growing_workload_in_spans (cache_dir,
      CACHE_IMAGE_SPAN_SIZE, CACHE_DELTA_PRESET, transformer, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  after_growth = snapshot_cache_image_generations (cache_dir);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_DELTA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  after_rerun = snapshot_cache_image_generations (cache_dir);

  g_object_unref (transformer);

  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  key = make_cache_file_key (strrchr (path, G_DIR_SEPARATOR) + 1);
  generation = g_hash_table_lookup (after_growth, key);
  g_assert_nonnull (generation);
  g_assert_true (g_hash_table_lookup (before_growth, key) != generation);
  g_assert_true (g_hash_table_lookup (after_rerun, key) == generation);
  g_free (key);
  g_free (path);

  g_hash_table_unref (after_rerun);
  g_hash_table_unref (after_growth);
  g_hash_table_unref (before_growth);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_look_up_image_blocks_in_creation_order)
{
  gchar * cache_dir, * base_path, * path;
  GumMemoryRange input;
  guint64 real_offset;
  CacheImageView base, image;
  guint i;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);
  resolve_workload_imports (&input);

  base_path = build_image_in_two_steps (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      &input);
  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);

  cache_image_view_open (&base, base_path);
  cache_image_view_open (&image, path);
  g_assert_true (cache_image_view_blocks_are_sorted (&base));
  assert_image_extends_base (&image, &base);
  g_assert_false (cache_image_view_blocks_are_sorted (&image));
  g_assert_cmpuint (image.n_lookup_entries, ==, image.n_blocks);
  for (i = 0; i != image.n_lookup_entries; i++)
  {
    const CacheImageLookupEntry * entry = &image.lookup[i];

    if (i != 0)
      g_assert_cmphex (entry->real_offset, >, image.lookup[i - 1].real_offset);
    g_assert_cmpuint (entry->block, <, image.n_blocks);
    g_assert_cmphex (image.blocks[entry->block].real_offset, ==,
        entry->real_offset);
  }
  cache_image_view_close (&image);
  cache_image_view_close (&base);

  g_free (path);
  g_free (base_path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_serve_dead_image_blocks)
{
  gchar * cache_dir, * path;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  CacheImageView view;
  guint index;
  GArray * starts;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  g_assert_true (cache_image_view_find_block (&view, real_offset, &index));
  cache_image_view_close (&view);
  mark_cache_image_block_dead (path, index);
  g_free (path);

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_true (block_starts_contain (starts, cache_workload_leaf));
  g_assert_false (block_starts_contain (starts, cache_workload));

  g_array_free (starts, TRUE);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_derive_image_id_from_blocks)
{
  static InvalidationTestState state;
  gchar * cache_dir;
  guint expected_result;
  GumStalkerTransformer * transformer;
  GHashTable * first;
  gchar * path;
  guint64 real_offset;
  CacheImageView view;
  const CacheManifestEntry * entry;
  guint64 first_checksum;
  GHashTable * regrown;
  guint n_changed;
  GHashTableIter iter;
  gpointer name;
  CacheImageSnapshot * snapshot;
  GHashTable * changed;
  guint64 changed_checksum;
  guint n_identical;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  transformer = make_marking_transformer (&state);

  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  first = snapshot_cache_images (cache_dir);
  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  entry = cache_image_view_find_manifest_entry (&view, real_offset);
  g_assert_nonnull (entry);
  first_checksum = entry->checksum;
  cache_image_view_close (&view);
  g_free (path);

  append_cache_index (cache_dir, 0);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  regrown = snapshot_cache_images (cache_dir);

  g_hash_table_iter_init (&iter, first);
  while (g_hash_table_iter_next (&iter, &name, (gpointer *) &snapshot))
  {
    CacheImageSnapshot * other = g_hash_table_lookup (regrown, name);

    g_assert_nonnull (other);
    g_assert_cmpstr (other->id, ==, snapshot->id);
    g_assert_true (g_bytes_equal (other->content, snapshot->content));
  }

  clear_cache_dir (cache_dir);
  state.mark_leaf = TRUE;
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  changed = snapshot_cache_images (cache_dir);
  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  entry = cache_image_view_find_manifest_entry (&view, real_offset);
  g_assert_nonnull (entry);
  changed_checksum = entry->checksum;
  cache_image_view_close (&view);
  g_free (path);

  g_object_unref (transformer);

  g_assert_cmphex (changed_checksum, !=, first_checksum);
  compare_cache_image_snapshots (first, changed, &n_identical, &n_changed);
  g_assert_cmpuint (n_changed, >, 0);
  g_assert_cmpuint (state.n_marked_runs, ==, CACHE_WORKLOAD_ITERATIONS);

  g_hash_table_unref (changed);
  g_hash_table_unref (regrown);
  g_hash_table_unref (first);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_unresolved_image_links)
{
  gchar * cache_dir, * path;
  CacheTestState first, second;
  guint64 source_offset, target_offset;
  CacheImageView view;
  guint source, index, n_pending, i;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  assert_itrace_cold_run (&first);

  path = find_cache_image_with_code (cache_dir, cache_workload,
      &source_offset);
  g_free (find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &target_offset));
  target_offset +=
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload_uncacheable)) -
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload_leaf));

  cache_image_view_open (&view, path);
  g_assert_true (cache_image_view_find_block (&view, source_offset, &source));
  g_assert_false (cache_image_view_find_block (&view, target_offset, &index));
  n_pending = 0;
  for (i = 0; i != view.n_late_links; i++)
  {
    const CacheImageLateLink * link = &view.late_links[i];

    g_assert_cmpuint (link->source, <, view.n_blocks);
    g_assert_false (cache_image_view_find_block (&view,
        cache_image_late_link_get_real_offset (link), &index));
    if (cache_image_late_link_get_real_offset (link) == target_offset)
      n_pending++;
  }
  g_assert_cmpuint (n_pending, >, 0);
  cache_image_view_close (&view);
  g_free (path);

  cache_test_state_init (&second);
  remove_cache_records (cache_dir);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &second);
  g_assert_cmpuint (second.result, ==, first.result);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_take_late_links_through_data_cells)
{
  gchar * cache_dir, * path;
  guint64 source_offset, target_offset;
  CacheImageView view;
  guint i, n_late;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload,
      &source_offset);
  target_offset = source_offset +
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload_uncacheable)) -
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload));
  cache_image_view_open (&view, path);
  n_late = 0;
  for (i = 0; i != view.n_late_links; i++)
  {
    const CacheImageLateLink * link = &view.late_links[i];

    if (cache_image_late_link_get_real_offset (link) == target_offset)
    {
      g_assert_cmpuint (link->target, ==, G_MAXUINT32);
      g_assert_cmpuint (*((const gsize *) (view.code + link->cell)), ==, 0);
      n_late++;
    }
  }
  g_assert_cmpuint (n_late, >, 0);
  cache_image_view_close (&view);
  g_free (path);

  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_uncacheable_transforms, >, 0);
  g_assert_cmpuint (warm.n_transforms, ==, warm.n_uncacheable_transforms);
  g_assert_cmpuint (warm.n_second_pass_transforms, ==, 0);
  g_assert_cmpuint (warm.n_second_pass_static_branches, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_leave_image_code_pages_unmodified)
{
  gchar * cache_dir, * path;
  guint64 real_offset;
  CacheImageView view;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  cache_image_view_open (&view, path);

  warm.view = &view;
  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_uncacheable_transforms, >, 0);
  g_assert_cmpuint (warm.n_transforms, ==, warm.n_uncacheable_transforms);
  g_assert_cmpuint (warm.n_spans, ==, view.n_spans);
  g_assert_cmpuint (warm.n_mapped_spans, ==,
      cache_spans_should_map (cache_dir) ? warm.n_spans : 0);
  g_assert_cmpuint (warm.n_code_pages, >, 0);
  g_assert_cmpuint (warm.n_differing_words, ==, 0);
  g_assert_cmpuint (warm.n_differing_data_words, ==, 0);
  g_assert_cmpuint (warm.n_private_code_pages, ==, 0);

  cache_image_view_close (&view);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_only_patch_invalidated_image_blocks)
{
  gchar * cache_dir, * path;
  guint64 real_offset;
  CacheImageView view;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  cache_image_view_open (&view, path);

  warm.view = &view;
  warm.invalidate_leaf = TRUE;
  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_mapped_spans, ==,
      cache_spans_should_map (cache_dir) ? warm.n_spans : 0);
  g_assert_cmpuint (warm.n_code_pages, >, 0);
  g_assert_cmpuint (warm.n_differing_words, ==, 1);
  g_assert_cmpuint (warm.n_differing_data_words, ==,
      CACHE_INVALIDATION_DATA_WORDS);
  g_assert_cmpuint (warm.n_private_code_pages, ==,
      (warm.n_mapped_spans != 0) ? 1 : 0);

  cache_image_view_close (&view);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_patch_image_page_while_it_executes)
{
  gchar * cache_dir, * path;
  guint64 real_offset;
  gsize leaf_page;
  CacheImageView view;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable () ||
      skip_if_threads_cannot_be_modified ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  cache_image_view_open (&view, path);
  leaf_page = find_cache_image_page (&view, cache_workload_leaf,
      cold.unit_base);
  g_assert_true (function_runs_on_cache_image_page (&view, cache_workload,
      cold.unit_base, leaf_page) ||
      function_runs_on_cache_image_page (&view, cache_workload_rejected,
      cold.unit_base, leaf_page));

  warm.view = &view;
  warm.hammer_leaf = TRUE;
  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_hammer_invalidations, >=,
      CACHE_DOOR_STRESS_INVALIDATIONS);
  g_assert_cmpuint (warm.n_hammer_gate_visits, >, 0);
  g_assert_cmpuint (warm.n_mapped_spans, ==,
      cache_spans_should_map (cache_dir) ? warm.n_spans : 0);
  g_assert_cmpuint (warm.n_differing_words, ==, 1);
  g_assert_cmpuint (warm.n_differing_data_words, ==,
      CACHE_INVALIDATION_DATA_WORDS);
  g_assert_cmpuint (warm.n_private_code_pages, ==,
      (warm.n_mapped_spans != 0) ? 1 : 0);

  cache_image_view_close (&view);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_image_data_in_data_runs)
{
  gchar * cache_dir, * path;
  GumMemoryRange input;
  guint n_transforms, i, j;
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  CacheImageView view;
  const guint32 * slots;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  g_object_unref (transformer);

  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  cache_image_view_open (&view, path);
  g_assert_cmpuint (view.header->page_size, ==, 16384);
  g_assert_cmpuint (view.n_spans, >, 1);
  g_assert_cmpuint (view.n_link_stubs, >, 0);
  g_assert_cmpuint (view.n_slots, >, 0);

  for (i = 0; i != view.n_spans; i++)
  {
    const CacheImageSpan * span = &view.spans[i];

    g_assert_cmpuint (span->n_data_runs, >, 0);
    for (j = 0; j != span->n_data_runs; j++)
    {
      const CacheImageDataRun * run =
          &view.data_runs[span->first_data_run + j];

      g_assert_cmpuint (run->offset, >=, span->code_offset);
      g_assert_cmpuint (run->offset + run->size, <=,
          span->code_offset + span->code_size);
    }

    g_assert_true (cache_image_view_span_has_data_at (&view, i,
        span->code_offset + view.header->invalidator_literal,
        sizeof (gpointer)));
  }

  slots = view.slots;
  for (i = 0; i != view.n_slot_groups; i++)
  {
    const CacheImageSlotGroup * group = &view.slot_groups[i];

    for (j = 0; j != group->n_slots; j++)
    {
      g_assert_true (cache_image_view_span_has_data_at (&view, group->span,
          slots[j], sizeof (gpointer)));
    }

    slots += group->n_slots;
  }

  for (i = 0; i != view.n_link_stubs; i++)
  {
    guint32 literal = cache_image_view_find_stub_literal (&view,
        view.link_stubs[i].offset);

    g_assert_true (cache_image_view_has_data_at (&view, literal,
        sizeof (gpointer)));
  }

  for (i = 0; i != view.n_late_links; i++)
  {
    g_assert_true (cache_image_view_has_data_at (&view,
        view.late_links[i].cell, sizeof (gpointer)));
  }

  cache_image_view_close (&view);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_map_image_spans_when_system_allows)
{
  gchar * cache_dir;
  gboolean should_map;
  LateLinkRun cold = { 0, }, warm = { 0, }, copied = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  should_map = cache_spans_should_map (cache_dir);

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  run_late_link_workload (cache_dir, &warm);
  cache_load_mode = GUM_STALKER_CACHE_LOAD_COPY;
  run_late_link_workload (cache_dir, &copied);
  cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_spans, >, 0);
  g_assert_cmpuint (warm.n_mapped_spans, ==, should_map ? warm.n_spans : 0);
  g_assert_cmpuint (copied.result, ==, cold.result);
  g_assert_cmpuint (copied.n_spans, ==, warm.n_spans);
  g_assert_cmpuint (copied.n_mapped_spans, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_copy_image_spans_for_store_that_must_not_link)
{
  gchar * cache_dir;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cold.compile_events = TRUE;
  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  warm.compile_events = TRUE;
  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_spans, >, 0);
  g_assert_cmpuint (warm.n_mapped_spans, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_map_image_spans_into_each_store)
{
  gchar * cache_dir;
  gboolean should_map;
  LateLinkRun cold = { 0, }, outer = { 0, }, inner = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  should_map = cache_spans_should_map (cache_dir);

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  outer.midway = run_peer_late_link_workload;
  outer.peer = &inner;
  run_late_link_workload (cache_dir, &outer);

  g_assert_cmpuint (outer.result, ==, cold.result);
  g_assert_cmpuint (inner.result, ==, cold.result);
  g_assert_cmpuint (outer.n_spans, >, 0);
  g_assert_cmpuint (inner.n_spans, ==, outer.n_spans);
  g_assert_cmpuint (outer.n_mapped_spans, ==, should_map ? outer.n_spans : 0);
  g_assert_cmpuint (inner.n_mapped_spans, ==, outer.n_mapped_spans);
  g_assert_true (inner.first_code != outer.first_code);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_map_image_spans_in_other_process_meanwhile)
{
  gchar * cache_dir;
  gboolean should_map;
  LateLinkRun cold = { 0, }, outer = { 0, }, helper = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  should_map = cache_spans_should_map (cache_dir);

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  outer.midway = run_peer_map_helper;
  outer.peer = &helper;
  run_late_link_workload (cache_dir, &outer);

  g_assert_cmpuint (outer.result, ==, cold.result);
  g_assert_cmpuint (helper.result, ==, cold.result);
  g_assert_cmpuint (outer.n_spans, >, 0);
  g_assert_cmpuint (helper.n_spans, ==, outer.n_spans);
  g_assert_cmpuint (outer.n_mapped_spans, ==, should_map ? outer.n_spans : 0);
  g_assert_cmpuint (helper.n_mapped_spans, ==, outer.n_mapped_spans);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_running_mapped_image_after_replacement)
{
  gchar * cache_dir, * prefix;
  gboolean should_map;
  guint64 generation;
  LateLinkRun cold = { 0, }, outer = { 0, }, replacer = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  should_map = cache_spans_should_map (cache_dir);

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (cache_workload));
  generation = read_cache_generation (prefix);

  outer.invalidate_leaf = TRUE;
  replacer.cache_everything = TRUE;
  outer.midway = replace_cache_generation;
  outer.peer = &replacer;
  outer.prefix = prefix;
  run_late_link_workload (cache_dir, &outer);

  g_assert_cmpuint (outer.generation_after_midway, ==, generation + 1);
  g_assert_cmpuint (replacer.result, ==, cold.result);
  g_assert_cmpuint (outer.result, ==, cold.result);
  g_assert_cmpuint (outer.n_spans, >, 0);
  g_assert_cmpuint (outer.n_mapped_spans, ==, should_map ? outer.n_spans : 0);

  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_reach_far_invalidated_replacement)
{
  gchar * cache_dir;
  FarExclusiveRun run = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  g_assert_cmpuint (build_far_exclusive_image (cache_dir, FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);

  run.invalidate = TRUE;
  run_far_exclusive_workload (cache_dir, &run);
  assert_far_exclusive_run (&run, cache_dir);

  remove_cache_dir (cache_dir);
}

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

TESTCASE (cache_should_reach_far_withheld_replacement)
{
  gchar * cache_dir;
  FarExclusiveRun run = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  g_assert_cmpuint (build_far_exclusive_image (cache_dir, TRUE), ==, 0);

  run_far_exclusive_workload (cache_dir, &run);
  assert_far_exclusive_run (&run, cache_dir);

  remove_cache_dir (cache_dir);
}

#endif

TESTCASE (cache_should_reach_far_dead_block_diversion)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  gchar * cache_dir;
  guint expected_result;
  InvalidationTestState state = { 0, };
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint results[2];

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  build_image_with_diverted_leaf (cache_dir, &state);
  remove_cache_records (cache_dir);

  transformer = make_marking_transformer (&state);
  stalker = make_far_stalker (cache_dir);
  gum_stalker_follow_me (stalker, transformer, NULL);
  results[0] = cache_workload (iterations);
  results[1] = cache_workload (iterations);
  gum_stalker_unfollow_me (stalker);
  g_assert_cmpuint (_gum_stalker_get_entry_gate_visits (stalker), ==, 0);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (results[0], ==, expected_result);
  g_assert_cmpuint (results[1], ==, expected_result);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_split_image_into_spans)
{
  gchar * cache_dir, * single_span_cache_dir;
  GumMemoryRange input;
  guint32 expected_checksum;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  gchar * path;
  guint64 real_offset;
  CacheImageView view;
  guint i, j, n_span_blocks;
  GumModule * workload;
  GumTestStalkerObserver * observer;
  GArray * starts;
  guint n_spanned_links;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  single_span_cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==, expected_checksum);
  g_assert_cmpuint (run_workload_in_spans (single_span_cache_dir,
      TINY_CODE_RANGE_SIZE, CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      expected_checksum);
  g_object_unref (transformer);
  g_assert_cmpuint (n_transforms, >, 0);

  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  cache_image_view_open (&view, path);
  g_assert_cmpuint (view.n_spans, >, 1);
  g_assert_cmpuint (view.n_data_groups, >, 1);
  for (i = 0; i != view.n_spans; i++)
  {
    const CacheImageSpan * span = &view.spans[i];

    g_assert_cmpuint (span->code_size, <=, CACHE_IMAGE_SPAN_SIZE);

    n_span_blocks = 0;
    for (j = 0; j != view.n_blocks; j++)
    {
      guint32 offset = view.blocks[j].code_offset;

      if (offset >= span->code_offset &&
          offset < span->code_offset + span->code_size)
      {
        n_span_blocks++;
      }
    }
    g_assert_cmpuint (n_span_blocks, >, 0);
  }
  g_assert_cmpuint (view.n_link_stubs, >, 0);
  cache_image_view_close (&view);
  g_free (path);

  remove_cache_records (cache_dir);
  remove_cache_records (single_span_cache_dir);

  workload = gum_process_find_module_by_address (GUM_ADDRESS (
      gum_strip_code_pointer (
        GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()))));
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_range = gum_module_get_range (workload);

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, GUM_STALKER_OBSERVER (observer), &input),
      ==, expected_checksum);
  n_spanned_links = observer->n_links_within_range;

  observer->n_links_within_range = 0;
  g_assert_cmpuint (run_workload_in_spans (single_span_cache_dir,
      TINY_CODE_RANGE_SIZE, CACHE_BASE_PRESET, transformer,
      GUM_STALKER_OBSERVER (observer), &input), ==, expected_checksum);
  g_object_unref (transformer);

  for (i = 0; i != starts->len; i++)
  {
    GumAddress start = g_array_index (starts, GumAddress, i);

    g_assert_false (GUM_MEMORY_RANGE_INCLUDES (observer->backpatch_range,
        start));
  }
  g_assert_cmpuint (n_spanned_links, ==, observer->n_links_within_range);

  g_object_unref (observer);
  g_object_unref (workload);
  g_array_free (starts, TRUE);
  remove_cache_dir (single_span_cache_dir);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_extend_image_in_steps)
{
  gchar * cache_dir, * base_path, * path;
  GumMemoryRange input;
  guint64 real_offset;
  CacheImageView base, image;
  GumModule * workload;
  GumTestStalkerObserver * observer;
  GArray * starts;
  GumStalkerTransformer * transformer;
  guint i;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);
  resolve_workload_imports (&input);

  base_path = build_image_in_two_steps (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      &input);
  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);

  cache_image_view_open (&base, base_path);
  cache_image_view_open (&image, path);
  assert_image_extends_base (&image, &base);
  g_assert_cmpuint (image.n_spans, >, base.n_spans);
  cache_image_view_close (&image);
  cache_image_view_close (&base);
  assert_cache_images_are_wrapped (cache_dir);

  workload = gum_process_find_module_by_address (GUM_ADDRESS (
      gum_strip_code_pointer (
        GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()))));
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_range = gum_module_get_range (workload);

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);
  run_workload_presets_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      transformer, GUM_STALKER_OBSERVER (observer), &input);
  g_object_unref (transformer);

  for (i = 0; i != starts->len; i++)
  {
    GumAddress start = g_array_index (starts, GumAddress, i);

    g_assert_false (GUM_MEMORY_RANGE_INCLUDES (observer->backpatch_range,
        start));
  }

  g_array_free (starts, TRUE);
  g_object_unref (observer);
  g_object_unref (workload);
  g_free (path);
  g_free (base_path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_replace_changed_image_blocks)
{
  gchar * cache_dir, * path, * prefix, * head_path, * journal_path;
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  guint expected_result, i;
  InvalidationTestState state = { 0, };
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  CacheImageView view;
  guint old_index, n_old_blocks;
  guint64 old_checksum;
  CacheHeadSlot published;
  GStatBuf st;
  GumStalker * stalker;
  gchar * new_path;
  guint new_index, n_transforms_before;
  const CacheManifestEntry * entry;
  gboolean old_version_is_dead;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  transformer = make_marking_transformer (&state);

  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  g_assert_true (cache_image_view_find_block (&view, real_offset, &old_index));
  old_checksum =
      cache_image_view_find_manifest_entry (&view, real_offset)->checksum;
  n_old_blocks = view.n_blocks;
  cache_image_view_close (&view);

  prefix = get_cache_file_prefix (path);
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  read_cache_head (head_path, &published);
  journal_path = make_cache_file_path (prefix, 0, CACHE_RECORDS_SUFFIX);
  g_assert_false (g_file_test (journal_path, G_FILE_TEST_EXISTS));
  g_free (journal_path);
  set_cache_head (head_path, 0, NULL);

  journal_path = make_cache_file_path (prefix, published.generation,
      CACHE_RECORDS_SUFFIX);
  g_assert_cmpint (g_stat (path, &st), ==, 0);
  pad_cache_journal (journal_path, st.st_size, 0);
  g_free (journal_path);

  state.mark_leaf = TRUE;
  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));
  gum_stalker_follow_me (stalker, transformer, NULL);
  g_assert_cmpuint (cache_workload (iterations), ==, expected_result);
  gum_stalker_unfollow_me (stalker);
  set_cache_head (head_path, published.generation, published.image_id);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  new_path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  g_assert_cmpstr (new_path, !=, path);
  cache_image_view_open (&view, new_path);
  g_assert_cmpuint (view.n_blocks, >, n_old_blocks);
  g_assert_true (
      (view.blocks[old_index].flags & CACHE_IMAGE_BLOCK_DEAD) != 0);
  g_assert_cmpuint (cache_image_view_count_dead_blocks (&view), ==, 1);
  g_assert_cmpuint (cache_image_view_count_links_to (&view, old_index), >, 0);
  g_assert_true (cache_image_view_find_block (&view, real_offset, &new_index));
  g_assert_cmpuint (new_index, >=, n_old_blocks);
  g_assert_true ((view.blocks[new_index].flags & CACHE_IMAGE_BLOCK_DEAD) == 0);
  entry = cache_image_view_find_manifest_entry (&view, real_offset);
  g_assert_cmphex (entry->checksum, !=, old_checksum);
  old_version_is_dead = FALSE;
  for (i = 0; i != view.n_manifest_entries; i++)
  {
    if (view.manifest[i].key == real_offset &&
        view.manifest[i].checksum == old_checksum)
    {
      old_version_is_dead = TRUE;
    }
  }
  g_assert_true (old_version_is_dead);
  cache_image_view_close (&view);

  state.n_marked_runs = 0;
  n_transforms_before = state.n_transforms;
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (state.n_marked_runs, ==, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (state.n_transforms, ==, n_transforms_before);

  g_free (new_path);
  g_free (head_path);
  g_free (prefix);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_link_blocks_across_image_steps)
{
  gchar * stepped_dir, * whole_dir, * base_path, * stepped_path, * whole_path;
  GumMemoryRange input;
  guint64 real_offset;
  gchar * base_id, * stepped_id, * whole_id;
  CacheImageView base, stepped_view, whole_view;
  GumModule * workload;
  GumTestStalkerObserver * observer;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  guint n_stepped_links, n_whole_links;

  if (skip_if_cache_is_unavailable ())
    return;

  stepped_dir = make_cache_dir ();
  whole_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);
  resolve_workload_imports (&input);

  base_path = build_image_in_two_steps (stepped_dir, TINY_CODE_RANGE_SIZE,
      &input);
  build_image_in_one_step (whole_dir, TINY_CODE_RANGE_SIZE, &input);

  stepped_path = find_cache_image_with_code (stepped_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  whole_path = find_cache_image_with_code (whole_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);

  base_id = read_cache_image_id (base_path);
  stepped_id = read_cache_image_id (stepped_path);
  whole_id = read_cache_image_id (whole_path);
  g_assert_cmpstr (stepped_id, !=, base_id);
  g_assert_cmpstr (stepped_id, ==, whole_id);

  cache_image_view_open (&base, base_path);
  cache_image_view_open (&stepped_view, stepped_path);
  cache_image_view_open (&whole_view, whole_path);
  assert_image_extends_base (&stepped_view, &base);
  g_assert_cmpuint (stepped_view.n_spans, ==, 1);
  g_assert_cmpuint (whole_view.n_spans, ==, 1);
  g_assert_cmpuint (stepped_view.n_blocks, ==, whole_view.n_blocks);
  g_assert_cmpuint (stepped_view.n_late_links, >=,
      whole_view.n_late_links);
  g_assert_cmpuint (
      cache_image_view_count_unresolved_late_links (&stepped_view), ==,
      cache_image_view_count_unresolved_late_links (&whole_view));
  cache_image_view_close (&whole_view);
  cache_image_view_close (&stepped_view);
  cache_image_view_close (&base);

  remove_cache_records (stepped_dir);
  remove_cache_records (whole_dir);

  workload = gum_process_find_module_by_address (GUM_ADDRESS (
      gum_strip_code_pointer (
        GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()))));
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_range = gum_module_get_range (workload);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  n_stepped_links = run_workload_presets_in_spans (stepped_dir,
      TINY_CODE_RANGE_SIZE, transformer, GUM_STALKER_OBSERVER (observer),
      &input);
  n_whole_links = run_workload_presets_in_spans (whole_dir,
      TINY_CODE_RANGE_SIZE, transformer, GUM_STALKER_OBSERVER (observer),
      &input);
  g_object_unref (transformer);

  g_assert_cmpuint (n_stepped_links, ==, n_whole_links);

  g_object_unref (observer);
  g_object_unref (workload);
  g_free (whole_id);
  g_free (stepped_id);
  g_free (base_id);
  g_free (whole_path);
  g_free (stepped_path);
  g_free (base_path);
  remove_cache_dir (whole_dir);
  remove_cache_dir (stepped_dir);
}

TESTCASE (cache_should_not_rewrite_unchanged_image)
{
  gchar * cache_dir, * path;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  GStatBuf before, after;
  GHashTable * before_run, * after_run;
  GHashTableIter iter;
  gpointer name, generation;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  g_assert_cmpint (g_stat (path, &before), ==, 0);
  before_run = snapshot_cache_image_generations (cache_dir);

  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpint (g_stat (path, &after), ==, 0);
  after_run = snapshot_cache_image_generations (cache_dir);
  g_assert_cmpuint (after.st_ino, ==, before.st_ino);
  g_assert_cmpint (after.st_mtime, ==, before.st_mtime);

  g_hash_table_iter_init (&iter, before_run);
  while (g_hash_table_iter_next (&iter, &name, &generation))
    g_assert_true (g_hash_table_lookup (after_run, name) == generation);

  g_hash_table_unref (after_run);
  g_hash_table_unref (before_run);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_empty_journal_after_build)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;
  goffset journals_size;
  GHashTable * before_run, * after_run;
  GHashTableIter iter;
  gpointer name, generation;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);
  g_assert_cmpint (measure_cache_records (cache_dir), ==, 0);
  journals_size = measure_cache_files (cache_dir, CACHE_RECORDS_SUFFIX);
  before_run = snapshot_cache_image_generations (cache_dir);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);
  after_run = snapshot_cache_image_generations (cache_dir);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, ==, 0);
  g_assert_cmpint (measure_cache_records (cache_dir), ==, 0);
  g_assert_cmpint (measure_cache_files (cache_dir, CACHE_RECORDS_SUFFIX), ==,
      journals_size);
  g_assert_cmpuint (g_hash_table_size (after_run), ==,
      g_hash_table_size (before_run));
  g_hash_table_iter_init (&iter, before_run);
  while (g_hash_table_iter_next (&iter, &name, &generation))
    g_assert_true (g_hash_table_lookup (after_run, name) == generation);

  g_hash_table_unref (after_run);
  g_hash_table_unref (before_run);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_advance_generations)
{
  gchar * cache_dir;
  guint n_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  gchar * prefix;
  guint64 first;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()));
  first = read_cache_generation (prefix);
  g_assert_cmpuint (first, >, 0);
  assert_cache_generation_exists (prefix, first - 1, FALSE);
  assert_cache_generation_exists (prefix, first, TRUE);

  g_assert_cmpuint (run_growing_workload_in_spans (cache_dir,
      CACHE_IMAGE_SPAN_SIZE, CACHE_DELTA_PRESET, transformer, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  g_assert_cmpuint (read_cache_generation (prefix), ==, first + 1);
  assert_cache_generation_superseded (prefix, first, first, FALSE);
  assert_cache_generation_exists (prefix, first + 1, TRUE);

  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_EXTRA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_EXTRA_PRESET));
  g_assert_cmpuint (read_cache_generation (prefix), ==, first + 2);
  assert_cache_generation_exists (prefix, first, FALSE);
  assert_cache_generation_superseded (prefix, first + 1, first + 1,
      FALSE);
  assert_cache_generation_exists (prefix, first + 2, TRUE);

  g_object_unref (transformer);

  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_retry_failed_generation_removal)
{
  gchar * cache_dir;
  guint n_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  gchar * prefix, * head_path, * blocker_path;
  guint64 first;
  CacheHeadSlot slot;
  guint current_index;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()));
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  first = read_cache_generation (prefix);
  g_assert_cmpuint (first, >, 0);

  blocker_path = make_cache_file_path (prefix, first - 1, CACHE_IMAGE_SUFFIX);
  make_blocker_dir (blocker_path);
  current_index = read_cache_head (head_path, &slot);
  slot.seq++;
  slot.oldest_generation = first - 1;
  write_cache_head_slot (head_path, current_index ^ 1, &slot);

  g_assert_cmpuint (run_growing_workload_in_spans (cache_dir,
      CACHE_IMAGE_SPAN_SIZE, CACHE_DELTA_PRESET, transformer, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  read_cache_head (head_path, &slot);
  g_assert_cmpuint (slot.generation, ==, first + 1);
  g_assert_cmpuint (slot.oldest_generation, ==, first - 1);
  g_assert_true (g_file_test (blocker_path, G_FILE_TEST_IS_DIR));
  assert_cache_generation_superseded (prefix, first, first - 1, FALSE);
  assert_cache_generation_exists (prefix, first + 1, TRUE);

  remove_blocker_dir (blocker_path);
  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_EXTRA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_EXTRA_PRESET));
  read_cache_head (head_path, &slot);
  g_assert_cmpuint (slot.generation, ==, first + 2);
  g_assert_cmpuint (slot.oldest_generation, ==, first + 1);
  assert_cache_generation_exists (prefix, first - 1, FALSE);
  assert_cache_generation_exists (prefix, first, FALSE);
  assert_cache_generation_superseded (prefix, first + 1, first + 1,
      FALSE);
  assert_cache_generation_exists (prefix, first + 2, TRUE);

  g_object_unref (transformer);

  g_free (blocker_path);
  g_free (head_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_carry_blocks_across_generations)
{
  gchar * cache_dir;
  guint n_transforms, n_warm_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  gchar * prefix;
  guint64 opened;
  GumStalker * stalker;
  gchar * journal_path, * image_path;
  GHashTable * carried;
  CacheImageView view;
  GHashTableIter iter;
  gpointer key;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()));
  opened = read_cache_generation (prefix);

  stalker = make_span_stalker (cache_dir, CACHE_IMAGE_SPAN_SIZE);
  _gum_stalker_set_cache_journal_threshold (stalker, CACHE_KEEP_JOURNAL);
  gum_stalker_follow_me (stalker, transformer, NULL);
  g_assert_cmpuint (compress_with_preset (&input, CACHE_BASE_PRESET), !=, 0);
  gum_stalker_unfollow_me (stalker);

  run_cache_preset_helper (cache_dir, CACHE_DELTA_PRESET);
  g_assert_cmpuint (read_cache_generation (prefix), ==, opened + 1);
  assert_cache_generation_superseded (prefix, opened, opened, TRUE);

  gum_stalker_follow_me (stalker, transformer, NULL);
  g_assert_cmpuint (compress_with_preset (&input, CACHE_EXTRA_PRESET), !=, 0);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  g_assert_cmpuint (read_cache_generation (prefix), ==, opened + 1);
  journal_path = make_cache_file_path (prefix, opened + 1,
      CACHE_RECORDS_SUFFIX);
  carried = collect_cache_appended_keys (journal_path);
  g_assert_cmpuint (g_hash_table_size (carried), >, 0);
  image_path = make_cache_file_path (prefix, opened + 1, CACHE_IMAGE_SUFFIX);
  cache_image_view_open (&view, image_path);
  g_hash_table_iter_init (&iter, carried);
  while (g_hash_table_iter_next (&iter, &key, NULL))
  {
    guint index;

    g_assert_false (cache_image_view_find_block (&view,
        GPOINTER_TO_SIZE (key), &index));
  }
  cache_image_view_close (&view);
  g_assert_cmpuint (count_duplicate_cache_records (cache_dir), ==, 0);

  n_warm_transforms = 0;
  g_object_unref (transformer);
  transformer = make_counting_transformer (&n_warm_transforms, TRUE);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_DELTA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_EXTRA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_EXTRA_PRESET));
  g_object_unref (transformer);

  g_assert_cmpuint (n_warm_transforms, <=, n_transforms / 10);

  g_hash_table_unref (carried);
  g_free (image_path);
  g_free (journal_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_overwrite_orphaned_generation)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumMemoryRange input;
  guint32 expected_checksum;
  GumStalkerTransformer * transformer;
  gchar * prefix;
  guint64 published;
  gchar * orphan_image_path, * orphan_journal_path;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  prefix = find_cache_prefix (cache_dir, cache_workload_leaf);
  published = read_cache_generation (prefix);

  orphan_image_path = make_cache_file_path (prefix, published + 1,
      CACHE_IMAGE_SUFFIX);
  orphan_journal_path = make_cache_file_path (prefix, published + 1,
      CACHE_RECORDS_SUFFIX);
  test_util_set_file_contents (orphan_image_path, "orphan", -1);
  test_util_set_file_contents (orphan_journal_path, "orphan", -1);

  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);

  g_free (orphan_journal_path);
  g_free (orphan_image_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_fall_back_to_older_head_slot)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  guint n_transforms_growing, n_transforms_third;
  GumMemoryRange input;
  guint32 expected_checksum;
  GumStalkerTransformer * transformer;
  gchar * prefix, * head_path, * orphan_image_path, * orphan_journal_path;
  CacheHeadSlot slot, torn;
  guint current_index;
  guint64 published;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  prefix = find_cache_prefix (cache_dir, cache_workload_leaf);
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  current_index = read_cache_head (head_path, &slot);
  published = slot.generation;
  g_assert_cmpuint (published, >, 0);

  orphan_image_path = make_cache_file_path (prefix, published + 1,
      CACHE_IMAGE_SUFFIX);
  orphan_journal_path = make_cache_file_path (prefix, published + 1,
      CACHE_RECORDS_SUFFIX);
  test_util_set_file_contents (orphan_image_path, "orphan", -1);
  test_util_set_file_contents (orphan_journal_path, "orphan", -1);
  torn = slot;
  torn.seq++;
  torn.generation = published + 1;
  torn.oldest_generation = published + 1;
  write_cache_head_slot (head_path, current_index ^ 1, &torn);
  damage_cache_head_slot (head_path, current_index ^ 1);
  g_assert_cmpuint (read_cache_head (head_path, &slot), ==, current_index);
  g_assert_cmpuint (slot.generation, ==, published);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published);

  n_transforms_growing = 0;
  transformer = make_counting_transformer (&n_transforms_growing, TRUE);
  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);
  assert_cache_generation_superseded (prefix, published, published,
      FALSE);
  assert_cache_generation_exists (prefix, published + 1, TRUE);

  n_transforms_third = 0;
  transformer = make_counting_transformer (&n_transforms_third, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);
  g_assert_cmpuint (n_transforms_growing, >, 0);
  g_assert_cmpuint (n_transforms_third, <=, n_transforms_growing / 10);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);

  g_free (orphan_journal_path);
  g_free (orphan_image_path);
  g_free (head_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_ignore_torn_journal_tail)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumMemoryRange input;
  guint32 expected_checksum;
  GumStalkerTransformer * transformer;
  gchar * prefix, * journal_path;
  goffset torn_size;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  prefix = find_cache_prefix (cache_dir, cache_workload_leaf);
  journal_path = make_cache_file_path (prefix, read_cache_generation (prefix),
      CACHE_RECORDS_SUFFIX);
  torn_size = tear_cache_journal (journal_path);

  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);
  g_assert_cmpuint (count_journal_records_after (journal_path, torn_size), >,
      0);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);

  g_free (journal_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_ignore_index_with_oversized_count)
{
  gchar * cache_dir;
  guint expected_result;
  GumStalkerTransformer * transformer;
  guint n_transforms;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);

  append_cache_index (cache_dir,
      (G_MAXUINT32 / sizeof (CacheIndexEntry)) + 1);

  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms, >, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_tell_apart_keys_sharing_low_half)
{
  const guint64 first_key = G_GUINT64_CONSTANT (0x0000000112345678);
  const guint64 second_key = G_GUINT64_CONSTANT (0x0000000212345678);
  gchar * cache_dir;
  GumStalkerCache * cache;
  GumStalkerCacheRecipe * recipe;
  const GumStalkerCacheUnit * unit;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache = open_record_cache (cache_dir, &recipe, &unit);
  _gum_stalker_cache_store (cache, recipe, unit, first_key, "first", 5);
  assert_cache_record_absent (cache, recipe, unit, second_key);
  _gum_stalker_cache_store (cache, recipe, unit, second_key, "second", 6);
  assert_cache_record_equals (cache, recipe, unit, first_key, "first");
  assert_cache_record_equals (cache, recipe, unit, second_key, "second");
  _gum_stalker_cache_flush (cache);
  _gum_stalker_cache_unref (cache);

  cache = open_record_cache (cache_dir, &recipe, &unit);
  assert_cache_record_equals (cache, recipe, unit, first_key, "first");
  assert_cache_record_equals (cache, recipe, unit, second_key, "second");
  _gum_stalker_cache_unref (cache);

  remove_cache_dir (cache_dir);
}

static GumStalkerCache *
open_record_cache (const gchar * cache_dir,
                   GumStalkerCacheRecipe ** recipe,
                   const GumStalkerCacheUnit ** unit)
{
  const gchar recipe_data[] = "record-keys";
  GumStalkerCache * cache;
  GError * error = NULL;

  cache = _gum_stalker_cache_new (cache_dir, &error);
  g_assert_no_error (error);
  _gum_stalker_cache_set_journal_threshold (cache, CACHE_KEEP_JOURNAL);

  *recipe = _gum_stalker_cache_obtain_recipe (cache, recipe_data,
      sizeof (recipe_data), NULL);
  *unit = _gum_stalker_cache_get_own_unit (cache);

  return cache;
}

static void
assert_cache_record_absent (GumStalkerCache * cache,
                            GumStalkerCacheRecipe * recipe,
                            const GumStalkerCacheUnit * unit,
                            guint64 key)
{
  GumStalkerCacheRecord record;

  g_assert_false (_gum_stalker_cache_lookup (cache, recipe, unit, key,
      &record));
}

static void
assert_cache_record_equals (GumStalkerCache * cache,
                            GumStalkerCacheRecipe * recipe,
                            const GumStalkerCacheUnit * unit,
                            guint64 key,
                            const gchar * expected)
{
  GumStalkerCacheRecord record;

  g_assert_true (_gum_stalker_cache_lookup (cache, recipe, unit, key,
      &record));
  g_assert_cmpuint (record.size, ==, strlen (expected));
  g_assert_cmpint (memcmp (record.data, expected, record.size), ==, 0);
  _gum_stalker_cache_record_release (&record);
}

TESTCASE (cache_should_rebuild_when_head_image_is_unusable)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_unusable_head_image (remove_current_cache_image);
  test_unusable_head_image (mismatch_current_cache_image_id);
}

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

TESTCASE (cache_should_keep_residue_across_builds)
{
  gchar * cache_dir;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  gchar * prefix, * journal_path;
  const guint64 rejected_key = 1;
  guint64 generation;
  GHashTable * first_residue, * second_residue;
  GHashTableIter iter;
  gpointer key;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, NULL, TRUE), ==, 0);
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (exclusive_workload));
  generation = read_cache_generation (prefix);
  journal_path = make_cache_file_path (prefix, generation,
      CACHE_RECORDS_SUFFIX);
  append_cache_record (journal_path, rejected_key, "rejected",
      sizeof ("rejected"));
  g_free (journal_path);

  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, NULL, FALSE), ==, EXCLUSIVE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (read_cache_generation (prefix), ==, generation + 1);
  journal_path = make_cache_file_path (prefix, generation + 1,
      CACHE_RECORDS_SUFFIX);
  first_residue = collect_cache_residue_keys (journal_path);
  g_free (journal_path);
  g_assert_true (g_hash_table_contains (first_residue,
      GSIZE_TO_POINTER (rejected_key)));
  g_assert_cmpuint (g_hash_table_size (first_residue), >, 1);

  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (read_cache_generation (prefix), ==, generation + 2);
  journal_path = make_cache_file_path (prefix, generation + 2,
      CACHE_RECORDS_SUFFIX);
  second_residue = collect_cache_residue_keys (journal_path);
  g_free (journal_path);
  g_hash_table_iter_init (&iter, first_residue);
  while (g_hash_table_iter_next (&iter, &key, NULL))
    g_assert_true (g_hash_table_contains (second_residue, key));

  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, NULL, FALSE), ==, EXCLUSIVE_WORKLOAD_ITERATIONS);
  g_object_unref (transformer);

  g_hash_table_unref (second_residue);
  g_hash_table_unref (first_residue);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

#endif

#ifdef HAVE_DARWIN

TESTCASE (cache_should_sign_image_for_the_kernel)
{
  gchar * cache_dir, * path, * damaged_path;
  guint64 real_offset;
  LateLinkRun cold = { 0, };
  guint8 * file;
  gsize size;
  CacheImageSignature signature;
  const GumCsSuperBlob * sb;
  const GumCsDirectory * cd;
  const guint8 * hashes;
  guint32 code_limit, page_size, n_pages, i;
  guint8 digest[CC_SHA256_DIGEST_LENGTH];

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  run_late_link_workload (cache_dir, &cold);
  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);

  g_assert_true (g_file_get_contents (path, (gchar **) &file, &size, NULL));
  read_cache_image_signature (file, size, &signature);
  g_assert_cmpuint (signature.offset + signature.size, ==, size);
  g_assert_cmpuint (signature.linkedit_end, ==, size);

  sb = (const GumCsSuperBlob *) (file + signature.offset);
  g_assert_cmphex (GUINT32_FROM_BE (sb->magic), ==,
      GUM_CS_MAGIC_EMBEDDED_SIGNATURE);
  g_assert_cmpuint (GUINT32_FROM_BE (sb->length), ==, signature.size);
  g_assert_cmpuint (GUINT32_FROM_BE (sb->count), ==, 1);
  g_assert_cmpuint (GUINT32_FROM_BE (sb->index[0].type), ==,
      GUM_CS_SLOT_CODE_DIRECTORY);

  cd = (const GumCsDirectory *) ((const guint8 *) sb +
      GUINT32_FROM_BE (sb->index[0].offset));
  g_assert_cmphex (GUINT32_FROM_BE (cd->magic), ==,
      GUM_CS_MAGIC_CODE_DIRECTORY);
  g_assert_cmphex (GUINT32_FROM_BE (cd->version), ==,
      GUM_CS_CD_VERSION_EXECSEG);
  g_assert_cmphex (GUINT32_FROM_BE (cd->flags), ==, GUM_CS_ADHOC);
  g_assert_cmpuint (cd->hash_type, ==, GUM_CS_HASH_SHA256);
  g_assert_cmpuint (cd->hash_size, ==, CC_SHA256_DIGEST_LENGTH);

  code_limit = GUINT32_FROM_BE (cd->code_limit);
  page_size = 1 << cd->page_size;
  n_pages = (code_limit + page_size - 1) / page_size;
  g_assert_cmpuint (code_limit, ==, signature.offset);
  g_assert_cmpuint (GUINT32_FROM_BE (cd->num_code_slots), ==, n_pages);

  hashes = (const guint8 *) cd + GUINT32_FROM_BE (cd->hash_offset);
  for (i = 0; i != n_pages; i++)
  {
    CC_SHA256 (file + (i * page_size),
        MIN (page_size, code_limit - (i * page_size)), digest);
    g_assert_cmpint (memcmp (digest, hashes + (i * sizeof (digest)),
        sizeof (digest)), ==, 0);
  }

  g_assert_cmpuint (attach_cache_image_signature (path, &signature), >=,
      signature.text_end);

  file[signature.code_offset] ^= 0xff;
  CC_SHA256 (file + (signature.code_offset & ~(guint64) (page_size - 1)),
      page_size, digest);
  g_assert_cmpint (memcmp (digest,
      hashes + ((signature.code_offset / page_size) * sizeof (digest)),
      sizeof (digest)), !=, 0);
  damaged_path = g_build_filename (cache_dir, "damaged", NULL);
  test_util_set_file_contents (damaged_path, (const gchar *) file, size);
  g_assert_cmpuint (attach_cache_image_signature (damaged_path, &signature),
      >=, signature.text_end);
  g_assert_cmpint (g_unlink (damaged_path), ==, 0);

  g_free (damaged_path);
  g_free (file);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_copy_image_with_damaged_signature)
{
  gchar * cache_dir, * intact_dir, * path;
  guint64 real_offset;
  LateLinkRun cold = { 0, }, warm = { 0, }, intact_cold = { 0, },
      intact_warm = { 0, };
  gchar * file;
  gsize size;
  CacheImageSignature signature;
  gint fd;
  const guint32 damage = 0;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  g_assert_true (g_file_get_contents (path, &file, &size, NULL));
  read_cache_image_signature ((const guint8 *) file, size, &signature);
  g_free (file);

  fd = open (path, O_WRONLY);
  g_assert_cmpint (fd, !=, -1);
  g_assert_cmpint (pwrite (fd, &damage, sizeof (damage), signature.offset), ==,
      sizeof (damage));
  close (fd);

  run_late_link_workload (cache_dir, &warm);

  intact_dir = make_cache_dir ();
  run_late_link_workload (intact_dir, &intact_cold);
  remove_cache_records (intact_dir);
  run_late_link_workload (intact_dir, &intact_warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_spans, >, 0);
  g_assert_cmpuint (warm.n_mapped_spans, ==, 0);
  g_assert_cmpuint (intact_warm.result, ==, cold.result);
  g_assert_cmpuint (intact_warm.n_mapped_spans, ==,
      cache_spans_should_map (intact_dir) ? intact_warm.n_spans : 0);

  remove_cache_dir (intact_dir);
  g_free (path);
  remove_cache_dir (cache_dir);
}

#endif

#ifdef HAVE_DARWIN
TESTCASE (cache_should_write_image_as_mach_o_bundle)
#else
TESTCASE (cache_should_write_image_as_elf_shared_object)
#endif
{
  gchar * cache_dir, * twin_dir;
  GumMemoryRange input;
  gboolean sealed;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint32 checksum;
  GHashTable * first, * twin, * grown;
  guint n_identical, n_changed;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);
  resolve_workload_imports (&input);

  sealed = FALSE;
  transformer = make_sealable_transformer (&sealed);

  stalker = make_span_stalker (cache_dir, CACHE_IMAGE_SPAN_SIZE);
  _gum_stalker_set_cache_journal_threshold (stalker, CACHE_KEEP_JOURNAL);
  gum_stalker_follow_me (stalker, transformer, NULL);
  checksum = compress_with_preset (&input, CACHE_BASE_PRESET);
  gum_stalker_unfollow_me (stalker);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_assert_cmpuint (checksum, ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  twin_dir = copy_cache_dir (cache_dir);
  reverse_cache_journals (twin_dir);

  sealed = TRUE;

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==, checksum);
  assert_cache_images_are_wrapped (cache_dir);
  first = snapshot_cache_images (cache_dir);

  g_assert_cmpuint (run_workload_in_spans (twin_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==, checksum);
  twin = snapshot_cache_images (twin_dir);

  sealed = FALSE;

  g_assert_cmpuint (run_growing_workload_in_spans (twin_dir,
      CACHE_IMAGE_SPAN_SIZE, CACHE_DELTA_PRESET, transformer, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  assert_cache_images_are_wrapped (twin_dir);
  grown = snapshot_cache_images (twin_dir);

  g_object_unref (transformer);

  compare_cache_image_snapshots (first, twin, &n_identical, &n_changed);
  g_assert_cmpuint (n_identical, >, 0);
  g_assert_cmpuint (n_changed, ==, 0);

  compare_cache_image_snapshots (twin, grown, &n_identical, &n_changed);
  g_assert_cmpuint (n_changed, >, 0);

  g_hash_table_unref (grown);
  g_hash_table_unref (twin);
  g_hash_table_unref (first);
  remove_cache_dir (twin_dir);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_restore_image_blocks_in_one_call)
{
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  gchar * cache_dir;
  CacheTestState first, second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, acceptance,
      G_N_ELEMENTS (acceptance), &second);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (second.result, ==, first.result);
  g_assert_cmpuint (second.n_restore_calls, ==, 1);
  g_assert_cmpuint (second.n_requested_restore_calls, ==, 1);
  g_assert_cmpuint (second.n_misplaced_requested_blocks, ==, 0);
  g_assert_true (second.first_requested_block == first.first_transformed_block);
  g_assert_cmpuint (second.n_restores, >, 2);
  g_assert_cmpuint (second.n_malformed_restores, ==, 0);
  g_assert_cmpuint (second.n_rejected_restores, ==, 1);
  g_assert_cmpuint (second.n_rejected_transforms, ==, 0);
  g_assert_cmpuint (second.n_uncacheable_transforms, ==, 1);
  g_assert_cmpuint (second.n_transforms, ==, 1);
  g_assert_cmpuint (second.cached_block_loads, >, 0);
  g_assert_cmpuint (second.insn_count, ==, first.insn_count);
  g_assert_cmpuint (second.callout_count, ==, first.callout_count);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_restore_blocks_from_image)
{
  gchar * cache_dir;
  CacheTestState first, second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  cache_test_state_init (&second);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &second);

  assert_itrace_cold_run (&first);
  assert_itrace_warm_run (&second);
  g_assert_cmpuint (second.n_restore_calls, ==, 1);
  g_assert_cmpuint (second.n_rejected_restores, ==, 1);
  g_assert_cmpuint (second.insn_count, ==, first.insn_count);
  g_assert_cmpuint (second.callout_count, ==, first.callout_count);
  g_assert_cmphex (second.last_insn_address, ==, first.last_insn_address);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_serve_image_block_once_accepted)
{
  static const GumStalkerRestoreResult verdicts[] = {
    GUM_STALKER_RESTORE_DEFERRED,
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  CacheTestState state;

  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_image_deferral (verdicts, G_N_ELEMENTS (verdicts), &state);

  g_assert_cmpuint (state.n_rejected_restores, ==, 2);
  g_assert_cmpuint (state.n_restore_calls, ==, 2);
  g_assert_cmpuint (state.n_single_block_restore_calls, ==, 1);
  g_assert_cmpuint (state.n_rejected_transforms, ==, 0);
  g_assert_cmpuint (state.n_transforms, ==, 1);
}

TESTCASE (cache_should_transform_deferred_image_block_once_rejected)
{
  static const GumStalkerRestoreResult verdicts[] = {
    GUM_STALKER_RESTORE_DEFERRED,
    GUM_STALKER_RESTORE_REJECTED,
  };
  CacheTestState state;

  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_image_deferral (verdicts, G_N_ELEMENTS (verdicts), &state);

  g_assert_cmpuint (state.n_rejected_restores, ==, 2);
  g_assert_cmpuint (state.n_restore_calls, ==, 2);
  g_assert_cmpuint (state.n_rejected_transforms, ==, 1);
  g_assert_cmpuint (state.n_transforms, ==, 2);
}

TESTCASE (cache_should_keep_asking_about_deferred_image_block)
{
  static const GumStalkerRestoreResult verdicts[] = {
    GUM_STALKER_RESTORE_DEFERRED,
    GUM_STALKER_RESTORE_DEFERRED,
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  CacheTestState state;

  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_image_deferral (verdicts, G_N_ELEMENTS (verdicts), &state);

  g_assert_cmpuint (state.n_rejected_restores, ==, 3);
  g_assert_cmpuint (state.n_restore_calls, ==, 3);
  g_assert_cmpuint (state.n_single_block_restore_calls, ==, 2);
  g_assert_cmpuint (state.n_rejected_transforms, ==, 1);
  g_assert_cmpuint (state.n_transforms, ==, 2);
}

TESTCASE (cache_should_keep_deferred_image_block_for_later_run)
{
  static const GumStalkerRestoreResult deferral[] = {
    GUM_STALKER_RESTORE_DEFERRED,
  };
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  gchar * cache_dir;
  CacheTestState first, deferring, accepting;
  GHashTable * before_deferral, * after_deferral;
  GHashTableIter iter;
  gpointer name, generation;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  before_deferral = snapshot_cache_image_generations (cache_dir);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, deferral,
      G_N_ELEMENTS (deferral), &deferring);
  after_deferral = snapshot_cache_image_generations (cache_dir);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, acceptance,
      G_N_ELEMENTS (acceptance), &accepting);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (deferring.n_rejected_restores, ==,
      CACHE_WORKLOAD_ITERATIONS + 1);
  g_assert_cmpuint (deferring.n_rejected_transforms, ==, 1);
  g_assert_cmpuint (deferring.insn_count, ==, first.insn_count);

  g_hash_table_iter_init (&iter, before_deferral);
  while (g_hash_table_iter_next (&iter, &name, &generation))
    g_assert_true (g_hash_table_lookup (after_deferral, name) == generation);

  g_assert_cmpuint (accepting.result, ==, first.result);
  g_assert_cmpuint (accepting.n_restore_calls, ==, 1);
  g_assert_cmpuint (accepting.n_rejected_restores, ==, 1);
  g_assert_cmpuint (accepting.n_rejected_transforms, ==, 0);
  g_assert_cmpuint (accepting.n_transforms, ==, 1);
  g_assert_cmpuint (accepting.insn_count, ==, first.insn_count);
  g_assert_cmpuint (accepting.callout_count, ==, first.callout_count);

  g_hash_table_unref (after_deferral);
  g_hash_table_unref (before_deferral);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_deferred_journal_block_for_later_run)
{
  static const GumStalkerRestoreResult deferral[] = {
    GUM_STALKER_RESTORE_DEFERRED,
  };
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  gchar * cache_dir;
  CacheTestState first, deferring, accepting;
  goffset journals_size;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT, &first);
  journals_size = measure_cache_files (cache_dir, CACHE_RECORDS_SUFFIX);
  run_judged_itrace_workload (cache_dir, CACHE_KEEP_JOURNAL, deferral,
      G_N_ELEMENTS (deferral), &deferring);
  g_assert_cmpint (measure_cache_files (cache_dir, CACHE_RECORDS_SUFFIX), ==,
      journals_size);
  run_judged_itrace_workload (cache_dir, CACHE_KEEP_JOURNAL, acceptance,
      G_N_ELEMENTS (acceptance), &accepting);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (deferring.result, ==, first.result);
  g_assert_cmpuint (deferring.n_restore_calls, ==, deferring.n_restores);
  g_assert_cmpuint (deferring.n_single_block_restore_calls, ==,
      deferring.n_restore_calls);
  g_assert_cmpuint (deferring.n_requested_restore_calls, ==,
      deferring.n_restore_calls);
  g_assert_cmpuint (deferring.n_misplaced_requested_blocks, ==, 0);
  g_assert_cmpuint (deferring.n_rejected_restores, ==, 1);
  g_assert_cmpuint (deferring.n_rejected_transforms, ==, 1);
  g_assert_cmpuint (deferring.n_transforms, ==, 2);
  g_assert_cmpuint (deferring.insn_count, ==, first.insn_count);

  g_assert_cmpuint (accepting.result, ==, first.result);
  g_assert_cmpuint (accepting.n_rejected_restores, ==, 1);
  g_assert_cmpuint (accepting.n_rejected_transforms, ==, 0);
  g_assert_cmpuint (accepting.n_transforms, ==, 1);
  g_assert_cmpuint (accepting.cached_block_loads, ==,
      deferring.cached_block_loads + 1);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_transform_rejected_requested_block)
{
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  gchar * cache_dir;
  CacheTestState first, accepting, rejecting;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, acceptance,
      G_N_ELEMENTS (acceptance), &accepting);
  run_itrace_workload_rejecting_request (cache_dir, &rejecting);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (rejecting.result, ==, first.result);
  g_assert_cmpuint (rejecting.n_restore_calls, ==, 1);
  g_assert_cmpuint (rejecting.n_requested_restore_calls, ==, 1);
  g_assert_cmpuint (rejecting.n_misplaced_requested_blocks, ==, 0);
  g_assert_true (rejecting.first_requested_block ==
      first.first_transformed_block);
  g_assert_cmpuint (rejecting.n_first_requested_transforms, ==, 1);
  g_assert_cmpuint (rejecting.n_transforms, ==, accepting.n_transforms + 1);
  g_assert_cmpuint (rejecting.cached_block_loads, >, 0);
  g_assert_cmpuint (rejecting.insn_count, ==, first.insn_count);
  g_assert_cmpuint (rejecting.callout_count, ==, first.callout_count);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_name_prefetched_block_on_restore)
{
  gchar * cache_dir;
  CacheTestState first, prefetching;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT, &first);
  run_prefetching_itrace_workload (cache_dir, &prefetching);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (prefetching.result, ==, first.result);
  g_assert_cmpuint (prefetching.n_prefetch_restore_calls, ==, 1);
  g_assert_true (prefetching.block_requested_by_prefetch ==
      cache_code_start (prefetching.rejected_block));
  g_assert_cmpuint (prefetching.n_requested_restore_calls, ==,
      prefetching.n_restore_calls);
  g_assert_cmpuint (prefetching.n_misplaced_requested_blocks, ==, 0);
  g_assert_cmpuint (prefetching.n_rejected_transforms, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_recompile_invalidated_image_blocks)
{
  gchar * cache_dir;
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  guint expected_result, first_result, second_result;
  InvalidationTestState state = { 0, };
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * observer;
  GumStalker * stalker;
  guint n_transforms_before;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  transformer = make_marking_transformer (&state);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  remove_cache_records (cache_dir);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_target =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (cache_workload_leaf));

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, GUM_STALKER_OBSERVER (observer));
  first_result = cache_workload (iterations);
  n_transforms_before = state.n_transforms;
  state.mark_leaf = TRUE;
  gum_stalker_invalidate (stalker, cache_workload_leaf);
  second_result = cache_workload (iterations);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (first_result, ==, expected_result);
  g_assert_cmpuint (second_result, ==, expected_result);
  g_assert_cmpuint (state.n_transforms, >, n_transforms_before);
  g_assert_cmpuint (state.n_marked_runs, ==, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (observer->n_backpatches_to_target, ==, 0);

  g_object_unref (observer);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_change_events_when_serving_from_image)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_events (GUM_CALL | GUM_RET, run_cache_workload_keeping_images,
      run_cache_workload_from_image);
  test_cache_events (GUM_BLOCK, run_cache_workload_keeping_images,
      run_cache_workload_from_image);
  test_cache_events (GUM_COMPILE, run_cache_workload_keeping_images,
      run_cache_workload_from_image);
  test_cache_events (GUM_COMPILE, run_cache_workload_keeping_images,
      run_cache_workload_from_image_beside_peer);
}

TESTCASE (cache_should_link_blocks_in_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * observer;
  guint64 n_compiled, n_linked;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  g_assert_cmpuint (run_observed_cache_workload (cache_dir,
      CACHE_BUILD_IMAGES, transformer, GUM_STALKER_OBSERVER (observer),
      &observer->n_static_branches, &n_compiled), ==, expected_result);
  remove_cache_records (cache_dir);

  n_transforms = 0;
  g_assert_cmpuint (run_observed_cache_workload (cache_dir,
      CACHE_BUILD_IMAGES, transformer, GUM_STALKER_OBSERVER (observer),
      &observer->n_static_branches, &n_linked), ==, expected_result);

  g_assert_cmpuint (n_compiled, >, 0);
  g_assert_cmpuint (n_linked, ==, 0);
  g_assert_cmpuint (n_transforms, ==, 0);

  g_object_unref (observer);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_returns_off_slow_path_in_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms, result;
  guint64 n_slow_returns;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = return_site_workload (RETURN_SITE_ITERATIONS);

  n_transforms = 0;
  run_cached_return_site_workload (cache_dir, CACHE_BUILD_IMAGES,
      &n_transforms, &result);
  g_assert_cmpuint (result, ==, expected_result);
  remove_cache_records (cache_dir);

  n_transforms = 0;
  n_slow_returns = run_cached_return_site_workload (cache_dir,
      CACHE_BUILD_IMAGES, &n_transforms, &result);
  g_assert_cmpuint (result, ==, expected_result);

  g_assert_cmpuint (n_transforms, ==, 0);
  g_assert_cmpuint (n_slow_returns, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_indirect_branches_off_slow_path_in_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms, result;
  guint64 n_slow_paths, n_call_regs, n_jmp_regs;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = indirect_branch_workload (INDIRECT_SITE_ITERATIONS);

  n_transforms = 0;
  run_cached_indirect_branch_workload (cache_dir, CACHE_BUILD_IMAGES,
      &n_transforms, &result, &n_call_regs, &n_jmp_regs);
  g_assert_cmpuint (n_call_regs, >, 0);
#if COMPILER_EMITS_INDIRECT_SIBLING_CALLS
  g_assert_cmpuint (n_jmp_regs, >, 0);
#else
  g_assert_cmpuint (n_jmp_regs, ==, 0);
#endif
  g_assert_cmpuint (result, ==, expected_result);
  remove_cache_records (cache_dir);

  n_transforms = 0;
  n_slow_paths = run_cached_indirect_branch_workload (cache_dir,
      CACHE_BUILD_IMAGES, &n_transforms, &result, &n_call_regs, &n_jmp_regs);
  g_assert_cmpuint (result, ==, expected_result);

  g_assert_cmpuint (n_transforms, ==, 0);
  g_assert_cmpuint (n_slow_paths, ==, 0);

  remove_cache_dir (cache_dir);
}

#if defined (HAVE_ARM) && defined (HAVE_LINUX)

TESTCASE (cache_should_keep_kuser_helpers_off_slow_path_in_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms, result;
  guint64 n_slow_paths;

  if (skip_if_cache_is_unavailable () ||
      skip_if_kuser_get_tls_is_unavailable ())
  {
    return;
  }

  cache_dir = make_cache_dir ();
  expected_result = kuser_helper_workload (KUSER_HELPER_ITERATIONS);

  n_transforms = 0;
  run_cached_kuser_helper_workload (cache_dir, &n_transforms, &result);
  g_assert_cmpuint (result, ==, expected_result);
  remove_cache_records (cache_dir);

  n_transforms = 0;
  n_slow_paths = run_cached_kuser_helper_workload (cache_dir, &n_transforms,
      &result);
  g_assert_cmpuint (result, ==, expected_result);

  g_assert_cmpuint (n_transforms, ==, 0);
  g_assert_cmpuint (n_slow_paths, ==, 0);

  remove_cache_dir (cache_dir);
}

static guint64
run_cached_kuser_helper_workload (const gchar * cache_dir,
                                  guint * n_transforms,
                                  guint * result)
{
  guint64 n_slow_paths;
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  GumStalker * stalker;

  transformer = make_counting_transformer (n_transforms, TRUE);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  stalker = make_cache_stalker (cache_dir, CACHE_BUILD_IMAGES);
  gum_stalker_set_trust_threshold (stalker, 0);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  n_slow_paths = count_slow_paths (kuser_helper_workload,
      KUSER_HELPER_ITERATIONS, &test_observer->total, result);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (test_observer);
  g_object_unref (transformer);

  return n_slow_paths;
}

static gboolean
skip_if_kuser_get_tls_is_unavailable (void)
{
  const GumAddress kuser_helper_version = 0xffff0ffc;

  if (gum_memory_is_readable (GSIZE_TO_POINTER (kuser_helper_version),
        sizeof (guint32)) &&
      *((guint32 *) GSIZE_TO_POINTER (kuser_helper_version)) >= 1)
  {
    return FALSE;
  }

  g_test_skip ("Kernel does not provide __kuser_get_tls");

  return TRUE;
}

#endif

TESTCASE (cache_should_widen_branch_target_table_of_shared_store)
{
  guint n_transforms;
  GumStalkerTransformer * private_transformer, * shared_transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  n_transforms = 0;
  private_transformer = make_counting_transformer (&n_transforms, FALSE);
  shared_transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (query_branch_target_index_bits (fixture->stalker,
      private_transformer), ==, GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS);
  g_assert_cmpuint (query_branch_target_index_bits (fixture->stalker,
      shared_transformer), ==, GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS);

  g_object_unref (shared_transformer);
  g_object_unref (private_transformer);
}

static guint
query_branch_target_index_bits (GumStalker * stalker,
                                GumStalkerTransformer * transformer)
{
  guint index_bits;

  gum_stalker_follow_me (stalker, transformer, NULL);
  index_bits = _gum_stalker_get_current_branch_target_index_bits ();
  gum_stalker_unfollow_me (stalker);

  return index_bits;
}

TESTCASE (cache_should_summon_thread_spinning_in_linked_code)
{
  gchar * cache_dir;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  SpinLoop loop;
  gint64 deadline;
  guint n_image_blocks, n_summoned;

  if (skip_if_cache_is_unavailable () ||
      skip_if_threads_cannot_be_modified ())
    return;

  cache_dir = make_cache_dir ();
  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  spin_loop_start (&loop, cache_dir, transformer);
  spin_loop_stop (&loop);
  g_assert_true (loop.followed);
  remove_cache_records (cache_dir);

  n_transforms = 0;
  spin_loop_start (&loop, cache_dir, transformer);
  g_assert_cmpuint (n_transforms, ==, 0);

  gum_stalker_unfollow (loop.stalker, loop.thread_id);
  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  do
  {
    n_summoned = _gum_stalker_count_summoned_image_blocks (loop.stalker,
        loop.thread_id, &n_image_blocks);
  }
  while (n_summoned != n_image_blocks && g_get_monotonic_time () < deadline);
  g_assert_cmpuint (n_image_blocks, >, 0);
  g_assert_cmpuint (n_summoned, ==, n_image_blocks);

  while (gum_stalker_garbage_collect (loop.stalker) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_false (gum_stalker_garbage_collect (loop.stalker));
  spin_loop_await_progress (&loop);

  spin_loop_stop (&loop);
  g_assert_false (loop.followed);

  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_refollow_thread_waiting_in_syscall)
{
  if (skip_if_cache_is_unavailable () ||
      skip_if_threads_cannot_be_modified ())
    return;

  test_cache_refollow (TEST_WAIT_READ);
}

TESTCASE (cache_should_refollow_thread_waiting_in_excluded_call)
{
  if (skip_if_cache_is_unavailable () ||
      skip_if_threads_cannot_be_modified ())
    return;

  test_cache_refollow (TEST_WAIT_CONDITION);
}

TESTCASE (cache_should_drop_refollow_unfollowed_before_thread_wakes)
{
  CacheRefollow refollow;
  CacheTestState first, second;

  if (skip_if_cache_is_unavailable () ||
      skip_if_threads_cannot_be_modified ())
    return;

  cache_refollow_init (&refollow, TEST_WAIT_CONDITION);

  cache_refollow_follow (&refollow, &first);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_follow (&refollow, &second);
  cache_refollow_unfollow (&refollow);
  cache_refollow_serve (&refollow);

  cache_refollow_finalize (&refollow);

  g_assert_cmpuint (first.insn_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (second.insn_count, ==, 0);
}

TESTCASE (cache_should_let_latest_refollow_take_over)
{
  CacheRefollow refollow;
  CacheTestState first, second, third;

  if (skip_if_cache_is_unavailable () ||
      skip_if_threads_cannot_be_modified ())
    return;

  cache_refollow_init (&refollow, TEST_WAIT_CONDITION);

  cache_refollow_follow (&refollow, &first);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_follow (&refollow, &second);
  cache_refollow_follow (&refollow, &third);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_finalize (&refollow);

  g_assert_cmpuint (first.insn_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (second.insn_count, ==, 0);
  g_assert_cmpuint (third.insn_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (third.callout_count, ==, third.insn_count);
}

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

TESTCASE (cache_should_not_instrument_exclusive_access_from_image)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_exclusive_access_events (CACHE_BUILD_IMAGES);
}

TESTCASE (cache_should_not_instrument_exclusive_access_from_records)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_exclusive_access_events (CACHE_KEEP_JOURNAL);
}

TESTCASE (cache_should_not_instrument_exclusive_access_from_stale_image)
{
  gchar * cache_dir;
  GumFakeEventSink * aborted_sink, * compiled_sink, * cached_sink;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  GHashTable * before_run, * after_run;
  GHashTableIter iter;
  gpointer name, generation;
  guint n_rebuilt;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  aborted_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  aborted_sink->mask = GUM_EXEC;
  compiled_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  compiled_sink->mask = GUM_EXEC;
  cached_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  cached_sink->mask = GUM_EXEC;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, GUM_EVENT_SINK (aborted_sink), TRUE), ==, 0);
  before_run = snapshot_cache_image_generations (cache_dir);
  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, GUM_EVENT_SINK (cached_sink), FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);
  after_run = snapshot_cache_image_generations (cache_dir);

  clear_cache_dir (cache_dir);
  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, GUM_EVENT_SINK (compiled_sink), FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);

  assert_sinks_equal (cached_sink, compiled_sink);

  n_rebuilt = 0;
  g_hash_table_iter_init (&iter, before_run);
  while (g_hash_table_iter_next (&iter, &name, &generation))
  {
    if (g_hash_table_lookup (after_run, name) != generation)
      n_rebuilt++;
  }
  g_assert_cmpuint (n_rebuilt, >, 0);

  g_hash_table_unref (after_run);
  g_hash_table_unref (before_run);
  g_object_unref (cached_sink);
  g_object_unref (compiled_sink);
  g_object_unref (aborted_sink);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

#endif

#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)

TESTCASE (cache_should_serve_module_without_build_id_to_other_process)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_module_copy (NULL);
}

TESTCASE (cache_should_not_serve_module_replaced_by_other_file)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_module_copy (replace_module_with_copy);
}

TESTCASE (cache_should_not_serve_module_rewritten_with_other_size)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_module_copy (append_to_module);
}

TESTCASE (cache_should_not_serve_module_rewritten_with_other_mtime)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_module_copy (touch_module);
}

#endif

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX)

TESTCASE (cache_should_leave_out_module_deleted_after_loading)
{
  gchar * module_dir, * module_path;
  GumModule * module;

  if (skip_if_cache_is_unavailable ())
    return;

  module_dir = make_cache_dir ();
  module_path = copy_module_without_build_id (module_dir);

  if (!skip_if_file_identity_is_unavailable (module_path))
  {
    module = load_module (module_path);
    g_assert_cmpint (g_unlink (module_path), ==, 0);

    test_cache_of_module (module, CACHE_TARGET_FUNCTION, FALSE);

    g_object_unref (module);
  }

  remove_cache_dir (module_dir);
  g_free (module_path);
}

#endif

#ifdef HAVE_LINUX

TESTCASE (cache_should_identify_mapped_file_by_its_own_device)
{
  gchar * maps, ** lines, ** line, ** fields, * other_line;
  const GumAddress address = GUM_ADDRESS (remove_cache_dir);
  guint8 own_id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  guint8 other_id[GUM_STALKER_CACHE_UNIT_ID_SIZE];

  g_assert_true (g_file_get_contents ("/proc/self/maps", &maps, NULL, NULL));
  lines = g_strsplit (maps, "\n", -1);

  for (line = lines; *line != NULL; line++)
  {
    guint64 start, end;

    if (sscanf (*line, "%" G_GINT64_MODIFIER "x-%" G_GINT64_MODIFIER "x",
        &start, &end) == 2 && address >= start && address < end)
    {
      break;
    }
  }
  g_assert_nonnull (*line);

  fields = g_strsplit (*line, " ", 5);
  g_assert_cmpuint (g_strv_length (fields), ==, 5);
  other_line = g_strjoin (" ", fields[0], fields[1], fields[2], "fff:fffff",
      fields[4], NULL);

  g_assert_true (_gum_stalker_cache_identify_mapping (*line, own_id));
  g_assert_true (_gum_stalker_cache_identify_mapping (other_line, other_id));
  g_assert_cmpmem (other_id, sizeof (other_id), own_id, sizeof (own_id));

  g_free (other_line);
  g_strfreev (fields);
  g_strfreev (lines);
  g_free (maps);
}

#endif

#if (defined (HAVE_LINUX) && !defined (HAVE_ANDROID)) || \
    (defined (HAVE_FREEBSD) && !defined (HAVE_PROSPERO))

TESTCASE (cache_should_leave_out_module_in_memfd)
{
  gchar * data_dir, * source_path, * contents;
  gsize size;
  gint fd;
  GumModule * module;

  if (skip_if_cache_is_unavailable ())
    return;

  data_dir = test_util_get_data_dir ();
  source_path = g_build_filename (data_dir, CACHE_TARGET_FILENAME, NULL);
  g_assert_true (g_file_get_contents (source_path, &contents, &size, NULL));

  fd = create_anonymous_file ("stalker-cache-target");
  g_assert_cmpint (write (fd, contents, size), ==, size);

  module = load_module_from_fd (fd);

  test_cache_of_module (module, CACHE_TARGET_FUNCTION, FALSE);

  g_object_unref (module);
  close (fd);
  g_free (contents);
  g_free (source_path);
  g_free (data_dir);
}

#endif

#if (defined (HAVE_LINUX) && !defined (HAVE_ANDROID)) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)

TESTCASE (cache_should_serve_module_with_nonzero_vaddr)
{
  gchar * data_dir, * path;
  gboolean exists;

  if (skip_if_cache_is_unavailable ())
    return;

  data_dir = test_util_get_data_dir ();
  path = g_build_filename (data_dir, "module-registry-target-nonzero-vaddr.so",
      NULL);
  exists = g_file_test (path, G_FILE_TEST_EXISTS);
  g_free (path);
  g_free (data_dir);

  if (!exists)
  {
    g_test_skip ("linker does not support -Ttext-segment");
    return;
  }

  test_cache_of_data_module ("module-registry-target-nonzero-vaddr.so",
      "gum_module_registry_target_function", TRUE);
}

#endif

TESTCASE (cache_should_serve_blocks_from_image_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_serve_blocks_from_image),
      fixture, data);
}

TESTCASE (cache_should_not_serve_dead_image_blocks_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_not_serve_dead_image_blocks),
      fixture, data);
}

TESTCASE (cache_should_keep_unresolved_image_links_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_keep_unresolved_image_links),
      fixture, data);
}

TESTCASE (cache_should_take_late_links_through_data_cells_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_take_late_links_through_data_cells),
      fixture, data);
}

TESTCASE (cache_should_only_patch_invalidated_image_blocks_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_only_patch_invalidated_image_blocks),
      fixture, data);
}

TESTCASE (cache_should_split_image_into_spans_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_split_image_into_spans),
      fixture, data);
}

TESTCASE (cache_should_extend_image_in_steps_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_extend_image_in_steps),
      fixture, data);
}

TESTCASE (cache_should_link_blocks_across_image_steps_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_link_blocks_across_image_steps),
      fixture, data);
}

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

TESTCASE (cache_should_keep_residue_across_builds_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_keep_residue_across_builds),
      fixture, data);
}

#endif

TESTCASE (cache_should_recompile_invalidated_image_blocks_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_recompile_invalidated_image_blocks),
      fixture, data);
}

TESTCASE (cache_should_link_blocks_in_image_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_link_blocks_in_image),
      fixture, data);
}

TESTCASE (cache_should_reach_far_invalidated_replacement_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_reach_far_invalidated_replacement),
      fixture, data);
}

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

TESTCASE (cache_should_reach_far_withheld_replacement_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_reach_far_withheld_replacement),
      fixture, data);
}

#endif

TESTCASE (cache_should_reach_far_dead_block_diversion_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_reach_far_dead_block_diversion),
      fixture, data);
}

TESTCASE (cache_should_serve_image_block_once_accepted_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_serve_image_block_once_accepted),
      fixture, data);
}

TESTCASE (cache_should_keep_asking_about_deferred_image_block_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_keep_asking_about_deferred_image_block),
      fixture, data);
}

TESTCASE (cache_should_transform_rejected_requested_block_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_transform_rejected_requested_block),
      fixture, data);
}

TESTCASE (cache_should_summon_thread_spinning_in_linked_code_when_copying)
{
  run_when_copying (
      CACHE_TEST_FUNC (cache_should_summon_thread_spinning_in_linked_code),
      fixture, data);
}

TESTCASE (cache_helper)
{
  const gchar * cache_dir, * lzma_cache_dir;
  gboolean warm;
  GumMemoryRange input;
  guint32 expected_checksum;
  guint n_lzma_transforms, n_transforms;
  GumStalkerTransformer * transformer;
  CacheTestState state;

  cache_dir = g_getenv (CACHE_HELPER_DIR_ENV);
  lzma_cache_dir = g_getenv (CACHE_HELPER_LZMA_DIR_ENV);
  if (cache_dir == NULL || lzma_cache_dir == NULL)
    return;
  warm = g_getenv (CACHE_HELPER_WARM_ENV) != NULL;

  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_lzma_transforms = 0;
  transformer = make_counting_transformer (&n_lzma_transforms, TRUE);
  g_assert_cmpuint (run_cached_workload (lzma_cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_object_unref (transformer);

  cache_test_state_init (&state);
  run_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_EMBEDDED, &state);
  if (warm)
    assert_itrace_warm_run (&state);
  else
    assert_itrace_cold_run (&state);

  g_print ("<" CACHE_HELPER_RESULT_FORMAT "> ", n_lzma_transforms,
      n_transforms, state.insn_count, state.callout_count);
}

TESTCASE (cache_preset_helper)
{
  const gchar * cache_dir, * preset_str;
  guint32 preset;
  GumMemoryRange input;
  guint n_transforms;
  GumStalkerTransformer * transformer;

  cache_dir = g_getenv (CACHE_HELPER_DIR_ENV);
  preset_str = g_getenv (CACHE_HELPER_PRESET_ENV);
  if (cache_dir == NULL || preset_str == NULL)
    return;
  preset = g_ascii_strtoull (preset_str, NULL, 10);

  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_growing_workload_in_spans (cache_dir,
      CACHE_IMAGE_SPAN_SIZE, preset, transformer, &input), ==,
      compress_with_preset (&input, preset));
  g_object_unref (transformer);
}

TESTCASE (cache_map_helper)
{
  const gchar * cache_dir;
  LateLinkRun run = { 0, };

  cache_dir = g_getenv (CACHE_HELPER_MAP_ENV);
  if (cache_dir == NULL)
    return;

  run_late_link_workload (cache_dir, &run);

  g_print ("<" CACHE_MAP_HELPER_RESULT_FORMAT "> ", run.result, run.n_spans,
      run.n_mapped_spans);
}

TESTCASE (cache_lock_helper)
{
  const gchar * path;
  gboolean abandon;
  GumStalkerCacheFsHandle handle;

  path = g_getenv (CACHE_HELPER_LOCK_ENV);
  if (path == NULL)
    return;
  abandon = g_getenv (CACHE_HELPER_ABANDON_ENV) != NULL;

  handle = _gum_stalker_cache_fs_open (path, GUM_STALKER_CACHE_FS_UPDATE);
  g_assert_true (handle != GUM_STALKER_CACHE_FS_INVALID_HANDLE);

  write_lock_helper_state (handle, CACHE_LOCK_HELPER_WAITING);
  _gum_stalker_cache_fs_lock (handle);
  write_lock_helper_state (handle, CACHE_LOCK_HELPER_ACQUIRED);

  if (abandon)
    return;

  _gum_stalker_cache_fs_unlock (handle);
  _gum_stalker_cache_fs_close (handle);
}

TESTCASE (cache_duplicate_helper)
{
  const gchar * cache_dir, * module_dir, * threshold;
  guint n_transforms[CACHE_DUPLICATE_N_COPIES];

  cache_dir = g_getenv (CACHE_HELPER_DIR_ENV);
  module_dir = g_getenv (CACHE_HELPER_DUPLICATE_ENV);
  threshold = g_getenv (CACHE_HELPER_THRESHOLD_ENV);
  if (cache_dir == NULL || module_dir == NULL || threshold == NULL)
    return;

  run_duplicated_module_workload (cache_dir,
      g_ascii_strtoull (threshold, NULL, 10), module_dir, n_transforms);

  g_print ("<" CACHE_DUPLICATE_HELPER_RESULT_FORMAT "> ", n_transforms[0],
      n_transforms[1]);
}

#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)

TESTCASE (cache_module_helper)
{
  const gchar * cache_dir, * module_path;
  GumModule * module;

  cache_dir = g_getenv (CACHE_HELPER_DIR_ENV);
  module_path = g_getenv (CACHE_HELPER_MODULE_ENV);
  if (cache_dir == NULL || module_path == NULL)
    return;

  module = load_module (module_path);

  g_print ("<" CACHE_MODULE_HELPER_RESULT_FORMAT "> ",
      run_module_helper_workload (cache_dir, module));

  g_object_unref (module);
}

#endif

#ifdef CACHE_HAVE_RESERVED_THREAD_CELLS

void
test_stalker_cache_static_tls_exhaustion_helper (void)
{
  gchar * data_dir, * filler_path;
  gpointer filler;
  GumStalker * stalker;
  GError * error = NULL;
  guint result;
  gboolean followed;

  if (g_getenv (CACHE_HELPER_STATIC_TLS_ENV) == NULL)
    return;

  data_dir = test_util_get_data_dir ();
  filler_path = g_build_filename (data_dir, "stalker-static-tls-filler.so",
      NULL);
  filler = dlopen (filler_path, RTLD_NOW);
  g_assert_nonnull (filler);

  stalker = gum_stalker_new ();

  g_assert_false (_gum_stalker_exec_ctx_slot.has_layout);
  g_assert_false (_gum_stalker_generated_code_is_thread_agnostic ());
  g_assert_false (gum_stalker_check_cache_support (stalker, &error));
  g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED);
  g_assert_nonnull (strstr (error->message,
      "unable to discover the thread-local storage layout"));
  g_clear_error (&error);

  gum_stalker_follow_me (stalker, NULL, NULL);
  result = static_tls_workload ();
  followed = gum_stalker_is_following_me (stalker);
  gum_stalker_unfollow_me (stalker);

  g_assert_true (followed);
  g_assert_cmpuint (result, ==, static_tls_workload ());

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  g_free (filler_path);
  g_free (data_dir);

  g_print ("<" CACHE_STATIC_TLS_HELPER_RESULT "> ");
}

#endif

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

static void
test_exclusive_access_events (gsize journal_threshold)
{
  gchar * cache_dir;
  GumFakeEventSink * compiled_sink, * cached_sink;
  guint n_transforms;
  GumStalkerTransformer * transformer;

  cache_dir = make_cache_dir ();

  compiled_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  compiled_sink->mask = GUM_EXEC;
  cached_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  cached_sink->mask = GUM_EXEC;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_exclusive_workload (cache_dir, journal_threshold,
      transformer, GUM_EVENT_SINK (compiled_sink), FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (run_exclusive_workload (cache_dir, journal_threshold,
      transformer, GUM_EVENT_SINK (cached_sink), FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);

  assert_sinks_equal (cached_sink, compiled_sink);

  g_object_unref (cached_sink);
  g_object_unref (compiled_sink);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

static void
assert_sinks_equal (GumFakeEventSink * actual,
                    GumFakeEventSink * expected)
{
  guint i;

  g_assert_cmpuint (expected->events->length, >, 0);
  g_assert_cmpuint (actual->events->length, ==, expected->events->length);
  for (i = 0; i != expected->events->length; i++)
  {
    assert_events_equal (gum_metal_array_element_at (actual->events, i),
        gum_metal_array_element_at (expected->events, i));
  }
}

#endif

static void
test_cache_events (GumEventType mask,
                   CacheWorkloadRunFunc run_first,
                   CacheWorkloadRunFunc run_second)
{
  gchar * cache_dir;
  guint expected_result;
  GumFakeEventSink * compiled_sink, * cached_sink;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  guint i;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  compiled_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  compiled_sink->mask = mask;
  cached_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  cached_sink->mask = mask;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_first (cache_dir, transformer,
      GUM_EVENT_SINK (compiled_sink)), ==, expected_result);
  g_assert_cmpuint (n_transforms, >, 0);

  n_transforms = 0;
  g_assert_cmpuint (run_second (cache_dir, transformer,
      GUM_EVENT_SINK (cached_sink)), ==, expected_result);
  g_assert_cmpuint (n_transforms, ==, 0);

  g_assert_cmpuint (compiled_sink->events->length, >, 0);
  g_assert_cmpuint (cached_sink->events->length, ==,
      compiled_sink->events->length);
  for (i = 0; i != compiled_sink->events->length; i++)
  {
    assert_events_equal (
        gum_metal_array_element_at (cached_sink->events, i),
        gum_metal_array_element_at (compiled_sink->events, i));
  }

  g_object_unref (cached_sink);
  g_object_unref (compiled_sink);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

static void
assert_events_equal (const GumEvent * actual,
                     const GumEvent * expected)
{
  g_assert_cmpuint (actual->type, ==, expected->type);

  switch (expected->type)
  {
    case GUM_CALL:
      g_assert_true (actual->call.location == expected->call.location);
      g_assert_true (actual->call.target == expected->call.target);
      g_assert_cmpint (actual->call.depth, ==, expected->call.depth);
      break;
    case GUM_RET:
      g_assert_true (actual->ret.location == expected->ret.location);
      g_assert_true (actual->ret.target == expected->ret.target);
      g_assert_cmpint (actual->ret.depth, ==, expected->ret.depth);
      break;
    case GUM_EXEC:
      g_assert_true (actual->exec.location == expected->exec.location);
      break;
    case GUM_BLOCK:
      g_assert_true (actual->block.start == expected->block.start);
      g_assert_true (actual->block.end == expected->block.end);
      break;
    case GUM_COMPILE:
      g_assert_true (actual->compile.start == expected->compile.start);
      g_assert_true (actual->compile.end == expected->compile.end);
      break;
    default:
      g_assert_not_reached ();
  }
}

static void
test_cache_itrace (GumStalkerUserDataUse user_data_use)
{
  gchar * cache_dir;
  CacheTestState first, second;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload (cache_dir, user_data_use, &first);
  cache_test_state_init (&second);
  run_itrace_workload (cache_dir, user_data_use, &second);

  assert_itrace_cold_run (&first);
  assert_itrace_warm_run (&second);
  g_assert_cmpuint (second.n_single_block_restore_calls, ==,
      second.n_restore_calls);
  g_assert_cmpuint (second.n_requested_restore_calls, ==,
      second.n_restore_calls);
  g_assert_cmpuint (second.n_misplaced_requested_blocks, ==, 0);
  g_assert_true (second.first_requested_block == first.first_transformed_block);
  g_assert_cmpuint (second.n_restore_calls, ==, second.n_restores);
  g_assert_cmpuint (second.insn_count, ==, first.insn_count);
  g_assert_cmpuint (second.callout_count, ==, first.callout_count);
  g_assert_cmphex (second.last_insn_address, ==, first.last_insn_address);

  remove_cache_dir (cache_dir);
}

static void
test_cache_image_deferral (const GumStalkerRestoreResult * verdicts,
                           guint n_verdicts,
                           CacheTestState * state)
{
  gchar * cache_dir;
  CacheTestState first;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, verdicts,
      n_verdicts, state);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (state->result, ==, first.result);
  g_assert_cmpuint (state->n_malformed_restores, ==, 0);
  g_assert_cmpuint (state->n_requested_restore_calls, ==,
      state->n_restore_calls);
  g_assert_cmpuint (state->n_misplaced_requested_blocks, ==, 0);
  g_assert_true (state->first_requested_block == first.first_transformed_block);
  g_assert_cmpuint (state->n_rejected_block_requests, ==,
      state->n_single_block_restore_calls);
  g_assert_cmpuint (state->n_uncacheable_transforms, ==, 1);
  g_assert_cmpuint (state->insn_count, ==, first.insn_count);
  g_assert_cmpuint (state->callout_count, ==, first.callout_count);
  g_assert_cmphex (state->last_insn_address, ==, first.last_insn_address);

  remove_cache_dir (cache_dir);
}

static void
test_cache_user_data_use_mismatch (GumStalkerUserDataUse recorded_use,
                                   GumStalkerUserDataUse loading_use)
{
  gchar * cache_dir;
  CacheTestState recording, loading;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&recording);
  run_itrace_workload (cache_dir, recorded_use, &recording);
  cache_test_state_init (&loading);
  run_itrace_workload (cache_dir, loading_use, &loading);

  assert_itrace_cold_run (&recording);
  assert_itrace_cold_run (&loading);

  remove_cache_dir (cache_dir);
}

static void
test_cache_heap_reference (HeapReferenceKind kind)
{
  gchar * cache_dir;
  guint expected_result;
  HeapReferenceState first, second;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  run_heap_reference_workload (cache_dir, kind, expected_result, &first);
  run_heap_reference_workload (cache_dir, kind, expected_result, &second);

  g_assert_cmpuint (first.n_transforms, >, 0);
  g_assert_cmpuint (second.n_transforms, ==, first.n_transforms);
  g_assert_cmpuint (first.n_callouts, >, 0);
  g_assert_cmpuint (second.n_callouts, ==, first.n_callouts);

  remove_cache_dir (cache_dir);
}

static void
run_heap_reference_workload (const gchar * cache_dir,
                             HeapReferenceKind kind,
                             guint expected_result,
                             HeapReferenceState * state)
{
  GumStalkerTransformer * inner, * transformer;

  state->kind = kind;
  state->n_transforms = 0;
  state->n_callouts = 0;
  state->heap_counter = g_new0 (guint, 1);

  inner = gum_stalker_transformer_make_from_callback (
      add_heap_referencing_callout, state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "heap-reference", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL,
      NULL);
  g_object_unref (inner);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);

  if (kind == HEAP_REFERENCE_DATA)
    state->n_callouts = *state->heap_counter;

  g_object_unref (transformer);
  g_free (state->heap_counter);
}

static void
add_heap_referencing_callout (GumStalkerIterator * iterator,
                              GumStalkerOutput * output,
                              gpointer user_data)
{
  HeapReferenceState * state = user_data;

  state->n_transforms++;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (state->kind == HEAP_REFERENCE_DATA)
    {
      gum_stalker_iterator_put_callout (iterator, bump_heap_counter,
          state->heap_counter, NULL);
    }
    else
    {
      gum_stalker_iterator_put_callout (iterator, bump_callout_count,
          &state->n_callouts, forget_callout_data);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
bump_heap_counter (GumCpuContext * cpu_context,
                   gpointer user_data)
{
  guint * counter = user_data;

  (*counter)++;
}

static void
bump_callout_count (GumCpuContext * cpu_context,
                    gpointer user_data)
{
  guint * counter = user_data;

  (*counter)++;
}

static void
forget_callout_data (gpointer data)
{
}

static guint
run_user_data_embedding_workload (const gchar * cache_dir,
                                  GumStalkerUserDataUse user_data_use)
{
  guint n_transforms = 0;
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (embed_user_data_and_keep,
      &n_transforms, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "user-data-embedding", NULL, 0, user_data_use, NULL, NULL, NULL);
  g_object_unref (inner);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));

  g_object_unref (transformer);

  return n_transforms;
}

static void
embed_user_data_and_keep (GumStalkerIterator * iterator,
                          GumStalkerOutput * output,
                          gpointer user_data)
{
  guint * n_transforms = user_data;
  gboolean is_first = TRUE;

  (*n_transforms)++;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (is_first)
    {
      put_address_reference (output, user_data);
      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
put_address_reference (GumStalkerOutput * output,
                       gconstpointer address)
{
#if defined (HAVE_I386)
  GumX86Writer * cw = output->writer.x86;

  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
      -CACHE_TEST_FRAME_SIZE);
  gum_x86_writer_put_mov_reg_ptr_reg (cw, GUM_X86_XSP, GUM_X86_XAX);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, GUM_ADDRESS (address));
  gum_x86_writer_put_mov_reg_reg_ptr (cw, GUM_X86_XAX, GUM_X86_XSP);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
      CACHE_TEST_FRAME_SIZE);
#elif defined (HAVE_ARM64)
  GumArm64Writer * cw = output->writer.arm64;

  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      CACHE_TEST_FRAME_SIZE);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_SP, 0);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
      GUM_ADDRESS (address));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_SP, 0);
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      CACHE_TEST_FRAME_SIZE);
#elif defined (HAVE_ARM)
  if (output->encoding == GUM_INSTRUCTION_SPECIAL)
  {
    GumThumbWriter * cw = output->writer.thumb;

    gum_thumb_writer_put_push_regs (cw, 1, ARM_REG_R0);
    gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R0,
        GUM_ADDRESS (address));
    gum_thumb_writer_put_pop_regs (cw, 1, ARM_REG_R0);
  }
  else
  {
    GumArmWriter * cw = output->writer.arm;

    gum_arm_writer_put_push_regs (cw, 1, ARM_REG_R0);
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R0,
        GUM_ADDRESS (address));
    gum_arm_writer_put_pop_regs (cw, 1, ARM_REG_R0);
  }
#endif
}

static void
reference_heap_and_find_it (GumStalkerIterator * iterator,
                            GumStalkerOutput * output,
                            gpointer user_data)
{
  UncacheableAddressState * state = user_data;
  const guint variant = state->n_transforms++ % 4;
  gboolean is_first = TRUE;
  gboolean expected, found;
  GumAddress address;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (is_first)
    {
      if (variant == 1 || variant == 3)
      {
        put_address_reference (output, state->heap_counter);
      }
      else if (variant == 2)
      {
        gum_stalker_iterator_put_callout (iterator, bump_heap_counter,
            state->heap_counter, NULL);
      }
      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }

  if (variant == 3)
    gum_stalker_iterator_mark_uncacheable (iterator);

  expected = variant == 1 || variant == 2;
  found = _gum_stalker_iterator_find_uncacheable_address (iterator, &address);
  if (found != expected ||
      (found && address != GUM_ADDRESS (state->heap_counter)))
  {
    state->n_mismatches++;
  }
}

static void
assert_outside_branch_left_out (TestOutsideDetour * detour)
{
  gchar * cache_dir;
  OutsideBranchState first, second;

  cache_dir = make_cache_dir ();

  run_outside_branch_workload (cache_dir, &first);
  run_outside_branch_workload (cache_dir, &second);

  test_util_remove_outside_detour (detour);

  g_assert_cmpuint (first.n_entry_transforms, ==, 1);
  g_assert_cmpuint (first.n_found, ==, 0);

  g_assert_cmpuint (second.n_entry_transforms, ==, 1);
  g_assert_cmpuint (second.n_transforms, <, first.n_transforms);
  g_assert_cmpuint (second.n_found, ==, 0);

  remove_cache_dir (cache_dir);
}

static void
run_outside_branch_workload (const gchar * cache_dir,
                             OutsideBranchState * state)
{
  GumStalkerTransformer * inner, * transformer;

  state->entry = cache_code_start (GUM_FUNCPTR_TO_POINTER (cache_workload));
  state->n_transforms = 0;
  state->n_entry_transforms = 0;
  state->n_found = 0;

  inner = gum_stalker_transformer_make_from_callback (
      keep_and_find_outside_branch, state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "outside-branch", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL,
      NULL);
  g_object_unref (inner);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));

  g_object_unref (transformer);
}

static void
keep_and_find_outside_branch (GumStalkerIterator * iterator,
                              GumStalkerOutput * output,
                              gpointer user_data)
{
  OutsideBranchState * state = user_data;
  const cs_insn * insn;
  GumAddress address;

  state->n_transforms++;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (GUM_ADDRESS (state->entry) == insn->address)
      state->n_entry_transforms++;

    gum_stalker_iterator_keep (iterator);
  }

  if (_gum_stalker_iterator_find_uncacheable_address (iterator, &address))
    state->n_found++;
}

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)

static gpointer
allocate_page_in_segment_gap (gconstpointer code)
{
  SegmentGapSearch search;

  search.code = GUM_ADDRESS (cache_code_start (code));
  search.page = NULL;

  dl_iterate_phdr (find_segment_gap, &search);

  return search.page;
}

static int
find_segment_gap (struct dl_phdr_info * info,
                  size_t size,
                  void * data)
{
  SegmentGapSearch * search = data;
  gsize page_size;
  gboolean contains_code;
  GumAddress previous_end, gap;
  ElfW(Half) i;

  page_size = gum_query_page_size ();

  contains_code = FALSE;
  for (i = 0; i != info->dlpi_phnum; i++)
  {
    const ElfW(Phdr) * phdr = &info->dlpi_phdr[i];
    GumAddress start = info->dlpi_addr + phdr->p_vaddr;

    if (phdr->p_type == PT_LOAD && search->code >= start &&
        search->code < start + phdr->p_memsz)
    {
      contains_code = TRUE;
    }
  }
  if (!contains_code)
    return 0;

  previous_end = G_MAXUINT64;
  for (i = 0; i != info->dlpi_phnum; i++)
  {
    const ElfW(Phdr) * phdr = &info->dlpi_phdr[i];
    GumAddress start, end;

    if (phdr->p_type != PT_LOAD)
      continue;

    start = (info->dlpi_addr + phdr->p_vaddr) & ~GUM_ADDRESS (page_size - 1);
    end = (info->dlpi_addr + phdr->p_vaddr + phdr->p_memsz + page_size - 1) &
        ~GUM_ADDRESS (page_size - 1);

    for (gap = previous_end; gap < start; gap += page_size)
    {
      gpointer page = gum_memory_allocate (GSIZE_TO_POINTER (gap), page_size,
          page_size, GUM_PAGE_RW);

      if (page == GSIZE_TO_POINTER (gap))
      {
        search->page = page;
        return 1;
      }
      gum_memory_free (page, page_size);
    }

    previous_end = end;
  }

  return 1;
}

#endif

static void
run_cache_helper (const gchar * cache_dir,
                  const gchar * lzma_cache_dir,
                  gboolean warm,
                  CacheHelperResult * result)
{
  gchar ** envp;
  gchar * output;
  const gchar * line;

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_DIR_ENV, cache_dir, TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_LZMA_DIR_ENV, lzma_cache_dir,
      TRUE);
  if (warm)
    envp = g_environ_setenv (envp, CACHE_HELPER_WARM_ENV, "1", TRUE);
  else
    envp = g_environ_unsetenv (envp, CACHE_HELPER_WARM_ENV);

  output = run_test_helper ("/Core/Stalker/Cache/cache_helper", envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, CACHE_HELPER_RESULT_FORMAT,
      &result->n_lzma_transforms, &result->n_transforms,
      &result->insn_count, &result->callout_count), ==, 4);

  g_free (output);
  g_strfreev (envp);
}

static gpointer
run_cold_cache_helper (gpointer data)
{
  CacheHelperRun * helper = data;

  run_cache_helper (helper->cache_dir, helper->lzma_cache_dir, FALSE,
      &helper->result);

  return NULL;
}

static gpointer
run_contending_lock_helper (gpointer data)
{
  const gchar * path = data;

  run_cache_lock_helper (path, FALSE);

  return NULL;
}

static void
run_cache_lock_helper (const gchar * path,
                       gboolean abandon)
{
  gchar ** envp;

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_LOCK_ENV, path, TRUE);
  if (abandon)
    envp = g_environ_setenv (envp, CACHE_HELPER_ABANDON_ENV, "1", TRUE);

  g_free (run_test_helper ("/Core/Stalker/Cache/cache_lock_helper", envp));

  g_strfreev (envp);
}

static void
wait_for_lock_helper_to_start (GumStalkerCacheFsHandle handle)
{
  gint64 deadline;

  deadline = g_get_monotonic_time () + CACHE_LOCK_HELPER_TIMEOUT;

  while (read_lock_helper_state (handle) == CACHE_LOCK_HELPER_IDLE)
  {
    g_assert_cmpint (g_get_monotonic_time (), <, deadline);
    g_usleep (1000);
  }
}

static guint8
read_lock_helper_state (GumStalkerCacheFsHandle handle)
{
  guint8 state;

  g_assert_true (_gum_stalker_cache_fs_read (handle, &state, sizeof (state),
      0));

  return state;
}

static void
write_lock_helper_state (GumStalkerCacheFsHandle handle,
                         guint8 state)
{
  g_assert_true (_gum_stalker_cache_fs_write (handle, &state, sizeof (state),
      0));
}

static void
run_cache_preset_helper (const gchar * cache_dir,
                         guint32 preset)
{
  gchar * preset_str;
  gchar ** envp;

  preset_str = g_strdup_printf ("%u", preset);
  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_DIR_ENV, cache_dir, TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_PRESET_ENV, preset_str, TRUE);

  g_free (run_test_helper ("/Core/Stalker/Cache/cache_preset_helper", envp));

  g_strfreev (envp);
  g_free (preset_str);
}

static void
cache_test_state_init (CacheTestState * state)
{
  static const GumStalkerRestoreResult rejection[] = {
    GUM_STALKER_RESTORE_REJECTED,
  };

  memset (state, 0, sizeof (CacheTestState));

  state->verdicts = rejection;
  state->n_verdicts = G_N_ELEMENTS (rejection);
  state->rejected_block = gum_strip_code_pointer (cache_workload_rejected);
  state->uncacheable_block =
      gum_strip_code_pointer (cache_workload_uncacheable);
}

static void
run_itrace_workload (const gchar * cache_dir,
                     GumStalkerUserDataUse user_data_use,
                     CacheTestState * state)
{
  perform_itrace_workload (cache_dir, user_data_use, CACHE_KEEP_JOURNAL, state);
}

static void
run_itrace_workload_keeping_images (const gchar * cache_dir,
                                    GumStalkerUserDataUse user_data_use,
                                    CacheTestState * state)
{
  perform_itrace_workload (cache_dir, user_data_use, CACHE_BUILD_IMAGES, state);
}

static void
run_judged_itrace_workload (const gchar * cache_dir,
                            gsize journal_threshold,
                            const GumStalkerRestoreResult * verdicts,
                            guint n_verdicts,
                            CacheTestState * state)
{
  cache_test_state_init (state);
  state->verdicts = verdicts;
  state->n_verdicts = n_verdicts;
  state->vary_rejected_block = TRUE;

  perform_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT,
      journal_threshold, state);
}

static void
run_itrace_workload_rejecting_request (const gchar * cache_dir,
                                       CacheTestState * state)
{
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };

  cache_test_state_init (state);
  state->verdicts = acceptance;
  state->n_verdicts = G_N_ELEMENTS (acceptance);
  state->reject_first_requested_block = TRUE;

  perform_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT,
      CACHE_BUILD_IMAGES, state);
}

static void
run_prefetching_itrace_workload (const gchar * cache_dir,
                                 CacheTestState * state)
{
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };

  cache_test_state_init (state);
  state->verdicts = acceptance;
  state->n_verdicts = G_N_ELEMENTS (acceptance);
  state->prefetch_target = state->rejected_block;

  perform_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT,
      CACHE_KEEP_JOURNAL, state);
}

static void
perform_itrace_workload (const gchar * cache_dir,
                         GumStalkerUserDataUse user_data_use,
                         gsize journal_threshold,
                         CacheTestState * state)
{
  gsize page_size, spacer_size;
  gpointer spacer, runtime;
  GumStalkerCacheRegion region;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;

  page_size = gum_query_page_size ();
  spacer_size = page_size * g_random_int_range (1, 16);
  spacer = gum_memory_allocate (NULL, spacer_size, page_size, GUM_PAGE_RW);
  runtime = make_itrace_runtime (state, &region);

  transformer = make_itrace_transformer (state, &region, user_data_use);

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  gum_stalker_follow_me (stalker, transformer, NULL);
  if (state->prefetch_target != NULL)
    prefetch_itrace_block (stalker, state);
  state->result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  state->cached_block_loads = _gum_stalker_get_cached_block_loads (stalker);
  g_object_unref (stalker);

  g_object_unref (transformer);

  gum_memory_free (runtime, page_size);
  gum_memory_free (spacer, spacer_size);
}

static void
prefetch_itrace_block (GumStalker * stalker,
                       CacheTestState * state)
{
  guint n_restore_calls = state->n_restore_calls;

  gum_stalker_prefetch (stalker, state->prefetch_target, 0);

  state->n_prefetch_restore_calls = state->n_restore_calls - n_restore_calls;
  state->block_requested_by_prefetch = state->last_requested_block;
}

static gpointer
make_itrace_runtime (CacheTestState * state,
                     GumStalkerCacheRegion * region)
{
  gsize page_size;
  gpointer page;
#if defined (HAVE_I386)
  GumX86Writer cw;
#elif defined (HAVE_ARM64)
  GumArm64Writer cw;
#elif defined (HAVE_ARM)
  GumArmWriter cw;
  const guint insn_count_offset = G_STRUCT_OFFSET (CacheTestState, insn_count);
  const guint low_offset = insn_count_offset +
      ((G_BYTE_ORDER == G_LITTLE_ENDIAN) ? 0 : 4);
  const guint high_offset = insn_count_offset +
      ((G_BYTE_ORDER == G_LITTLE_ENDIAN) ? 4 : 0);
#endif

  page_size = gum_query_page_size ();
  page = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

#if defined (HAVE_I386)
  gum_x86_writer_init (&cw, page);
  state->bump_insn_count = cw.pc;
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XCX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_XCX, GUM_X86_XAX,
      G_STRUCT_OFFSET (CacheTestState, insn_count));
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XCX, GUM_X86_XCX, 1);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_XAX,
      G_STRUCT_OFFSET (CacheTestState, insn_count), GUM_X86_XCX);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XCX);
  gum_x86_writer_put_ret (&cw);
  state->count_callout = cw.pc;
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (count_itrace_callout));
  gum_x86_writer_put_jmp_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_clear (&cw);
#elif defined (HAVE_ARM64)
  gum_arm64_writer_init (&cw, page);
  state->bump_insn_count = cw.pc;
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X0,
      G_STRUCT_OFFSET (CacheTestState, insn_count));
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X16, ARM64_REG_X16, 1);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X0,
      G_STRUCT_OFFSET (CacheTestState, insn_count));
  gum_arm64_writer_put_ret (&cw);
  state->count_callout = cw.pc;
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X16,
      GUM_ADDRESS (count_itrace_callout));
  gum_arm64_writer_put_br_reg (&cw, ARM64_REG_X16);
  gum_arm64_writer_clear (&cw);
#elif defined (HAVE_ARM)
  gum_arm_writer_init (&cw, page);
  state->bump_insn_count = cw.pc;
  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R1, ARM_REG_R0,
      low_offset);
  gum_arm_writer_put_instruction (&cw, 0xe2811001); /* add r1, r1, #1 */
  gum_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R1, ARM_REG_R0,
      low_offset);
  gum_arm_writer_put_instruction (&cw, 0xe16f1f11); /* clz r1, r1     */
  gum_arm_writer_put_instruction (&cw, 0xe1a012a1); /* lsr r1, r1, #5 */
  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R2, ARM_REG_R0,
      high_offset);
  gum_arm_writer_put_instruction (&cw, 0xe0822001); /* add r2, r2, r1 */
  gum_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R2, ARM_REG_R0,
      high_offset);
  gum_arm_writer_put_bx_reg (&cw, ARM_REG_LR);
  state->count_callout = cw.pc;
  gum_arm_writer_put_ldr_reg_address (&cw, ARM_REG_R12,
      GUM_ADDRESS (count_itrace_callout));
  gum_arm_writer_put_bx_reg (&cw, ARM_REG_R12);
  gum_arm_writer_flush (&cw);
  gum_arm_writer_clear (&cw);
#endif

  gum_mprotect (page, page_size, GUM_PAGE_RX);
  gum_clear_cache (page, page_size);

  region->name = "itrace-runtime";
  region->range.base_address = GUM_ADDRESS (page);
  region->range.size = page_size;

  return page;
}

static GumStalkerTransformer *
make_itrace_transformer (CacheTestState * state,
                         const GumStalkerCacheRegion * region,
                         GumStalkerUserDataUse user_data_use)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (transform_itrace_style,
      state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner, "itrace-style",
      region, 1, user_data_use, restore_itrace_blocks, state, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
transform_itrace_style (GumStalkerIterator * iterator,
                        GumStalkerOutput * output,
                        gpointer user_data)
{
  CacheTestState * state = user_data;
#if defined (HAVE_I386)
  GumX86Writer * cw = output->writer.x86;
#elif defined (HAVE_ARM64)
  GumArm64Writer * cw = output->writer.arm64;
#endif
  const cs_insn * insn;
  gboolean is_first = TRUE;

  state->n_transforms++;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
#if defined (HAVE_I386)
    GumX86Reg reg;
#elif defined (HAVE_ARM64)
    arm64_reg reg;
#elif defined (HAVE_ARM)
    arm_reg reg;
#endif

    if (is_first)
    {
      gconstpointer start = GSIZE_TO_POINTER (insn->address);

      if (state->first_transformed_block == NULL)
        state->first_transformed_block = start;

      if (start == state->first_requested_block)
        state->n_first_requested_transforms++;

      if (start == cache_code_start (state->rejected_block))
      {
        state->n_rejected_transforms++;

        if (state->vary_rejected_block)
        {
#if defined (HAVE_I386)
          gum_x86_writer_put_nop (cw);
#elif defined (HAVE_ARM64)
          gum_arm64_writer_put_nop (cw);
#elif defined (HAVE_ARM)
          if (output->encoding == GUM_INSTRUCTION_SPECIAL)
            gum_thumb_writer_put_nop (output->writer.thumb);
          else
            gum_arm_writer_put_nop (output->writer.arm);
#endif
        }
      }

      if (start == cache_code_start (state->uncacheable_block))
      {
        state->n_uncacheable_transforms++;
        gum_stalker_iterator_mark_uncacheable (iterator);
      }

      gum_stalker_iterator_set_cache_data (iterator, insn->bytes, insn->size);

      is_first = FALSE;
    }

#if defined (HAVE_I386)
    reg = gum_x86_reg_from_capstone (
        gum_stalker_iterator_get_user_data_reg (iterator));
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
        -CACHE_TEST_FRAME_SIZE);
    gum_x86_writer_put_mov_reg_ptr_reg (cw, GUM_X86_XSP, GUM_X86_XAX);
    gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XSP,
        sizeof (gpointer), GUM_X86_XCX);
    gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XCX, reg);
    gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XAX, GUM_X86_XCX);
    gum_x86_writer_put_call_address (cw, state->bump_insn_count);
    gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX,
        GUM_ADDRESS (insn->address));
    gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XCX,
        G_STRUCT_OFFSET (CacheTestState, last_insn_address), GUM_X86_XAX);
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XCX, GUM_X86_XSP,
        sizeof (gpointer));
    gum_x86_writer_put_mov_reg_reg_ptr (cw, GUM_X86_XAX, GUM_X86_XSP);
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
        CACHE_TEST_FRAME_SIZE);
#elif defined (HAVE_ARM64)
    reg = gum_stalker_iterator_get_user_data_reg (iterator);
    gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
        CACHE_TEST_FRAME_SIZE);
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X0,
        ARM64_REG_X16, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
    gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_LR,
        ARM64_REG_SP, 16);
    gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X0, reg);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
        state->bump_insn_count);
    gum_arm64_writer_put_blr_reg_no_auth (cw, ARM64_REG_X16);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
        GUM_ADDRESS (insn->address));
    gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, reg,
        G_STRUCT_OFFSET (CacheTestState, last_insn_address));
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_LR,
        ARM64_REG_SP, 16);
    gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X0,
        ARM64_REG_X16, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
    gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
        CACHE_TEST_FRAME_SIZE);
#elif defined (HAVE_ARM)
    reg = gum_stalker_iterator_get_user_data_reg (iterator);
    if (output->encoding == GUM_INSTRUCTION_SPECIAL)
      put_thumb_itrace_count (output->writer.thumb, reg, state, insn);
    else
      put_arm_itrace_count (output->writer.arm, reg, state, insn);
#endif

    gum_stalker_iterator_put_callout (iterator,
        gum_sign_code_pointer (GSIZE_TO_POINTER (state->count_callout)),
        state, NULL);

    gum_stalker_iterator_keep (iterator);
  }
}

#ifdef HAVE_ARM

static void
put_arm_itrace_count (GumArmWriter * cw,
                      arm_reg reg,
                      CacheTestState * state,
                      const cs_insn * insn)
{
  gum_arm_writer_put_push_regs (cw, 5, ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_LR);
  gum_arm_writer_put_mov_reg_reg (cw, ARM_REG_R0, reg);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R2,
      state->bump_insn_count);
  gum_arm_writer_put_blx_reg (cw, ARM_REG_R2);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      GUM_ADDRESS (insn->address));
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, reg,
      G_STRUCT_OFFSET (CacheTestState, last_insn_address));
  gum_arm_writer_put_pop_regs (cw, 5, ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_LR);
}

static void
put_thumb_itrace_count (GumThumbWriter * cw,
                        arm_reg reg,
                        CacheTestState * state,
                        const cs_insn * insn)
{
  gum_thumb_writer_put_push_regs (cw, 5, ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_LR);
  gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R0, reg);
  gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R2,
      state->bump_insn_count);
  gum_thumb_writer_put_blx_reg (cw, ARM_REG_R2);
  gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      GUM_ADDRESS (insn->address));
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, reg,
      G_STRUCT_OFFSET (CacheTestState, last_insn_address));
  gum_thumb_writer_put_pop_regs (cw, 5, ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_LR);
}

#endif

static void
count_itrace_callout (GumCpuContext * cpu_context,
                      gpointer user_data)
{
  CacheTestState * state = user_data;

  state->callout_count++;
}

static void
restore_itrace_blocks (const GumStalkerCachedBlock * available_blocks,
                       guint n_blocks,
                       const GumStalkerCachedBlock * requested_block,
                       GumStalkerRestoreResult * results,
                       gpointer user_data)
{
  CacheTestState * state = user_data;
  guint i;

  state->n_restore_calls++;
  if (n_blocks == 1)
    state->n_single_block_restore_calls++;

  note_itrace_requested_block (state, available_blocks, n_blocks,
      requested_block);

  for (i = 0; i != n_blocks; i++)
  {
    const GumStalkerCachedBlock * block = &available_blocks[i];

    state->n_restores++;

    if (results[i] != GUM_STALKER_RESTORE_ACCEPTED ||
        block->cache_data_size == 0 ||
        block->cache_data_size > CACHE_TEST_MAX_INSN_SIZE ||
        memcmp (block->cache_data, block->real_start,
          block->cache_data_size) != 0 ||
        block->real_size == 0 ||
        block->code_start == NULL ||
        block->code_size == 0)
    {
      state->n_malformed_restores++;
    }

    if (block->real_start == cache_code_start (state->rejected_block))
    {
      GumStalkerRestoreResult verdict = state->verdicts[
          MIN (state->n_rejected_restores, state->n_verdicts - 1)];

      if (verdict != GUM_STALKER_RESTORE_ACCEPTED)
        results[i] = verdict;

      state->n_rejected_restores++;
    }

    if (state->reject_first_requested_block && state->n_restore_calls == 1 &&
        block == requested_block)
    {
      results[i] = GUM_STALKER_RESTORE_REJECTED;
    }
  }
}

static void
note_itrace_requested_block (CacheTestState * state,
                             const GumStalkerCachedBlock * available_blocks,
                             guint n_blocks,
                             const GumStalkerCachedBlock * requested_block)
{
  if (requested_block == NULL)
    return;

  state->n_requested_restore_calls++;

  if (requested_block < available_blocks ||
      requested_block >= available_blocks + n_blocks)
  {
    state->n_misplaced_requested_blocks++;
    return;
  }

  if (requested_block->real_start ==
      cache_code_start (state->rejected_block))
  {
    state->n_rejected_block_requests++;
  }

  if (state->n_restore_calls == 1)
    state->first_requested_block = requested_block->real_start;

  state->last_requested_block = requested_block->real_start;
}

static void
assert_itrace_cold_run (const CacheTestState * state)
{
  g_assert_cmpuint (state->result, ==,
      cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (state->n_restores, ==, 0);
  g_assert_cmpuint (state->n_rejected_transforms, ==, 1);
  g_assert_cmpuint (state->n_uncacheable_transforms, ==, 1);
  g_assert_cmpuint (state->n_transforms, >, 2);
  g_assert_cmpuint (state->insn_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (state->callout_count, ==, state->insn_count);
  g_assert_cmphex (state->last_insn_address, !=, 0);
}

static void
assert_itrace_warm_run (const CacheTestState * state)
{
  g_assert_cmpuint (state->result, ==,
      cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (state->n_restores, >, 0);
  g_assert_cmpuint (state->n_malformed_restores, ==, 0);
  g_assert_cmpuint (state->n_rejected_transforms, ==, 1);
  g_assert_cmpuint (state->n_uncacheable_transforms, ==, 1);
  g_assert_cmpuint (state->n_transforms, ==, 2);
  g_assert_cmpuint (state->insn_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (state->callout_count, ==, state->insn_count);
  g_assert_cmphex (state->last_insn_address, !=, 0);
}

static guint32
run_cached_workload (const gchar * cache_dir,
                     GumStalkerTransformer * transformer,
                     GumEventSink * sink,
                     const GumMemoryRange * input)
{
  return run_workload (cache_dir, transformer, sink, input,
      CACHE_KEEP_JOURNAL);
}

static guint32
run_workload_keeping_images (const gchar * cache_dir,
                             GumStalkerTransformer * transformer,
                             GumEventSink * sink,
                             const GumMemoryRange * input)
{
  return run_workload (cache_dir, transformer, sink, input,
      CACHE_BUILD_IMAGES);
}

static guint32
run_workload (const gchar * cache_dir,
              GumStalkerTransformer * transformer,
              GumEventSink * sink,
              const GumMemoryRange * input,
              gsize journal_threshold)
{
  guint32 checksum;
  GumStalker * stalker;

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  gum_stalker_follow_me (stalker, transformer, sink);
  checksum = compress_and_checksum (input);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return checksum;
}

static guint32
run_workload_in_spans (const gchar * cache_dir,
                       gsize span_size,
                       guint32 preset,
                       GumStalkerTransformer * transformer,
                       GumStalkerObserver * observer,
                       const GumMemoryRange * input)
{
  return run_workload_in_spans_with_growth_limit (cache_dir, span_size, preset,
      transformer, observer, input, G_MAXSIZE);
}

static guint32
run_growing_workload_in_spans (const gchar * cache_dir,
                               gsize span_size,
                               guint32 preset,
                               GumStalkerTransformer * transformer,
                               const GumMemoryRange * input)
{
  return run_workload_in_spans_with_growth_limit (cache_dir, span_size, preset,
      transformer, NULL, input, 0);
}

static guint32
run_workload_in_spans_with_growth_limit (const gchar * cache_dir,
                                         gsize span_size,
                                         guint32 preset,
                                         GumStalkerTransformer * transformer,
                                         GumStalkerObserver * observer,
                                         const GumMemoryRange * input,
                                         gsize image_growth_limit)
{
  guint32 checksum;
  GumStalker * stalker;

  stalker = make_span_stalker (cache_dir, span_size);
  _gum_stalker_set_cache_image_growth_limit (stalker, image_growth_limit);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  checksum = compress_with_preset (input, preset);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return checksum;
}

static GumStalker *
make_span_stalker (const gchar * cache_dir,
                   gsize span_size)
{
  GumStalker * stalker;

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_code_range_size (stalker, TINY_CODE_RANGE_SIZE);
  _gum_stalker_set_cache_image_span_size (stalker, span_size);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  return stalker;
}

static void
resolve_workload_imports (const GumMemoryRange * input)
{
  compress_with_preset (input, CACHE_BASE_PRESET);
  compress_with_preset (input, CACHE_DELTA_PRESET);
}

static GumStalkerTransformer *
make_sealable_transformer (const gboolean * sealed)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (keep_unless_sealed,
      (gpointer) sealed, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner, "sealable",
      NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
keep_unless_sealed (GumStalkerIterator * iterator,
                    GumStalkerOutput * output,
                    gpointer user_data)
{
  const gboolean * sealed = user_data;

  if (*sealed)
    gum_stalker_iterator_mark_uncacheable (iterator);

  while (gum_stalker_iterator_next (iterator, NULL))
    gum_stalker_iterator_keep (iterator);
}

static gchar *
build_image_in_two_steps (const gchar * cache_dir,
                          gsize span_size,
                          const GumMemoryRange * input)
{
  guint n_transforms;
  GumStalkerTransformer * transformer;
  gchar * path, * base_path, * content;
  guint64 real_offset;
  gsize size;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, span_size,
      CACHE_BASE_PRESET, transformer, NULL, input), ==,
      compress_with_preset (input, CACHE_BASE_PRESET));
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  base_path = g_strconcat (path, ".base", NULL);
  g_assert_true (g_file_get_contents (path, &content, &size, NULL));
  test_util_set_file_contents (base_path, content, size);
  g_free (content);
  g_free (path);

  g_assert_cmpuint (run_growing_workload_in_spans (cache_dir, span_size,
      CACHE_DELTA_PRESET, transformer, input), ==,
      compress_with_preset (input, CACHE_DELTA_PRESET));
  g_object_unref (transformer);

  return base_path;
}

static void
build_image_in_one_step (const gchar * cache_dir,
                         gsize span_size,
                         const GumMemoryRange * input)
{
  guint n_transforms;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint32 base_checksum, delta_checksum;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  stalker = make_span_stalker (cache_dir, span_size);
  gum_stalker_follow_me (stalker, transformer, NULL);
  base_checksum = compress_with_preset (input, CACHE_BASE_PRESET);
  delta_checksum = compress_with_preset (input, CACHE_DELTA_PRESET);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (base_checksum, ==,
      compress_with_preset (input, CACHE_BASE_PRESET));
  g_assert_cmpuint (delta_checksum, ==,
      compress_with_preset (input, CACHE_DELTA_PRESET));
}

static guint
run_workload_presets_in_spans (const gchar * cache_dir,
                               gsize span_size,
                               GumStalkerTransformer * transformer,
                               GumStalkerObserver * observer,
                               const GumMemoryRange * input)
{
  GumTestStalkerObserver * test_observer = GUM_TEST_STALKER_OBSERVER (observer);

  test_observer->n_links_within_range = 0;
  g_assert_cmpuint (run_workload_in_spans (cache_dir, span_size,
      CACHE_BASE_PRESET, transformer, observer, input), ==,
      compress_with_preset (input, CACHE_BASE_PRESET));
  g_assert_cmpuint (run_workload_in_spans (cache_dir, span_size,
      CACHE_DELTA_PRESET, transformer, observer, input), ==,
      compress_with_preset (input, CACHE_DELTA_PRESET));

  return test_observer->n_links_within_range;
}

static void
assert_image_extends_base (const CacheImageView * image,
                           const CacheImageView * base)
{
  const guint32 stub_size = base->header->far_link_stub_size;
  guint i;

  g_assert_cmpuint (image->n_blocks, >, base->n_blocks);
  g_assert_cmpuint (image->n_spans, >=, base->n_spans);
  g_assert_cmpuint (image->n_link_stubs, >=, base->n_link_stubs);
  g_assert_cmpmem (image->header->helpers, sizeof (image->header->helpers),
      base->header->helpers, sizeof (base->header->helpers));

  for (i = 0; i != base->n_spans; i++)
  {
    const CacheImageSpan * span = &base->spans[i];

    g_assert_cmpuint (image->spans[i].code_offset, ==, span->code_offset);
    g_assert_cmpuint (image->spans[i].code_size, >=, span->code_size);
    g_assert_cmpmem (image->code + span->code_offset,
        base->header->helpers_size, base->code + span->code_offset,
        base->header->helpers_size);
  }

  for (i = 0; i != base->n_blocks; i++)
  {
    const CacheImageBlock * old = &base->blocks[i];
    const CacheImageBlock * cur = &image->blocks[i];

    g_assert_cmphex (cur->real_offset, ==, old->real_offset);
    g_assert_cmpuint (cur->code_offset, ==, old->code_offset);
    g_assert_cmpuint (cur->slow_offset, ==, old->slow_offset);
    g_assert_cmpmem (image->code + cur->code_offset, cur->code_size,
        base->code + old->code_offset, old->code_size);
    g_assert_cmpmem (image->code + cur->slow_offset, cur->slow_size,
        base->code + old->slow_offset, old->slow_size);
  }

  for (i = 0; i != base->n_link_stubs; i++)
  {
    const CacheImageLinkStub * stub = &base->link_stubs[i];
    guint j;

    for (j = 0; j != image->n_link_stubs; j++)
    {
      if (image->link_stubs[j].offset == stub->offset)
        break;
    }
    g_assert_cmpuint (j, !=, image->n_link_stubs);
    g_assert_cmpuint (image->link_stubs[j].target, ==, stub->target);
    g_assert_cmpmem (image->code + stub->offset, stub_size,
        base->code + stub->offset, stub_size);
  }
}

static guint
run_cached_cache_workload (const gchar * cache_dir,
                           GumStalkerTransformer * transformer,
                           GumEventSink * sink)
{
  return run_cache_workload (cache_dir, transformer, sink, CACHE_KEEP_JOURNAL);
}

static guint
run_cache_workload_from_image (const gchar * cache_dir,
                               GumStalkerTransformer * transformer,
                               GumEventSink * sink)
{
  remove_cache_records (cache_dir);

  return run_cache_workload_keeping_images (cache_dir, transformer, sink);
}

static guint
run_cache_workload_from_image_beside_peer (const gchar * cache_dir,
                                           GumStalkerTransformer * transformer,
                                           GumEventSink * sink)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  CachePeerRun run;
  guint n_peer_transforms;
  GumStalkerTransformer * peer_transformer;
  GumEventSink * peer_sink;
  GThread * thread;

  remove_cache_records (cache_dir);

  run.stalker = gum_stalker_new ();
  test_util_exclude_runner_code (run.stalker);
  _gum_stalker_set_cache_load_mode (run.stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (run.stalker, cache_dir, NULL));
  run.transformer = transformer;
  run.sink = sink;
  run.result = 0;

  n_peer_transforms = 0;
  peer_transformer = make_counting_transformer (&n_peer_transforms, TRUE);
  peer_sink = gum_fake_event_sink_new ();

  gum_stalker_follow_me (run.stalker, peer_transformer, peer_sink);
  cache_workload (iterations);
  thread = g_thread_new ("stalker-test-peer", run_cache_peer, &run);
  g_thread_join (thread);
  gum_stalker_unfollow_me (run.stalker);

  while (gum_stalker_garbage_collect (run.stalker))
    g_usleep (10000);
  g_object_unref (run.stalker);
  g_object_unref (peer_sink);
  g_object_unref (peer_transformer);

  return run.result;
}

static gpointer
run_cache_peer (gpointer data)
{
  CachePeerRun * run = data;

  run->result = follow_cache_workload (run->stalker, run->transformer,
      run->sink);

  return NULL;
}

static guint
run_cache_workload_keeping_images (const gchar * cache_dir,
                                   GumStalkerTransformer * transformer,
                                   GumEventSink * sink)
{
  return run_cache_workload (cache_dir, transformer, sink, CACHE_BUILD_IMAGES);
}

static guint
run_cache_workload (const gchar * cache_dir,
                    GumStalkerTransformer * transformer,
                    GumEventSink * sink,
                    gsize journal_threshold)
{
  guint result;
  GumStalker * stalker;

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  result = follow_cache_workload (stalker, transformer, sink);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return result;
}

GUM_NOINLINE static guint
follow_cache_workload (GumStalker * stalker,
                       GumStalkerTransformer * transformer,
                       GumEventSink * sink)
{
  guint result;

  gum_stalker_follow_me (stalker, transformer, sink);
  result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  gum_stalker_unfollow_me (stalker);

  return result;
}

static guint
run_observed_cache_workload (const gchar * cache_dir,
                             gsize journal_threshold,
                             GumStalkerTransformer * transformer,
                             GumStalkerObserver * observer,
                             const volatile guint64 * counter,
                             guint64 * n_counted)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  guint result;
  GumStalker * stalker;
  guint64 n_before;

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  n_before = *counter;
  result = cache_workload (iterations);
  *n_counted = *counter - n_before;
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return result;
}

static void
spin_loop_start (SpinLoop * self,
                 const gchar * cache_dir,
                 GumStalkerTransformer * transformer)
{
  self->stalker = gum_stalker_new ();
  test_util_exclude_runner_code (self->stalker);
  _gum_stalker_set_cache_load_mode (self->stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (self->stalker, cache_dir, NULL));
  self->transformer = transformer;

  self->thread_id = 0;
  self->stop = FALSE;
  self->rounds = 0;
  self->followed = FALSE;
  self->thread = g_thread_new ("stalker-test-spinner", run_spin_loop, self);
  while (self->thread_id == 0)
    g_thread_yield ();

  spin_loop_await_progress (self);
}

static void
spin_loop_await_progress (SpinLoop * self)
{
  guint target;
  gint64 deadline;

  target = self->rounds + 1000;
  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (self->rounds < target && g_get_monotonic_time () < deadline)
    g_usleep (1000);
  g_assert_cmpuint (self->rounds, >=, target);
}

static void
spin_loop_stop (SpinLoop * self)
{
  self->stop = TRUE;
  g_thread_join (self->thread);

  while (gum_stalker_garbage_collect (self->stalker))
    g_usleep (10000);
  g_object_unref (self->stalker);
}

static gpointer
run_spin_loop (gpointer data)
{
  SpinLoop * self = data;

  gum_stalker_follow_me (self->stalker, self->transformer, NULL);
  self->thread_id = gum_process_get_current_thread_id ();

  cache_spin (&self->stop, &self->rounds);

  self->followed = gum_stalker_is_following_me (self->stalker);
  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

STALKED_CODE static void
cache_spin (volatile gint * stop,
            volatile guint * rounds)
{
  (*rounds)++;

  do
    (*rounds)++;
  while (!*stop);
}

static void
test_cache_refollow (TestWaitKind kind)
{
  CacheRefollow refollow;
  CacheTestState first, second;

  cache_refollow_init (&refollow, kind);

  cache_refollow_follow (&refollow, &first);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_follow (&refollow, &second);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_finalize (&refollow);

  g_assert_cmpuint (first.insn_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (first.callout_count, ==, first.insn_count);
  g_assert_cmpuint (second.insn_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (second.callout_count, ==, second.insn_count);
}

static void
cache_refollow_init (CacheRefollow * self,
                     TestWaitKind kind)
{
  self->expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  self->cache_dir = make_cache_dir ();
  self->stalker = make_cache_stalker (self->cache_dir, CACHE_KEEP_JOURNAL);

  cache_test_state_init (&self->runtime_state);
  self->runtime = make_itrace_runtime (&self->runtime_state, &self->region);

  cache_worker_start (&self->worker, kind);
}

static void
cache_refollow_finalize (CacheRefollow * self)
{
  gint64 deadline;

  cache_worker_stop (&self->worker);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (self->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_false (gum_stalker_garbage_collect (self->stalker));
  g_object_unref (self->stalker);

  gum_memory_free (self->runtime, gum_query_page_size ());
  remove_cache_dir (self->cache_dir);
}

static void
cache_refollow_follow (CacheRefollow * self,
                       CacheTestState * state)
{
  GumStalkerTransformer * transformer;

  cache_test_state_init (state);
  state->bump_insn_count = self->runtime_state.bump_insn_count;
  state->count_callout = self->runtime_state.count_callout;

  transformer = make_itrace_transformer (state, &self->region,
      GUM_STALKER_USER_DATA_EMBEDDED);
  gum_stalker_follow (self->stalker, self->worker.loop.thread_id, transformer,
      NULL);
  g_object_unref (transformer);
}

static void
cache_refollow_serve (CacheRefollow * self)
{
  cache_worker_serve (&self->worker);
  g_assert_cmpuint (self->worker.result, ==, self->expected_result);
}

static void
cache_refollow_unfollow (CacheRefollow * self)
{
  test_util_await_thread_parked (self->worker.loop.thread_id);
  gum_stalker_unfollow (self->stalker, self->worker.loop.thread_id);
}

static void
cache_worker_start (CacheWorker * self,
                    TestWaitKind kind)
{
  wait_loop_init (&self->loop, kind);

  self->thread = g_thread_new ("stalker-test-worker", run_cache_worker, self);
  while (self->loop.thread_id == 0)
    g_thread_yield ();

  test_util_await_thread_parked (self->loop.thread_id);
}

static void
cache_worker_serve (CacheWorker * self)
{
  guint iterations;
  gint64 deadline;

  iterations = self->loop.iterations;

  wait_loop_wake (&self->loop);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (self->loop.iterations == iterations &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_cmpuint (self->loop.iterations, !=, iterations);
}

static void
cache_worker_stop (CacheWorker * self)
{
  self->loop.stop = TRUE;
  wait_loop_wake (&self->loop);
  g_thread_join (self->thread);

  wait_loop_clear (&self->loop);
}

static gpointer
run_cache_worker (gpointer data)
{
  CacheWorker * self = data;

  self->loop.thread_id = gum_process_get_current_thread_id ();

  serve_cache_workloads (self);

  return NULL;
}

STALKED_CODE static void
serve_cache_workloads (CacheWorker * self)
{
  while (TRUE)
  {
    wait_loop_wait (&self->loop);
    if (self->loop.stop)
      break;

    self->result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
    self->loop.iterations++;
  }
}

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

static guint64
run_exclusive_workload (const gchar * cache_dir,
                        gsize journal_threshold,
                        GumStalkerTransformer * transformer,
                        GumEventSink * sink,
                        guint32 abort)
{
  volatile guint iterations = EXCLUSIVE_WORKLOAD_ITERATIONS;
  guint64 result;
  GumStalker * stalker;

  stalker = make_cache_stalker (cache_dir, journal_threshold);

#ifndef HAVE_WINDOWS
  alarm (EXCLUSIVE_WORKLOAD_TIMEOUT);
#endif
  gum_stalker_follow_me (stalker, transformer, sink);
  result = exclusive_workload (iterations, abort);
  gum_stalker_unfollow_me (stalker);
#ifndef HAVE_WINDOWS
  alarm (0);
#endif

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return result;
}

#endif

STALKED_CODE static guint64
exclusive_workload (guint n,
                    guint32 abort)
{
  guint64 value = 0;
  guint i;

  for (i = 0; i != n; i++)
    exclusive_increment (&value, abort);

  return value;
}

#if defined (HAVE_I386) && defined (_MSC_VER)

# pragma section (".stalked$x", read, execute)

__declspec (allocate (".stalked$x"))
static const guint8 exclusive_increment_code[] = {
  0x48, 0x8b, 0x01,       /*    mov rax, [rcx]  */
  0xeb, 0x00,             /*    jmp 1f          */
  0x48, 0x83, 0xc0, 0x01, /* 1: add rax, 1      */
  0xeb, 0x00,             /*    jmp 2f          */
  0x85, 0xd2,             /* 2: test edx, edx   */
  0x75, 0x05,             /*    jnz 3f          */
  0x48, 0x89, 0x01,       /*    mov [rcx], rax  */
  0xeb, 0x01,             /*    jmp 4f          */
  0x90,                   /* 3: nop             */
  0xc3                    /* 4: ret             */
};

STALKED_CODE static void
exclusive_increment (guint64 * value,
                     guint32 abort)
{
  void (* increment) (guint64 * value, guint32 abort) =
      GUM_POINTER_TO_FUNCPTR (void (*) (guint64 *, guint32),
          exclusive_increment_code);

  increment (value, abort);
}

#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8

STALKED_CODE static void
exclusive_increment (guint64 * value,
                     guint32 abort)
{
  asm volatile (
      "movq (%%rdi), %%rax\n\t"
      "jmp 1f\n\t"
      "1:\n\t"
      "addq $1, %%rax\n\t"
      "jmp 2f\n\t"
      "2:\n\t"
      "testl %%esi, %%esi\n\t"
      "jnz 3f\n\t"
      "movq %%rax, (%%rdi)\n\t"
      "jmp 4f\n\t"
      "3:\n\t"
      "nop\n\t"
      "4:\n\t"
      :
      : "D" (value), "S" (abort)
      : "rax", "cc", "memory");
}

#elif defined (HAVE_I386)

STALKED_CODE static void
exclusive_increment (guint64 * value,
                     guint32 abort)
{
  asm volatile (
      "movl (%%edi), %%eax\n\t"
      "movl 4(%%edi), %%edx\n\t"
      "jmp 1f\n\t"
      "1:\n\t"
      "addl $1, %%eax\n\t"
      "adcl $0, %%edx\n\t"
      "jmp 2f\n\t"
      "2:\n\t"
      "testl %%esi, %%esi\n\t"
      "jnz 3f\n\t"
      "movl %%eax, (%%edi)\n\t"
      "movl %%edx, 4(%%edi)\n\t"
      "jmp 4f\n\t"
      "3:\n\t"
      "nop\n\t"
      "4:\n\t"
      :
      : "D" (value), "S" (abort)
      : "eax", "edx", "cc", "memory");
}

#elif defined (HAVE_ARM)

STALKED_CODE __attribute__ ((target ("arm"))) static void
exclusive_increment (guint64 * value,
                     guint32 abort)
{
  register guint64 * r0 asm ("r0") = value;
  register guint32 r1 asm ("r1") = abort;

  asm volatile (
      "1:\n\t"
      ".inst 0xe1b02f9f\n\t" /* ldrexd r2, r3, [r0]       */
      "b 2f\n\t"
      "2:\n\t"
#if G_BYTE_ORDER == G_LITTLE_ENDIAN
      "adds r2, r2, #1\n\t"
      "adc r3, r3, #0\n\t"
#else
      "adds r3, r3, #1\n\t"
      "adc r2, r2, #0\n\t"
#endif
      "b 3f\n\t"
      "3:\n\t"
      "cmp r1, #0\n\t"
      "bne 4f\n\t"
      ".inst 0xe1a0cf92\n\t" /* strexd r12, r2, r3, [r0] */
      "cmp r12, #0\n\t"
      "bne 1b\n\t"
      "b 5f\n\t"
      "4:\n\t"
      ".inst 0xf57ff01f\n\t" /* clrex                    */
      "5:\n\t"
      :
      : "r" (r0), "r" (r1)
      : "r2", "r3", "r12", "cc", "memory");
}

#elif defined (_MSC_VER)

# pragma section (".stalked$x", read, execute)

__declspec (allocate (".stalked$x"))
static const guint32 exclusive_increment_code[] = {
  GUINT32_TO_LE (0xc85f7c08), /* 1: ldxr x8, [x0]     */
  GUINT32_TO_LE (0x14000001), /*    b 2f              */
  GUINT32_TO_LE (0x91000508), /* 2: add x8, x8, #1    */
  GUINT32_TO_LE (0x14000001), /*    b 3f              */
  GUINT32_TO_LE (0x35000081), /* 3: cbnz w1, 4f       */
  GUINT32_TO_LE (0xc8097c08), /*    stxr w9, x8, [x0] */
  GUINT32_TO_LE (0x35ffff49), /*    cbnz w9, 1b       */
  GUINT32_TO_LE (0x14000002), /*    b 5f              */
  GUINT32_TO_LE (0xd5033f5f), /* 4: clrex             */
  GUINT32_TO_LE (0xd65f03c0)  /* 5: ret               */
};

STALKED_CODE static void
exclusive_increment (guint64 * value,
                     guint32 abort)
{
  void (* increment) (guint64 * value, guint32 abort) =
      GUM_POINTER_TO_FUNCPTR (void (*) (guint64 *, guint32),
          exclusive_increment_code);

  increment (value, abort);
}

#else

STALKED_CODE static void
exclusive_increment (guint64 * value,
                     guint32 abort)
{
  guint64 scratch;
  guint32 failed;

  asm volatile (
      "1:\n\t"
      "ldxr %0, [%2]\n\t"
      "b 2f\n\t"
      "2:\n\t"
      "add %0, %0, #1\n\t"
      "b 3f\n\t"
      "3:\n\t"
      "cbnz %w3, 4f\n\t"
      "stxr %w1, %0, [%2]\n\t"
      "cbnz %w1, 1b\n\t"
      "b 5f\n\t"
      "4:\n\t"
      "clrex\n\t"
      "5:\n\t"
      : "=&r" (scratch), "=&r" (failed)
      : "r" (value), "r" (abort)
      : "memory");
}

#endif

STALKED_CODE static guint
return_site_workload (guint n)
{
  static guint (* volatile leaf) (guint x) = return_site_leaf;
  guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
  {
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
  }

  return acc;
}

STALKED_CODE static guint
return_site_leaf (guint x)
{
  return x + 1;
}

STALKED_CODE static guint
indirect_branch_workload (guint n)
{
  static guint (* volatile leaves[]) (guint x) =
  {
    indirect_branch_add,
    indirect_branch_mul,
    indirect_branch_xor,
    indirect_branch_rotate,
  };
  const guint n_leaves = G_N_ELEMENTS (leaves);
  guint acc = 0;
  guint i;

  for (i = 0; i != n * n_leaves; i++)
  {
    acc = leaves[i % n_leaves] (acc);
    acc = indirect_branch_tail_call (leaves[(i + 1) % n_leaves], acc);
  }

  return acc;
}

STALKED_CODE static guint
indirect_branch_tail_call (guint (* leaf) (guint x),
                           guint x)
{
  return leaf (x);
}

STALKED_CODE static guint
indirect_branch_add (guint x)
{
  return x + 1;
}

STALKED_CODE static guint
indirect_branch_mul (guint x)
{
  return x * 3;
}

STALKED_CODE static guint
indirect_branch_xor (guint x)
{
  return x ^ 0x5a5a;
}

STALKED_CODE static guint
indirect_branch_rotate (guint x)
{
  return (x << 7) | (x >> 25);
}

#if defined (HAVE_ARM) && defined (HAVE_LINUX)

STALKED_CODE static guint
kuser_helper_workload (guint n)
{
  gpointer (* get_tls) (void) = GSIZE_TO_POINTER (0xffff0fe0);
  guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
  {
    acc = (acc * 3) + GPOINTER_TO_UINT (get_tls ());
    acc ^= GPOINTER_TO_UINT (kuser_get_tls_through_tail_jump ());
  }

  return acc;
}

STALKED_CODE __attribute__ ((naked)) static gpointer
kuser_get_tls_through_tail_jump (void)
{
  asm volatile (
      "mvn r3, #0xf000\n\t"
      "sub r3, r3, #0x1f\n\t"
      "bx r3\n\t");
}

#endif

static void
count_leaf_call (GumInvocationContext * ic,
                 gpointer user_data)
{
  guint * n_calls = user_data;

  (*n_calls)++;
}

static void
assert_cache_growth (goffset size_before,
                     goffset size_after,
                     guint n_transforms)
{
  if (n_transforms == 0)
    g_assert_cmpint (size_after, ==, size_before);
  else
    g_assert_cmpint (size_after - size_before, <=, size_before / 4);
}

static gchar *
make_cache_dir (void)
{
  return test_util_make_temp_dir ("gum-stalker-cache-XXXXXX");
}

static GumStalker *
make_cache_stalker (const gchar * cache_dir,
                    gsize journal_threshold)
{
  GumStalker * stalker;

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_cache_journal_threshold (stalker, journal_threshold);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  return stalker;
}

static void
remove_cache_dir (gchar * cache_dir)
{
  gchar ** names;
  guint i;

  names = test_util_list_dir (cache_dir);
  for (i = 0; names[i] != NULL; i++)
  {
    gchar * path = g_build_filename (cache_dir, names[i], NULL);

    remove_file_once_released (path);
    g_free (path);
  }
  g_strfreev (names);

  test_util_remove_temp_dir (cache_dir);
  g_free (cache_dir);
}

static void
remove_file_once_released (const gchar * path)
{
#ifdef HAVE_WINDOWS
  gint64 deadline;

  deadline = g_get_monotonic_time () + CACHE_FILE_RELEASE_TIMEOUT;

  while (g_unlink (path) != 0)
  {
    g_assert_cmpint (errno, ==, EACCES);
    g_assert_cmpint (g_get_monotonic_time (), <, deadline);
    g_usleep (1000);
  }
#else
  g_assert_cmpint (g_unlink (path), ==, 0);
#endif
}

static void
remove_cache_records (const gchar * cache_dir)
{
  remove_cache_files (cache_dir, CACHE_RECORDS_SUFFIX);
}

static void
clear_cache_dir (const gchar * cache_dir)
{
  remove_cache_files (cache_dir, "");
}

static gchar *
copy_cache_dir (const gchar * cache_dir)
{
  gchar * copy;
  GDir * dir;
  const gchar * name;

  copy = make_cache_dir ();

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * source_path, * target_path, * content;
    gsize size;

    source_path = g_build_filename (cache_dir, name, NULL);
    target_path = g_build_filename (copy, name, NULL);
    g_assert_true (g_file_get_contents (source_path, &content, &size, NULL));
    test_util_set_file_contents (target_path, content, size);
    g_free (content);
    g_free (target_path);
    g_free (source_path);
  }
  g_dir_close (dir);

  return copy;
}

static void
reverse_cache_journals (const gchar * cache_dir)
{
  GDir * dir;
  const gchar * name;
  guint n_journals;

  n_journals = 0;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;

    if (!g_str_has_suffix (name, CACHE_RECORDS_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    reverse_cache_journal (path);
    g_free (path);

    n_journals++;
  }
  g_dir_close (dir);

  g_assert_cmpuint (n_journals, >, 0);
}

static void
reverse_cache_journal (const gchar * path)
{
  gchar * contents;
  CacheRecordsHeader header;
  GPtrArray * records;
  GHashTable * keys;
  GByteArray * journal;
  GArray * index;
  CacheIndexHeader index_header;
  guint64 offset;
  guint i;

  g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
  memcpy (&header, contents, sizeof (header));

  records = g_ptr_array_new ();
  keys = g_hash_table_new (NULL, NULL);
  for (offset = sizeof (header); offset != header.committed_size; )
  {
    const CacheRecordHeader * record =
        (const CacheRecordHeader *) (contents + offset);

    if (record->magic == CACHE_RECORD_MAGIC)
    {
      g_assert_true (g_hash_table_add (keys, GSIZE_TO_POINTER (record->key)));
      g_ptr_array_add (records, (gpointer) record);
      offset += sizeof (CacheRecordHeader) + GUM_ALIGN_SIZE (record->size, 8);
    }
    else if (record->magic == CACHE_INDEX_MAGIC)
    {
      const CacheIndexHeader * index = (const CacheIndexHeader *) record;

      offset += sizeof (CacheIndexHeader) +
          (index->n_entries * sizeof (CacheIndexEntry));
    }
    else
    {
      g_assert_cmphex (record->magic, ==, 0);
      offset += sizeof (guint64);
    }
  }
  g_assert_cmpuint (records->len, >, 1);

  journal = g_byte_array_new ();
  g_byte_array_append (journal, (const guint8 *) &header, sizeof (header));
  index = g_array_new (FALSE, FALSE, sizeof (CacheIndexEntry));
  for (i = records->len; i != 0; i--)
  {
    const CacheRecordHeader * record = g_ptr_array_index (records, i - 1);
    CacheIndexEntry entry;

    entry.key = record->key;
    entry.position = journal->len;
    g_array_append_val (index, entry);

    g_byte_array_append (journal, (const guint8 *) record,
        sizeof (CacheRecordHeader) + GUM_ALIGN_SIZE (record->size, 8));
  }

  memset (&index_header, 0, sizeof (index_header));
  index_header.magic = CACHE_INDEX_MAGIC;
  index_header.n_entries = index->len;
  index_header.checksum = compute_cache_checksum (index->data,
      index->len * sizeof (CacheIndexEntry));

  header.last_index = journal->len;
  header.committed_size = header.last_index + sizeof (index_header) +
      (index->len * sizeof (CacheIndexEntry));
  memcpy (journal->data, &header, sizeof (header));
  g_byte_array_append (journal, (const guint8 *) &index_header,
      sizeof (index_header));
  g_byte_array_append (journal, (const guint8 *) index->data,
      index->len * sizeof (CacheIndexEntry));

  test_util_set_file_contents (path, (const gchar *) journal->data,
      journal->len);

  g_array_unref (index);
  g_byte_array_unref (journal);
  g_hash_table_unref (keys);
  g_ptr_array_unref (records);
  g_free (contents);
}

static void
remove_cache_files (const gchar * cache_dir,
                    const gchar * suffix)
{
  gchar ** names;
  guint i;

  names = test_util_list_dir (cache_dir);
  for (i = 0; names[i] != NULL; i++)
  {
    gchar * path;

    if (!g_str_has_suffix (names[i], suffix))
      continue;

    path = g_build_filename (cache_dir, names[i], NULL);
    remove_file_once_released (path);
    g_free (path);
  }
  g_strfreev (names);
}

static gboolean
is_current_cache_file (const gchar * cache_dir,
                       const gchar * name,
                       const gchar * suffix)
{
  gboolean current;
  gchar * prefix;
  guint64 generation;
  GDir * dir;
  const gchar * other;

  if (!parse_cache_file_name (name, suffix, &prefix, &generation))
    return FALSE;

  current = TRUE;

  dir = g_dir_open (cache_dir, 0, NULL);
  while (current && (other = g_dir_read_name (dir)) != NULL)
  {
    gchar * other_prefix;
    guint64 other_generation;

    if (!parse_cache_file_name (other, suffix, &other_prefix,
        &other_generation))
    {
      continue;
    }

    current = strcmp (other_prefix, prefix) != 0 ||
        other_generation <= generation;

    g_free (other_prefix);
  }
  g_dir_close (dir);

  g_free (prefix);

  return current;
}

static gboolean
parse_cache_file_name (const gchar * name,
                       const gchar * suffix,
                       gchar ** prefix,
                       guint64 * generation)
{
  const gchar * dot, * end;
  gchar * digits_end;

  if (!g_str_has_suffix (name, suffix))
    return FALSE;

  dot = strchr (name, '.');
  end = name + strlen (name) - strlen (suffix);
  if (dot == end)
    return FALSE;

  *generation = g_ascii_strtoull (dot + 1, &digits_end, 10);
  if (digits_end != end)
    return FALSE;

  *prefix = g_strndup (name, dot - name);

  return TRUE;
}

static gchar *
make_cache_file_key (const gchar * name)
{
  return g_strndup (name, strchr (name, '.') - name);
}

static gchar *
get_cache_file_prefix (const gchar * path)
{
  return g_strndup (path, strchr (strrchr (path, G_DIR_SEPARATOR), '.') - path);
}

static gchar *
make_cache_file_path (const gchar * prefix,
                      guint64 generation,
                      const gchar * suffix)
{
  return g_strdup_printf ("%s.%" G_GUINT64_FORMAT "%s", prefix, generation,
      suffix);
}

static void
make_blocker_dir (const gchar * path)
{
  gchar * entry;

#ifdef HAVE_QNX
  if (g_mkdir (path, 0700) != 0)
    g_assert_cmpint (errno, ==, ENOSYS);
#else
  g_assert_cmpint (g_mkdir (path, 0700), ==, 0);
#endif

  entry = g_build_filename (path, "entry", NULL);
  test_util_set_file_contents (entry, "", 0);
  g_free (entry);
}

static void
remove_blocker_dir (const gchar * path)
{
  gchar * entry;

  entry = g_build_filename (path, "entry", NULL);
  g_assert_cmpint (g_unlink (entry), ==, 0);
  g_free (entry);

  test_util_remove_temp_dir (path);
}

static guint
read_cache_head (const gchar * path,
                 CacheHeadSlot * current)
{
  guint current_index, i;
  gchar * contents;
  gsize size;

  g_assert_true (g_file_get_contents (path, &contents, &size, NULL));
  g_assert_cmpuint (size, >=, CACHE_HEAD_N_SLOTS * CACHE_HEAD_SLOT_STRIDE);

  current_index = CACHE_HEAD_N_SLOTS;
  for (i = 0; i != CACHE_HEAD_N_SLOTS; i++)
  {
    CacheHeadSlot slot;

    memcpy (&slot, contents + (i * CACHE_HEAD_SLOT_STRIDE), sizeof (slot));
    if (!cache_head_slot_is_valid (&slot))
      continue;

    if (current_index == CACHE_HEAD_N_SLOTS || slot.seq > current->seq)
    {
      *current = slot;
      current_index = i;
    }
  }
  g_assert_cmpuint (current_index, !=, CACHE_HEAD_N_SLOTS);

  g_free (contents);

  return current_index;
}

static void
set_cache_head (const gchar * path,
                guint64 generation,
                const guint8 * image_id)
{
  CacheHeadSlot slot;
  guint current_index;

  current_index = read_cache_head (path, &slot);

  slot.seq++;
  slot.generation = generation;
  slot.oldest_generation = MIN (slot.oldest_generation, generation);
  if (image_id != NULL)
    memcpy (slot.image_id, image_id, sizeof (slot.image_id));
  else
    memset (slot.image_id, 0, sizeof (slot.image_id));

  write_cache_head_slot (path, current_index ^ 1, &slot);
}

static void
write_cache_head_slot (const gchar * path,
                       guint index,
                       CacheHeadSlot * slot)
{
  slot->checksum = compute_cache_checksum (slot,
      G_STRUCT_OFFSET (CacheHeadSlot, checksum));

  write_file_at (path, index * CACHE_HEAD_SLOT_STRIDE, slot,
      sizeof (CacheHeadSlot));
}

static void
write_file_at (const gchar * path,
               goffset offset,
               gconstpointer data,
               gsize size)
{
  FILE * file;

  file = g_fopen (path, "r+b");
  g_assert_nonnull (file);
  g_assert_cmpint (fseek (file, offset, SEEK_SET), ==, 0);
  g_assert_cmpuint (fwrite (data, 1, size, file), ==, size);
  g_assert_cmpint (fclose (file), ==, 0);
}

static gboolean
cache_head_slot_is_valid (const CacheHeadSlot * slot)
{
  return slot->magic == CACHE_HEAD_MAGIC &&
      slot->version == CACHE_HEAD_VERSION &&
      slot->checksum == compute_cache_checksum (slot,
        G_STRUCT_OFFSET (CacheHeadSlot, checksum));
}

static guint64
compute_cache_checksum (gconstpointer data,
                        gsize size)
{
  const guint8 * cursor = data;
  const guint8 * end = cursor + size;
  guint64 hash = G_GUINT64_CONSTANT (0xcbf29ce484222325);
  const guint64 prime = G_GUINT64_CONSTANT (0x100000001b3);

  for (; end - cursor >= 8; cursor += 8)
  {
    guint64 word;

    memcpy (&word, cursor, sizeof (word));
    hash = (hash ^ word) * prime;
    hash ^= hash >> 29;
  }

  for (; cursor != end; cursor++)
    hash = (hash ^ *cursor) * prime;

  return hash ^ size;
}

static gchar *
find_cache_prefix (const gchar * cache_dir,
                   gconstpointer code)
{
  gchar * path, * prefix;
  guint64 real_offset;

  path = find_cache_image_with_code (cache_dir, code, &real_offset);
  prefix = get_cache_file_prefix (path);
  g_free (path);

  return prefix;
}

static guint64
read_cache_generation (const gchar * prefix)
{
  gchar * head_path;
  CacheHeadSlot slot;

  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  read_cache_head (head_path, &slot);
  g_free (head_path);

  return slot.generation;
}

static void
assert_cache_generation_exists (const gchar * prefix,
                                guint64 generation,
                                gboolean exists)
{
  gchar * image_path, * journal_path;

  image_path = make_cache_file_path (prefix, generation, CACHE_IMAGE_SUFFIX);
  journal_path = make_cache_file_path (prefix, generation,
      CACHE_RECORDS_SUFFIX);

  g_assert_true (g_file_test (image_path, G_FILE_TEST_EXISTS) == exists);
  g_assert_true (g_file_test (journal_path, G_FILE_TEST_EXISTS) == exists);

  g_free (journal_path);
  g_free (image_path);
}

static void
assert_cache_generation_superseded (const gchar * prefix,
                                    guint64 generation,
                                    guint64 oldest_generation,
                                    gboolean journal_still_mapped)
{
  gchar * directory, * image_path, * journal_path, * head_path;
  gboolean removal_is_immediate;
  CacheHeadSlot slot;

  directory = g_path_get_dirname (prefix);
  removal_is_immediate = cache_can_remove_mapped_files (directory);
  g_free (directory);

  if (removal_is_immediate)
  {
    assert_cache_generation_exists (prefix, generation, FALSE);
    return;
  }

  image_path = make_cache_file_path (prefix, generation, CACHE_IMAGE_SUFFIX);
  journal_path = make_cache_file_path (prefix, generation,
      CACHE_RECORDS_SUFFIX);
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);

  g_assert_true (g_file_test (image_path, G_FILE_TEST_EXISTS));
  g_assert_true (g_file_test (journal_path, G_FILE_TEST_EXISTS) ==
      journal_still_mapped);
  read_cache_head (head_path, &slot);
  g_assert_cmpuint (slot.oldest_generation, ==, oldest_generation);

  g_free (head_path);
  g_free (journal_path);
  g_free (image_path);
}

static gboolean
cache_can_remove_mapped_files (const gchar * directory)
{
  static gsize cached_result = 0;

  if (g_once_init_enter (&cached_result))
  {
    gchar * path;
    GMappedFile * file;
    gboolean removed;

    path = g_build_filename (directory, "mapped-file-removal-probe", NULL);
    test_util_set_file_contents (path, "probe", -1);

    file = g_mapped_file_new (path, FALSE, NULL);
    g_assert_nonnull (file);
    g_remove (path);
    removed = !g_file_test (path, G_FILE_TEST_EXISTS);
    g_mapped_file_unref (file);

    if (!removed)
      g_assert_cmpint (g_remove (path), ==, 0);
    g_free (path);

    g_once_init_leave (&cached_result, removed + 1);
  }

  return cached_result - 1;
}

static void
pad_current_cache_journal (const gchar * prefix)
{
  guint64 generation;
  gchar * image_path, * journal_path;
  GStatBuf st;

  generation = read_cache_generation (prefix);
  image_path = make_cache_file_path (prefix, generation, CACHE_IMAGE_SUFFIX);
  journal_path = make_cache_file_path (prefix, generation,
      CACHE_RECORDS_SUFFIX);

  g_assert_cmpint (g_stat (image_path, &st), ==, 0);
  pad_cache_journal (journal_path, st.st_size, 0);

  g_free (journal_path);
  g_free (image_path);
}

static void
damage_cache_head_slot (const gchar * path,
                        guint index)
{
  const goffset offset = (index * CACHE_HEAD_SLOT_STRIDE) +
      G_STRUCT_OFFSET (CacheHeadSlot, generation);
  guint8 value;

  read_file_at (path, offset, &value, sizeof (value));
  value ^= 0xff;
  write_file_at (path, offset, &value, sizeof (value));
}

static void
read_file_at (const gchar * path,
              goffset offset,
              gpointer buffer,
              gsize size)
{
  FILE * file;

  file = g_fopen (path, "rb");
  g_assert_nonnull (file);
  g_assert_cmpint (fseek (file, offset, SEEK_SET), ==, 0);
  g_assert_cmpuint (fread (buffer, 1, size, file), ==, size);
  g_assert_cmpint (fclose (file), ==, 0);
}

static goffset
tear_cache_journal (const gchar * path)
{
  CacheRecordsHeader header;
  guint8 garbage[4096];

  read_cache_journal_header (path, &header);
  memset (garbage, 0xa5, sizeof (garbage));

  write_file_at (path, header.committed_size, garbage, sizeof (garbage));

  return header.committed_size;
}

static guint
count_journal_records_after (const gchar * path,
                             goffset offset)
{
  CacheRecordsHeader header;
  GHashTable * keys;
  guint n;

  read_cache_journal_header (path, &header);
  keys = collect_cache_journal_keys (path, offset, header.committed_size);
  n = g_hash_table_size (keys);
  g_hash_table_unref (keys);

  return n;
}

static void
read_cache_journal_header (const gchar * path,
                           CacheRecordsHeader * header)
{
  read_file_at (path, 0, header, sizeof (CacheRecordsHeader));
}

static GHashTable *
collect_cache_journal_keys (const gchar * path,
                            guint64 start,
                            guint64 end)
{
  GHashTable * keys;
  gchar * contents;
  guint64 offset;

  keys = g_hash_table_new (NULL, NULL);

  g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));

  for (offset = start; offset != end; )
  {
    const CacheRecordHeader * record =
        (const CacheRecordHeader *) (contents + offset);

    if (record->magic == CACHE_RECORD_MAGIC)
    {
      g_hash_table_add (keys, GSIZE_TO_POINTER (record->key));
      offset += sizeof (CacheRecordHeader) + GUM_ALIGN_SIZE (record->size, 8);
    }
    else if (record->magic == CACHE_INDEX_MAGIC)
    {
      const CacheIndexHeader * index = (const CacheIndexHeader *) record;

      offset += sizeof (CacheIndexHeader) +
          (index->n_entries * sizeof (CacheIndexEntry));
    }
    else
    {
      g_assert_cmphex (record->magic, ==, 0);
      offset += sizeof (guint64);
    }
  }

  g_free (contents);

  return keys;
}

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

static GHashTable *
collect_cache_residue_keys (const gchar * path)
{
  CacheRecordsHeader header;

  read_cache_journal_header (path, &header);

  return collect_cache_journal_keys (path, sizeof (header),
      header.residue_size);
}

#endif

static GHashTable *
collect_cache_appended_keys (const gchar * path)
{
  CacheRecordsHeader header;

  read_cache_journal_header (path, &header);

  return collect_cache_journal_keys (path, header.residue_size,
      header.committed_size);
}

#ifdef GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS

static void
append_cache_record (const gchar * path,
                     guint64 key,
                     gconstpointer data,
                     gsize size)
{
  CacheRecordsHeader header;
  gchar * contents;
  CacheRecordHeader record;
  guint8 body[64];
  CacheIndexHeader index;
  CacheIndexEntry entry;
  guint64 index_position;

  g_assert_cmpuint (size, <=, sizeof (body));

  g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
  memcpy (&header, contents, sizeof (header));

  record.magic = CACHE_RECORD_MAGIC;
  record.size = size;
  record.key = key;
  record.checksum = compute_cache_checksum (data, size);
  memset (body, 0, sizeof (body));
  memcpy (body, data, size);

  entry.key = key;
  entry.position = header.committed_size;
  index_position = entry.position + sizeof (record) + GUM_ALIGN_SIZE (size, 8);

  memset (&index, 0, sizeof (index));
  index.magic = CACHE_INDEX_MAGIC;
  index.n_entries = 1;
  index.previous = header.last_index;
  if (header.last_index != 0)
  {
    index.depth = ((const CacheIndexHeader *)
        (contents + header.last_index))->depth + 1;
  }
  index.checksum = compute_cache_checksum (&entry, sizeof (entry));

  header.last_index = index_position;
  header.committed_size = index_position + sizeof (index) + sizeof (entry);

  write_file_at (path, entry.position, &record, sizeof (record));
  write_file_at (path, entry.position + sizeof (record), body,
      GUM_ALIGN_SIZE (size, 8));
  write_file_at (path, index_position, &index, sizeof (index));
  write_file_at (path, index_position + sizeof (index), &entry,
      sizeof (entry));
  write_file_at (path, 0, &header, sizeof (header));

  g_free (contents);
}

#endif

static void
test_unusable_head_image (CacheHeadDamageFunc damage)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second,
      n_transforms_third;
  GumStalkerTransformer * transformer;
  gchar * prefix;
  guint64 published;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  prefix = find_cache_prefix (cache_dir, cache_workload_leaf);
  published = read_cache_generation (prefix);
  damage (prefix);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);

  n_transforms_third = 0;
  transformer = make_counting_transformer (&n_transforms_third, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, >, n_transforms_first / 10);
  g_assert_cmpuint (n_transforms_third, <=, n_transforms_first / 10);

  g_free (prefix);
  remove_cache_dir (cache_dir);
}

static void
remove_current_cache_image (const gchar * prefix)
{
  gchar * path;

  path = make_cache_file_path (prefix, read_cache_generation (prefix),
      CACHE_IMAGE_SUFFIX);
  g_assert_cmpint (g_unlink (path), ==, 0);
  g_free (path);
}

static void
mismatch_current_cache_image_id (const gchar * prefix)
{
  gchar * head_path;
  guint8 bogus_id[16];

  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  memset (bogus_id, 0x5a, sizeof (bogus_id));
  set_cache_head (head_path, read_cache_generation (prefix), bogus_id);
  g_free (head_path);
}

static void
damage_cache_images (const gchar * cache_dir)
{
  guint n_damaged = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;
    const guint32 bogus_size = G_MAXUINT32 & ~0xfff;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    write_file_at (path, locate_cache_image_header (path) +
        G_STRUCT_OFFSET (CacheImageHeader,
          sections[CACHE_IMAGE_SECTION_CODE].size),
        &bogus_size, sizeof (bogus_size));
    g_free (path);

    n_damaged++;
  }
  g_dir_close (dir);

  g_assert_cmpuint (n_damaged, >, 0);
}

static goffset
locate_cache_image_header (const gchar * path)
{
  goffset offset;

  offset = locate_cache_image_table (path, "header", NULL);
  g_assert_cmpint (offset, !=, -1);

  return offset;
}

static goffset
locate_cache_image_table (const gchar * path,
                          const gchar * name,
                          gsize * size)
{
  goffset offset = -1;
  gchar * section_name;
#ifdef HAVE_DARWIN
  GumMachoModule * module;
  GumMachoSectionDetails details;

  section_name = g_strconcat ("__", name, NULL);
  module = load_cache_image (path);
  if (find_cache_image_section (module,
      (strcmp (name, "header") == 0) ? "__TEXT" : "__GUM_TABLES",
      section_name, &details))
  {
    offset = details.file_offset;
    if (size != NULL)
      *size = details.size;
  }
#else
  GumElfModule * module;
  GumElfSectionDetails details;

  section_name = g_strconcat (".gum.", name, NULL);
  module = load_cache_image (path);
  if (find_cache_image_section (module, section_name, &details))
  {
    offset = details.offset;
    if (size != NULL)
      *size = details.size;
  }
#endif
  g_object_unref (module);
  g_free (section_name);

  return offset;
}

static gchar *
find_cache_image_with_code (const gchar * cache_dir,
                            gconstpointer code,
                            guint64 * real_offset)
{
  gchar * found = NULL;
  GumAddress address;
  GumModule * module;
  GDir * dir;
  const gchar * name;

  address = GUM_ADDRESS (cache_code_start (code));
  module = gum_process_find_module_by_address (address);
  g_assert_nonnull (module);
  *real_offset = address - gum_module_get_range (module)->base_address;
  g_object_unref (module);

  dir = g_dir_open (cache_dir, 0, NULL);
  while (found == NULL && (name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;
    CacheImageView view;
    guint index;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    cache_image_view_open (&view, path);
    if (cache_image_view_find_block (&view, *real_offset, &index))
      found = g_steal_pointer (&path);
    cache_image_view_close (&view);
    g_free (path);
  }
  g_dir_close (dir);

  g_assert_nonnull (found);

  return found;
}

static void
run_late_link_workload (const gchar * cache_dir,
                        LateLinkRun * run)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  GumModule * module;
  GumStalkerTransformer * inner, * transformer;
  GumTestStalkerObserver * observer;
  GumEventSink * sink = NULL;
  GumStalker * stalker;
  DoorHammer hammer;
  guint i, n_invalidations_seen;
  guint n_transforms_before;
  guint64 n_static_branches_before;

  run->cache_dir = cache_dir;
  module = gum_process_find_module_by_address (
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload)));
  run->unit_base = gum_module_get_range (module)->base_address;
  g_object_unref (module);

  inner = gum_stalker_transformer_make_from_callback (
      leave_uncacheable_and_keep, run, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "leave-uncacheable-and-keep", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED,
      NULL, NULL, NULL);
  g_object_unref (inner);
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  if (run->compile_events)
  {
    sink = gum_fake_event_sink_new ();
    GUM_FAKE_EVENT_SINK (sink)->mask = GUM_COMPILE;
  }

  stalker = make_cache_stalker (cache_dir, CACHE_BUILD_IMAGES);

  gum_stalker_follow_me (stalker, transformer, sink);
  gum_stalker_set_observer (stalker, GUM_STALKER_OBSERVER (observer));
  run->result = cache_workload (iterations);
  if (run->midway != NULL)
    g_thread_join (g_thread_new ("stalker-test-midway", run->midway, run));
  if (run->invalidate_leaf)
    gum_stalker_invalidate (stalker, cache_workload_leaf);
  if (run->hammer_leaf)
  {
    start_door_hammer (&hammer, stalker);
    for (i = 0, n_invalidations_seen = 0;
        i < CACHE_DOOR_STRESS_PASSES ||
        n_invalidations_seen < CACHE_DOOR_STRESS_INVALIDATIONS;
        i++)
    {
      n_invalidations_seen = g_atomic_int_get (&hammer.n_invalidations);
      g_assert_cmpuint (cache_workload (iterations), ==, run->result);
    }
    stop_door_hammer (&hammer, run);
  }
  n_transforms_before = run->n_transforms;
  n_static_branches_before = observer->n_static_branches;
  run->result = cache_workload (iterations);
  run->n_second_pass_transforms = run->n_transforms - n_transforms_before;
  run->n_second_pass_static_branches =
      observer->n_static_branches - n_static_branches_before;
  gum_stalker_deactivate (stalker);
  _gum_stalker_enumerate_current_cache_spans (inspect_cache_span, run);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);
  free_cache_span_snapshots (run);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_clear_object (&sink);
  g_object_unref (observer);
  g_object_unref (transformer);
}

static void
start_door_hammer (DoorHammer * hammer,
                   GumStalker * stalker)
{
  hammer->stalker = stalker;
  hammer->target = gum_process_get_current_thread_id ();
  hammer->stop = FALSE;
  hammer->n_invalidations = 0;
  hammer->gate_visits_before = _gum_stalker_get_entry_gate_visits (stalker);
  hammer->thread =
      g_thread_new ("stalker-test-door-hammer", hammer_leaf, hammer);
}

static gpointer
hammer_leaf (gpointer data)
{
  DoorHammer * hammer = data;

  while (!g_atomic_int_get (&hammer->stop))
  {
    gum_stalker_invalidate_for_thread (hammer->stalker, hammer->target,
        cache_workload_leaf);
    g_atomic_int_inc (&hammer->n_invalidations);
    g_thread_yield ();
  }

  return NULL;
}

static void
stop_door_hammer (DoorHammer * hammer,
                  LateLinkRun * run)
{
  g_atomic_int_set (&hammer->stop, TRUE);
  g_thread_join (hammer->thread);

  run->n_hammer_invalidations = hammer->n_invalidations;
  run->n_hammer_gate_visits = _gum_stalker_get_entry_gate_visits (
      hammer->stalker) - hammer->gate_visits_before;
}

static void
leave_uncacheable_and_keep (GumStalkerIterator * iterator,
                            GumStalkerOutput * output,
                            gpointer user_data)
{
  LateLinkRun * run = user_data;
  const cs_insn * insn;
  gboolean is_first = TRUE;

  run->n_transforms++;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first && !run->cache_everything &&
        GSIZE_TO_POINTER (insn->address) ==
        cache_code_start (cache_workload_uncacheable))
    {
      run->n_uncacheable_transforms++;
      gum_stalker_iterator_mark_uncacheable (iterator);
      if (run->view != NULL)
      {
        gum_stalker_iterator_put_callout (iterator, snapshot_cache_spans, run,
            NULL);
      }
    }
    is_first = FALSE;

    gum_stalker_iterator_keep (iterator);
  }
}

static void
snapshot_cache_spans (GumCpuContext * cpu_context,
                      gpointer user_data)
{
  LateLinkRun * run = user_data;

  if (run->snapshots != NULL)
    return;

  run->snapshots = g_array_new (FALSE, FALSE, sizeof (CacheSpanSnapshot));
  _gum_stalker_enumerate_current_cache_spans (snapshot_cache_span, run);
}

static gboolean
snapshot_cache_span (const GumStalkerCacheSpanDetails * details,
                     gpointer user_data)
{
  LateLinkRun * run = user_data;
  CacheSpanSnapshot snapshot;

  if (details->unit_base != run->unit_base)
    return TRUE;

  snapshot.code = details->code;
  snapshot.copy = g_memdup2 (details->code, details->size);
  g_array_append_val (run->snapshots, snapshot);

  return TRUE;
}

static gboolean
inspect_cache_span (const GumStalkerCacheSpanDetails * details,
                    gpointer user_data)
{
  LateLinkRun * run = user_data;

  if (details->unit_base != run->unit_base)
    return TRUE;

  if (run->n_spans == 0)
    run->first_code = details->code;
  run->n_spans++;
  if (details->mapped)
    run->n_mapped_spans++;

  if (run->view != NULL)
    compare_cache_span_with_file (details, run);

  return TRUE;
}

static void
compare_cache_span_with_file (const GumStalkerCacheSpanDetails * details,
                              LateLinkRun * run)
{
  const CacheImageView * view = run->view;
  const guint32 page_size = view->header->page_size;
  const guint8 * snapshot;
  guint32 offset;

  snapshot = find_cache_span_snapshot (run, details->code);

  for (offset = 0; offset != details->size; offset += page_size)
  {
    const guint32 location = details->code_offset + offset;
    const guint32 * loaded, * file, * placed;
    guint i;

    if (cache_image_view_has_data_at (view, location, page_size))
      continue;
    run->n_code_pages++;

    loaded = (const guint32 *) ((const guint8 *) details->code + offset);
    if (details->mapped && count_private_pages (loaded, page_size) != 0)
      run->n_private_code_pages++;

    file = (const guint32 *) (view->code + location);
    placed = (const guint32 *) (snapshot + offset);
    for (i = 0; i != page_size / sizeof (guint32); i++)
    {
      if (cache_image_view_has_data_at (view, location + (i * 4), 4))
      {
        if (loaded[i] != placed[i])
          run->n_differing_data_words++;
      }
      else if (loaded[i] != file[i])
      {
        run->n_differing_words++;
      }
    }
  }
}

static const guint8 *
find_cache_span_snapshot (LateLinkRun * run,
                          gconstpointer code)
{
  guint i;

  g_assert_nonnull (run->snapshots);

  for (i = 0; i != run->snapshots->len; i++)
  {
    const CacheSpanSnapshot * snapshot =
        &g_array_index (run->snapshots, CacheSpanSnapshot, i);

    if (snapshot->code == code)
      return snapshot->copy;
  }

  g_assert_not_reached ();
  return NULL;
}

static void
free_cache_span_snapshots (LateLinkRun * run)
{
  guint i;

  if (run->snapshots == NULL)
    return;

  for (i = 0; i != run->snapshots->len; i++)
    g_free (g_array_index (run->snapshots, CacheSpanSnapshot, i).copy);
  g_array_free (run->snapshots, TRUE);
  run->snapshots = NULL;
}

#if defined (HAVE_WINDOWS)

static guint
count_private_pages (gconstpointer start,
                     gsize size)
{
  guint n = 0;
  const gsize page_size = gum_query_page_size ();
  BOOL (WINAPI * query_working_set_ex) (HANDLE process, PVOID pv, DWORD cb);
  gsize offset;

  query_working_set_ex = GSIZE_TO_POINTER (GetProcAddress (
      GetModuleHandleW (L"psapi.dll"), "QueryWorkingSetEx"));

  for (offset = 0; offset != size; offset += page_size)
  {
    PSAPI_WORKING_SET_EX_INFORMATION page;

    page.VirtualAddress = (guint8 *) start + offset;
    g_assert_true (query_working_set_ex (GetCurrentProcess (), &page,
        sizeof (page)));
    if (page.VirtualAttributes.Valid && !page.VirtualAttributes.Shared)
      n++;
  }

  return n;
}

#elif defined (HAVE_DARWIN)

static guint
count_private_pages (gconstpointer start,
                     gsize size)
{
  guint n = 0;
  const gsize page_size = gum_query_page_size ();
  gchar * vec;
  gsize i;

  vec = g_malloc (size / page_size);
  g_assert_cmpint (mincore ((gpointer) start, size, vec), ==, 0);

  for (i = 0; i != size / page_size; i++)
  {
    if ((vec[i] & MINCORE_INCORE) != 0 && (vec[i] & MINCORE_ANONYMOUS) != 0)
      n++;
  }

  g_free (vec);

  return n;
}

#elif defined (HAVE_FREEBSD)

static guint
count_private_pages (gconstpointer start,
                     gsize size)
{
  PrivatePageCount count;

  count.start = GUM_ADDRESS (start);
  count.end = count.start + size;
  count.page_size = gum_query_page_size ();
  count.n = 0;

  _gum_freebsd_enumerate_vm_entries (getpid (),
      count_private_pages_in_vm_entry, &count);

  return count.n;
}

static gboolean
count_private_pages_in_vm_entry (const struct kinfo_vmentry * entry,
                                 gpointer user_data)
{
  PrivatePageCount * count = user_data;
  GumAddress start, end;

  start = MAX (entry->kve_start, count->start);
  end = MIN (entry->kve_end, count->end);
  if (start < end && (entry->kve_flags & KVME_FLAG_COW) != 0 &&
      (entry->kve_flags & KVME_FLAG_NEEDS_COPY) == 0)
  {
    count->n += (end - start) / count->page_size;
  }

  return entry->kve_end < count->end;
}

#else

static guint
count_private_pages (gconstpointer start,
                     gsize size)
{
  guint n = 0;
  const gsize page_size = gum_query_page_size ();
  gint fd;
  gsize offset;

  fd = open ("/proc/self/pagemap", O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  for (offset = 0; offset != size; offset += page_size)
  {
    guint64 entry;

    g_assert_cmpint (pread (fd, &entry, sizeof (entry),
        (GPOINTER_TO_SIZE (start) + offset) / page_size * sizeof (entry)), ==,
        sizeof (entry));
    if ((entry & PAGEMAP_PRESENT) != 0 && (entry & PAGEMAP_FILE) == 0)
      n++;
  }

  close (fd);

  return n;
}

#endif

static gboolean
cache_spans_should_map (const gchar * cache_dir)
{
  return cache_image_code_may_be_mapped () &&
      cache_load_mode == GUM_STALKER_CACHE_LOAD_AUTOMATIC &&
      16384 % gum_query_page_size () == 0 &&
      probe_private_executable_mapping (cache_dir) &&
      swapped_code_pages_are_seen ();
}

static gboolean
cache_image_code_may_be_mapped (void)
{
#ifdef CACHE_IMAGE_CODE_HOLDS_SLOTS
  return FALSE;
#else
  return TRUE;
#endif
}

#if defined (HAVE_WINDOWS)

static gboolean
probe_private_executable_mapping (const gchar * cache_dir)
{
  gboolean mapped;
  const gsize size = 16384;
  gchar * path, * content;
  WCHAR * wide_path;
  HANDLE file, mapping;
  gpointer view;

  path = g_build_filename (cache_dir, "probe", NULL);
  content = g_malloc0 (size);
  test_util_set_file_contents (path, content, size);
  g_free (content);

  wide_path = g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  file = CreateFileW (wide_path, GENERIC_READ | GENERIC_EXECUTE,
      FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  g_free (wide_path);
  g_assert_true (file != INVALID_HANDLE_VALUE);

  mapping = CreateFileMappingW (file, NULL, PAGE_EXECUTE_WRITECOPY, 0, 0,
      NULL);
  view = (mapping != NULL)
      ? MapViewOfFile (mapping, FILE_MAP_COPY | FILE_MAP_EXECUTE, 0, 0, size)
      : NULL;
  mapped = view != NULL;

  if (mapped)
    UnmapViewOfFile (view);
  if (mapping != NULL)
    CloseHandle (mapping);
  CloseHandle (file);

  g_assert_cmpint (g_unlink (path), ==, 0);
  g_free (path);

  return mapped;
}

#elif defined (HAVE_DARWIN)

static gboolean
probe_private_executable_mapping (const gchar * cache_dir)
{
  gboolean mapped;
  const gsize size = gum_query_page_size ();
  GumModule * module;
  gint fd;
  gpointer view;

  module = gum_process_get_main_module ();
  fd = open (gum_module_get_path (module), O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  view = mmap (NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
  g_assert_true (view != MAP_FAILED);

  mapped = mprotect (view, size, PROT_READ | PROT_EXEC) == 0;

  munmap (view, size);
  close (fd);

  return mapped;
}

#else

static gboolean
probe_private_executable_mapping (const gchar * cache_dir)
{
  gboolean mapped;
  const gsize size = 16384;
  gchar * path, * content;
  gint fd;
  gpointer view;

  path = g_build_filename (cache_dir, "probe", NULL);
  content = g_malloc0 (size);
  test_util_set_file_contents (path, content, size);
  g_free (content);

  fd = open (path, O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  view = mmap (NULL, size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
  mapped = view != MAP_FAILED;

  if (mapped)
    munmap (view, size);
  close (fd);

  g_assert_cmpint (g_unlink (path), ==, 0);
  g_free (path);

  return mapped;
}

#endif

static gboolean
swapped_code_pages_are_seen (void)
{
#if defined (HAVE_DARWIN) && defined (HAVE_I386)
  int translated = 0;
  size_t size = sizeof (translated);

  if (sysctlbyname ("sysctl.proc_translated", &translated, &size, NULL, 0) != 0)
    return TRUE;

  return translated == 0;
#else
  return TRUE;
#endif
}

static gpointer
run_peer_late_link_workload (gpointer data)
{
  LateLinkRun * run = data;

  run_late_link_workload (run->cache_dir, run->peer);

  return NULL;
}

static gpointer
run_peer_map_helper (gpointer data)
{
  LateLinkRun * run = data;
  LateLinkRun * peer = run->peer;
  gchar ** envp;
  gchar * output;
  const gchar * line;

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_MAP_ENV, run->cache_dir, TRUE);

  output = run_test_helper ("/Core/Stalker/Cache/cache_map_helper", envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, CACHE_MAP_HELPER_RESULT_FORMAT,
      &peer->result, &peer->n_spans, &peer->n_mapped_spans), ==, 3);

  g_free (output);
  g_strfreev (envp);

  return NULL;
}

static gpointer
replace_cache_generation (gpointer data)
{
  LateLinkRun * run = data;

  pad_current_cache_journal (run->prefix);
  run_late_link_workload (run->cache_dir, run->peer);
  run->generation_after_midway = read_cache_generation (run->prefix);

  return NULL;
}

static void
run_when_copying (CacheTestFunc func,
                  TestCacheFixture * fixture,
                  gconstpointer data)
{
  cache_load_mode = GUM_STALKER_CACHE_LOAD_COPY;
  func (fixture, data);
  cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;
}

static guint64
build_far_exclusive_image (const gchar * cache_dir,
                           guint32 abort)
{
  volatile guint iterations = EXCLUSIVE_WORKLOAD_ITERATIONS;
  guint64 result;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  stalker = make_far_stalker (cache_dir);

  gum_stalker_follow_me (stalker, transformer, NULL);
  result = exclusive_workload (iterations, abort);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  return result;
}

static void
assert_far_exclusive_run (const FarExclusiveRun * run,
                          const gchar * cache_dir)
{
  guint i;

  for (i = 0; i != G_N_ELEMENTS (run->results); i++)
    g_assert_cmpuint (run->results[i], ==, EXCLUSIVE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (run->gate_visits_before_last_pass, >, 0);
  g_assert_cmpuint (run->gate_visits_in_last_pass, ==, 0);
  g_assert_cmpuint (run->n_spans, >, 0);
  g_assert_cmpuint (run->n_mapped_spans, ==,
      cache_spans_should_map (cache_dir) ? run->n_spans : 0);
}

static void
run_far_exclusive_workload (const gchar * cache_dir,
                            FarExclusiveRun * run)
{
  volatile guint iterations = EXCLUSIVE_WORKLOAD_ITERATIONS;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  gpointer add_block;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  stalker = make_far_stalker (cache_dir);
  add_block = find_exclusive_add_block ();

#ifndef HAVE_WINDOWS
  alarm (EXCLUSIVE_WORKLOAD_TIMEOUT);
#endif
  gum_stalker_follow_me (stalker, transformer, NULL);
  run->results[0] = exclusive_workload (iterations, FALSE);
  if (run->invalidate)
    gum_stalker_invalidate (stalker, add_block);
  run->results[1] = exclusive_workload (iterations, FALSE);
  run->gate_visits_before_last_pass =
      _gum_stalker_get_entry_gate_visits (stalker);
  run->results[2] = exclusive_workload (iterations, FALSE);
  gum_stalker_deactivate (stalker);
  run->gate_visits_in_last_pass =
      _gum_stalker_get_entry_gate_visits (stalker) -
      run->gate_visits_before_last_pass;
  _gum_stalker_enumerate_current_cache_spans (count_far_cache_span, run);
  gum_stalker_unfollow_me (stalker);
#ifndef HAVE_WINDOWS
  alarm (0);
#endif

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);
}

static gboolean
count_far_cache_span (const GumStalkerCacheSpanDetails * details,
                      gpointer user_data)
{
  FarExclusiveRun * run = user_data;

  run->n_spans++;
  if (details->mapped)
    run->n_mapped_spans++;

  return TRUE;
}

static gpointer
find_exclusive_add_block (void)
{
#if defined (HAVE_I386) && defined (_MSC_VER)
  return (gpointer) (exclusive_increment_code + 5);
#elif defined (HAVE_I386)
# if GLIB_SIZEOF_VOID_P == 8
  const guint8 load[] = { 0x48, 0x8b, 0x07, 0xeb, 0x00 };
# else
  const guint8 load[] = { 0x8b, 0x07, 0x8b, 0x57, 0x04, 0xeb, 0x00 };
# endif
  const guint8 * code;
  guint i;

  code = GUM_FUNCPTR_TO_POINTER (exclusive_increment);

  for (i = 0; memcmp (code + i, load, sizeof (load)) != 0; i++)
    ;

  return (gpointer) (code + i + sizeof (load));
#elif defined (HAVE_ARM64)
  const guint32 * code;
  guint i;

# ifdef _MSC_VER
  code = exclusive_increment_code;
# else
  code = gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (exclusive_increment));
# endif

  for (i = 0; (GUINT32_FROM_LE (code[i]) & 0xfffffc00) != 0xc85f7c00; i++)
    ;

  return (gpointer) &code[i + 2];
#elif defined (HAVE_ARM)
  const guint32 * code;
  guint i;

  code = GUM_FUNCPTR_TO_POINTER (exclusive_increment);

  for (i = 0; (GUINT32_FROM_LE (code[i]) & 0x0ff00fff) != 0x01b00f9f; i++)
    ;

  return (gpointer) &code[i + 2];
#endif
}

static GumStalker *
make_far_stalker (const gchar * cache_dir)
{
  GumStalker * stalker;

  stalker = make_span_stalker (cache_dir, CACHE_IMAGE_SPAN_SIZE);
  _gum_stalker_set_cache_journal_threshold (stalker, CACHE_BUILD_IMAGES);
  _gum_stalker_set_entry_reach (stalker, CACHE_FAR_ENTRY_REACH);

  return stalker;
}

static void
build_image_with_diverted_leaf (const gchar * cache_dir,
                                InvalidationTestState * state)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  gchar * path, * prefix, * head_path, * journal_path;
  guint64 real_offset;
  CacheHeadSlot published;
  GStatBuf st;
  CacheImageView view;
  guint i, old_index, new_index;

  transformer = make_marking_transformer (state);

  stalker = make_far_stalker (cache_dir);
  gum_stalker_follow_me (stalker, transformer, NULL);
  cache_workload (iterations);
  gum_stalker_unfollow_me (stalker);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  prefix = get_cache_file_prefix (path);
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  read_cache_head (head_path, &published);
  set_cache_head (head_path, 0, NULL);
  journal_path = make_cache_file_path (prefix, published.generation,
      CACHE_RECORDS_SUFFIX);
  g_assert_cmpint (g_stat (path, &st), ==, 0);
  pad_cache_journal (journal_path, st.st_size, 0);
  g_free (journal_path);
  g_free (path);

  state->mark_leaf = TRUE;
  stalker = make_far_stalker (cache_dir);
  gum_stalker_follow_me (stalker, transformer, NULL);
  cache_workload (iterations);
  gum_stalker_unfollow_me (stalker);
  set_cache_head (head_path, published.generation, published.image_id);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  g_object_unref (transformer);
  g_free (head_path);
  g_free (prefix);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  g_assert_cmpuint (cache_image_view_count_dead_blocks (&view), ==, 1);
  old_index = G_MAXUINT;
  new_index = G_MAXUINT;
  for (i = 0; i != view.n_blocks; i++)
  {
    if (view.blocks[i].real_offset != real_offset)
      continue;
    if ((view.blocks[i].flags & CACHE_IMAGE_BLOCK_DEAD) != 0)
      old_index = i;
    else
      new_index = i;
  }
  g_assert_cmpuint (old_index, !=, G_MAXUINT);
  g_assert_cmpuint (new_index, !=, G_MAXUINT);
  g_assert_cmpuint (cache_image_view_count_links_to (&view, old_index), >, 0);
  cache_image_view_close (&view);
  g_free (path);
}

static void
cache_image_view_open (CacheImageView * self,
                       const gchar * path)
{
  memset (self, 0, sizeof (CacheImageView));

  g_assert_true (g_file_get_contents (path, &self->content, NULL, NULL));

  self->blocks = cache_image_view_read_table (self, path, "blocks",
      sizeof (CacheImageBlock), &self->n_blocks);
  self->blocks_offset = locate_cache_image_table (path, "blocks", NULL);
  self->lookup = cache_image_view_read_table (self, path, "lookup",
      sizeof (CacheImageLookupEntry), &self->n_lookup_entries);
  self->spans = cache_image_view_read_table (self, path, "spans",
      sizeof (CacheImageSpan), &self->n_spans);
  self->data_groups = cache_image_view_read_table (self, path, "data_groups",
      sizeof (CacheImageDataGroup), &self->n_data_groups);
  self->links = cache_image_view_read_table (self, path, "links",
      sizeof (CacheImageLink), &self->n_links);
  self->late_links = cache_image_view_read_table (self, path, "late_links",
      sizeof (CacheImageLateLink), &self->n_late_links);
  self->link_stubs = cache_image_view_read_table (self, path, "link_stubs",
      sizeof (CacheImageLinkStub), &self->n_link_stubs);
  self->data_runs = cache_image_view_read_table (self, path, "data_runs",
      sizeof (CacheImageDataRun), &self->n_data_runs);
  self->slot_groups = cache_image_view_read_table (self, path, "slot_groups",
      sizeof (CacheImageSlotGroup), &self->n_slot_groups);
  self->slots = cache_image_view_read_table (self, path, "slots",
      sizeof (guint32), &self->n_slots);
  self->manifest = cache_image_view_read_table (self, path, "manifest",
      sizeof (CacheManifestEntry), &self->n_manifest_entries);
  self->header = (const CacheImageHeader *)
      (self->content + locate_cache_image_header (path));
  self->code = (const guint8 *) self->header +
      self->header->sections[CACHE_IMAGE_SECTION_CODE].offset;
}

static gconstpointer
cache_image_view_read_table (CacheImageView * self,
                             const gchar * path,
                             const gchar * name,
                             gsize element_size,
                             guint * n_elements)
{
  goffset offset;
  gsize size;

  offset = locate_cache_image_table (path, name, &size);
  if (offset == -1)
  {
    *n_elements = 0;
    return NULL;
  }

  *n_elements = size / element_size;

  return self->content + offset;
}

static void
cache_image_view_close (CacheImageView * self)
{
  g_free (self->content);
}

static gboolean
cache_image_view_find_block (const CacheImageView * self,
                             guint64 real_offset,
                             guint * index)
{
  guint i;

  for (i = 0; i != self->n_lookup_entries; i++)
  {
    if (self->lookup[i].real_offset == real_offset)
    {
      *index = self->lookup[i].block;
      return TRUE;
    }
  }

  return FALSE;
}

static guint64
cache_image_late_link_get_real_offset (const CacheImageLateLink * link)
{
  GumExecBlockFlags mode;

  return _gum_stalker_decode_code_address (link->target_offset, &mode);
}

static gsize
find_cache_image_page (const CacheImageView * view,
                       gconstpointer function,
                       GumAddress unit_base)
{
  guint index;

  g_assert_true (cache_image_view_find_block (view,
      GUM_ADDRESS (cache_code_start (function)) - unit_base,
      &index));

  return view->blocks[index].code_offset / gum_query_page_size ();
}

static gboolean
function_runs_on_cache_image_page (const CacheImageView * view,
                                   gconstpointer function,
                                   GumAddress unit_base,
                                   gsize page)
{
  guint64 start, end, leaf;
  guint index, i;

  start = GUM_ADDRESS (cache_code_start (function)) - unit_base;
  leaf = GUM_ADDRESS (cache_code_start (cache_workload_leaf)) - unit_base;

  end = start;
  while (cache_image_view_find_block (view, end, &index))
    end = view->blocks[index].real_offset + view->blocks[index].real_size;

  for (i = 0; i != view->n_blocks; i++)
  {
    const CacheImageBlock * block = &view->blocks[i];

    if (block->real_offset >= start && block->real_offset < end &&
        block->real_offset != leaf &&
        block->code_offset / gum_query_page_size () == page)
    {
      return TRUE;
    }
  }

  return FALSE;
}

static guint
cache_image_view_count_dead_blocks (const CacheImageView * self)
{
  guint n, i;

  n = 0;
  for (i = 0; i != self->n_blocks; i++)
  {
    if ((self->blocks[i].flags & CACHE_IMAGE_BLOCK_DEAD) != 0)
      n++;
  }

  return n;
}

static guint
cache_image_view_count_links_to (const CacheImageView * self,
                                 guint target)
{
  guint n, i;

  n = 0;
  for (i = 0; i != self->n_links; i++)
  {
    if (self->links[i].target == target)
      n++;
  }

  return n;
}

static guint
cache_image_view_count_unresolved_late_links (const CacheImageView * self)
{
  guint n, i;

  n = 0;
  for (i = 0; i != self->n_late_links; i++)
  {
    if (self->late_links[i].target == G_MAXUINT32)
      n++;
  }

  return n;
}

static gboolean
cache_image_view_has_data_at (const CacheImageView * self,
                              guint32 location,
                              guint32 size)
{
  guint i;

  for (i = 0; i != self->n_spans; i++)
  {
    if (cache_image_view_span_has_data_at (self, i, location, size))
      return TRUE;
  }

  return FALSE;
}

static gboolean
cache_image_view_span_has_data_at (const CacheImageView * self,
                                   guint span,
                                   guint32 location,
                                   guint32 size)
{
  const CacheImageSpan * entry = &self->spans[span];
  guint i;

  for (i = 0; i != entry->n_data_runs; i++)
  {
    const CacheImageDataRun * run = &self->data_runs[entry->first_data_run + i];

    if (location >= run->offset && location + size <= run->offset + run->size)
      return TRUE;
  }

  return FALSE;
}

static guint32
cache_image_view_find_stub_literal (const CacheImageView * self,
                                    guint32 stub)
{
#if defined (HAVE_I386)
  const guint8 mov_rcx_rip[] = { 0x48, 0x8b, 0x0d };
  guint32 reference;
  gint32 distance;

  reference = stub;
  while (memcmp (self->code + reference, mov_rcx_rip,
      sizeof (mov_rcx_rip)) != 0)
  {
    reference++;
  }
  reference += sizeof (mov_rcx_rip);
  memcpy (&distance, self->code + reference, sizeof (distance));

  return reference + sizeof (distance) + GINT32_FROM_LE (distance);
#elif defined (HAVE_ARM64)
  guint32 reference, adrp, ldr;
  gint64 pages;

  reference = stub;
  while ((GUINT32_FROM_LE (*((const guint32 *) (self->code + reference))) &
      0x9f000000) != 0x90000000)
  {
    reference += 4;
  }

  adrp = GUINT32_FROM_LE (*((const guint32 *) (self->code + reference)));
  ldr = GUINT32_FROM_LE (*((const guint32 *) (self->code + reference + 4)));

  pages = (((gint64) ((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3));
  pages = (pages << 43) >> 43;

  return (guint32) ((reference & ~0xfff) + (pages << 12) +
      (((ldr >> 10) & 0xfff) * 8));
#elif defined (HAVE_ARM)
  guint32 distance;

  memcpy (&distance, self->code + stub + 24, sizeof (distance));

  return stub + 12 + distance;
#endif
}

static const CacheManifestEntry *
cache_image_view_find_manifest_entry (const CacheImageView * self,
                                      guint64 key)
{
  guint i;

  for (i = 0; i != self->n_manifest_entries; i++)
  {
    if (self->manifest[i].key == key)
      return &self->manifest[i];
  }

  return NULL;
}

static gboolean
cache_image_view_blocks_are_sorted (const CacheImageView * self)
{
  guint i;

  for (i = 1; i < self->n_blocks; i++)
  {
    if (self->blocks[i].real_offset < self->blocks[i - 1].real_offset)
      return FALSE;
  }

  return TRUE;
}

static void
mark_cache_image_block_dead (const gchar * path,
                             guint index)
{
  CacheImageView view;
  guint32 flags;

  cache_image_view_open (&view, path);
  g_assert_cmpuint (index, <, view.n_blocks);
  flags = view.blocks[index].flags | CACHE_IMAGE_BLOCK_DEAD;

  write_file_at (path, view.blocks_offset +
      (index * sizeof (CacheImageBlock)) +
      G_STRUCT_OFFSET (CacheImageBlock, flags), &flags, sizeof (flags));

  cache_image_view_close (&view);
}

static void
append_cache_index (const gchar * cache_dir,
                    guint32 n_entries)
{
  guint n_appended = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;

    if (!is_current_cache_file (cache_dir, name, CACHE_RECORDS_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    pad_cache_journal (path, 0, n_entries);
    g_free (path);

    n_appended++;
  }
  g_dir_close (dir);

  g_assert_cmpuint (n_appended, >, 0);
}

static void
pad_cache_journal (const gchar * path,
                   gsize gap,
                   guint32 n_entries)
{
  gchar * contents;
  CacheRecordsHeader header;
  CacheIndexHeader index;

  g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
  memcpy (&header, contents, sizeof (header));

  memset (&index, 0, sizeof (index));
  index.magic = CACHE_INDEX_MAGIC;
  index.n_entries = n_entries;
  index.previous = header.last_index;
  if (header.last_index != 0)
  {
    index.depth = ((const CacheIndexHeader *)
        (contents + header.last_index))->depth + 1;
  }
  index.checksum = compute_cache_checksum (NULL, 0);

  header.last_index = header.committed_size + GUM_ALIGN_SIZE (gap, 8);
  header.committed_size = header.last_index + sizeof (index);

  write_file_at (path, header.last_index, &index, sizeof (index));
  write_file_at (path, 0, &header, sizeof (header));

  g_free (contents);
}

static GHashTable *
snapshot_cache_image_generations (const gchar * cache_dir)
{
  GHashTable * generations;
  GDir * dir;
  const gchar * name;

  generations = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * prefix;
    guint64 generation;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    g_assert_true (parse_cache_file_name (name, CACHE_IMAGE_SUFFIX, &prefix,
        &generation));
    g_hash_table_insert (generations, prefix, GSIZE_TO_POINTER (generation));
  }
  g_dir_close (dir);

  g_assert_cmpuint (g_hash_table_size (generations), >, 0);

  return generations;
}

static GHashTable *
snapshot_cache_images (const gchar * cache_dir)
{
  GHashTable * snapshots;
  GDir * dir;
  const gchar * name;

  snapshots = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
      (GDestroyNotify) cache_image_snapshot_free);

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path, * content;
    gsize size;
    CacheImageSnapshot * snapshot;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);

    g_assert_true (g_file_get_contents (path, &content, &size, NULL));

    snapshot = g_slice_new (CacheImageSnapshot);
    snapshot->content = g_bytes_new_take (content, size);

    snapshot->id = read_cache_image_id (path);

    g_hash_table_insert (snapshots, make_cache_file_key (name), snapshot);

    g_free (path);
  }
  g_dir_close (dir);

  g_assert_cmpuint (g_hash_table_size (snapshots), >, 0);

  return snapshots;
}

static void
cache_image_snapshot_free (CacheImageSnapshot * snapshot)
{
  g_free (snapshot->id);
  g_bytes_unref (snapshot->content);

  g_slice_free (CacheImageSnapshot, snapshot);
}

static void
compare_cache_image_snapshots (GHashTable * before,
                               GHashTable * after,
                               guint * n_identical,
                               guint * n_changed)
{
  GHashTableIter iter;
  gpointer name;
  CacheImageSnapshot * a;

  *n_identical = 0;
  *n_changed = 0;

  g_hash_table_iter_init (&iter, before);
  while (g_hash_table_iter_next (&iter, &name, (gpointer *) &a))
  {
    CacheImageSnapshot * b;
    gboolean same_content, same_id;

    b = g_hash_table_lookup (after, name);
    if (b == NULL)
      continue;

    same_content = g_bytes_equal (a->content, b->content);
    same_id = strcmp (a->id, b->id) == 0;
    g_assert_true (same_id == same_content);

    if (same_content)
      (*n_identical)++;
    else
      (*n_changed)++;
  }
}

static void
assert_cache_images_are_wrapped (const gchar * cache_dir)
{
  guint n_checked = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
#ifdef HAVE_DARWIN
    assert_cache_image_is_mach_o_bundle (path);
#else
    assert_cache_image_is_elf_shared_object (path);
#endif
    g_free (path);

    n_checked++;
  }
  g_dir_close (dir);

  g_assert_cmpuint (n_checked, >, 0);
}

#ifdef HAVE_DARWIN

static void
read_cache_image_signature (const guint8 * file,
                            gsize size,
                            CacheImageSignature * signature)
{
  const GumMachHeader64 * mh = (const GumMachHeader64 *) file;
  const guint8 * command;
  guint32 i;

  memset (signature, 0, sizeof (CacheImageSignature));

  g_assert_cmphex (mh->magic, ==, GUM_MH_MAGIC_64);

  command = (const guint8 *) (mh + 1);
  for (i = 0; i != mh->ncmds; i++)
  {
    const GumLoadCommand * lc = (const GumLoadCommand *) command;

    if (lc->cmd == GUM_LC_SEGMENT_64)
    {
      const GumSegmentCommand64 * segment = (const GumSegmentCommand64 *) lc;
      const GumSection64 * sections = (const GumSection64 *) (segment + 1);
      guint32 j;

      if (strcmp (segment->segname, "__TEXT") == 0)
        signature->text_end = segment->fileoff + segment->filesize;
      if (strcmp (segment->segname, "__LINKEDIT") == 0)
        signature->linkedit_end = segment->fileoff + segment->filesize;

      for (j = 0; j != segment->nsects; j++)
      {
        if (strcmp (sections[j].sectname, "__text") == 0)
          signature->code_offset = sections[j].offset;
      }
    }
    else if (lc->cmd == GUM_LC_CODE_SIGNATURE)
    {
      const GumLinkeditDataCommand * data =
          (const GumLinkeditDataCommand *) lc;

      signature->offset = data->dataoff;
      signature->size = data->datasize;
    }

    command += lc->cmdsize;
  }

  g_assert_cmpuint (signature->size, !=, 0);
  g_assert_cmpuint (signature->code_offset, !=, 0);
}

static guint64
attach_cache_image_signature (const gchar * path,
                              const CacheImageSignature * signature)
{
  gint fd;
  fsignatures_t signatures;

  fd = open (path, O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  signatures.fs_file_start = 0;
  signatures.fs_blob_start = GSIZE_TO_POINTER (signature->offset);
  signatures.fs_blob_size = signature->size;
  g_assert_cmpint (fcntl (fd, F_ADDFILESIGS_RETURN, &signatures), ==, 0);

  close (fd);

  return signatures.fs_file_start;
}

static gchar *
read_cache_image_id (const gchar * path)
{
  GumMachoModule * module;
  gchar * id;

  module = load_cache_image (path);
  id = g_strdup (module->uuid);
  g_object_unref (module);

  return id;
}

static GumMachoModule *
load_cache_image (const gchar * path)
{
  GumMachoModule * module;
  GError * error = NULL;

  module = gum_macho_module_new_from_file (path, CACHE_IMAGE_CPU_TYPE,
      GUM_PTRAUTH_INVALID, GUM_MACHO_MODULE_FLAGS_NONE, &error);
  g_assert_no_error (error);

  return module;
}

static gboolean
find_cache_image_section (GumMachoModule * module,
                          const gchar * segment_name,
                          const gchar * section_name,
                          GumMachoSectionDetails * details)
{
  memset (details, 0, sizeof (GumMachoSectionDetails));
  g_strlcpy (details->segment_name, segment_name,
      sizeof (details->segment_name));
  g_strlcpy (details->section_name, section_name,
      sizeof (details->section_name));

  gum_macho_module_enumerate_sections (module, match_cache_image_section,
      details);

  return details->size != 0;
}

static gboolean
match_cache_image_section (const GumMachoSectionDetails * details,
                           gpointer user_data)
{
  GumMachoSectionDetails * wanted = user_data;

  if (strcmp (details->segment_name, wanted->segment_name) != 0 ||
      strcmp (details->section_name, wanted->section_name) != 0)
  {
    return TRUE;
  }

  *wanted = *details;

  return FALSE;
}

static void
assert_cache_image_is_mach_o_bundle (const gchar * path)
{
  const GumDarwinPageProtection rx = GUM_VM_PROT_READ | GUM_VM_PROT_EXECUTE;
  const GumDarwinPageProtection r = GUM_VM_PROT_READ;
  static const gchar * table_names[] = {
    "__blocks",
    "__lookup",
    "__spans",
    "__data_groups",
    "__chunks",
    "__units",
    "__region_names",
    "__region_extents",
    "__excluded_calls",
    "__links",
    "__late_links",
    "__link_stubs",
    "__data_runs",
    "__cache_data",
    "__slot_groups",
    "__slots",
    "__manifest",
  };
  GumMachoModule * module;
  guint i;
  gchar * content;
  gsize size;

  module = load_cache_image (path);

  g_assert_cmpuint (module->filetype, ==, GUM_MH_BUNDLE);
  g_assert_nonnull (module->uuid);

  assert_cache_image_segment (module, 0, "__TEXT", rx);
  assert_cache_image_segment (module, 1, "__GUM_TABLES", r);
  assert_cache_image_segment (module, 2, "__LINKEDIT", r);
  g_assert_null (gum_macho_module_get_nth_segment (module, 3));

  assert_cache_image_section (module, "__TEXT", "__gum_cache", rx);
  assert_cache_image_section (module, "__TEXT", "__header", rx);
  assert_cache_image_section (module, "__TEXT", "__text", rx);
  for (i = 0; i != G_N_ELEMENTS (table_names); i++)
  {
    GumMachoSectionDetails details;

    if (find_cache_image_section (module, "__GUM_TABLES", table_names[i],
        &details))
    {
      g_assert_cmpint (details.protection, ==, r);
    }
  }
  assert_cache_image_section (module, "__GUM_TABLES", "__blocks", r);

  g_assert_true (g_file_get_contents (path, &content, &size, NULL));
  assert_cache_image_function_starts (module, (const guint8 *) content);
  g_free (content);

  g_object_unref (module);
}

static void
assert_cache_image_segment (GumMachoModule * module,
                            gsize index,
                            const gchar * name,
                            GumDarwinPageProtection protection)
{
  const GumMachoSegment * segment;

  segment = gum_macho_module_get_nth_segment (module, index);
  g_assert_nonnull (segment);
  g_assert_cmpstr (segment->name, ==, name);
  g_assert_cmpint (segment->protection, ==, protection);
}

static void
assert_cache_image_section (GumMachoModule * module,
                            const gchar * segment_name,
                            const gchar * section_name,
                            GumDarwinPageProtection protection)
{
  GumMachoSectionDetails details;

  g_assert_true (find_cache_image_section (module, segment_name, section_name,
      &details));
  g_assert_cmpint (details.protection, ==, protection);
}

static void
assert_cache_image_function_starts (GumMachoModule * module,
                                    const guint8 * file)
{
  GumMachoSectionDetails header_section, text, spans_section, stubs_section,
      blocks_section;
  const CacheImageHeader * header;
  const CacheImageSpan * spans;
  const CacheImageLinkStub * stubs;
  const CacheImageBlock * blocks;
  guint n_spans, n_stubs, n_blocks, i, j;
  GArray * expected, * actual;
  GumMachoFunctionStartsDetails starts;
  const guint8 * cursor, * end;
  guint64 start;

  g_assert_true (find_cache_image_section (module, "__TEXT", "__header",
      &header_section));
  g_assert_true (find_cache_image_section (module, "__TEXT", "__text", &text));
  g_assert_true (find_cache_image_section (module, "__GUM_TABLES", "__spans",
      &spans_section));
  g_assert_true (find_cache_image_section (module, "__GUM_TABLES", "__blocks",
      &blocks_section));

  header = (const CacheImageHeader *) (file + header_section.file_offset);
  spans = (const CacheImageSpan *) (file + spans_section.file_offset);
  n_spans = spans_section.size / sizeof (CacheImageSpan);
  stubs = NULL;
  n_stubs = 0;
  if (find_cache_image_section (module, "__GUM_TABLES", "__link_stubs",
      &stubs_section))
  {
    stubs = (const CacheImageLinkStub *) (file + stubs_section.file_offset);
    n_stubs = stubs_section.size / sizeof (CacheImageLinkStub);
  }
  blocks = (const CacheImageBlock *) (file + blocks_section.file_offset);
  n_blocks = blocks_section.size / sizeof (CacheImageBlock);
  g_assert_cmpuint (n_blocks, >, 0);

  expected = g_array_new (FALSE, FALSE, sizeof (guint64));
  for (i = 0; i != n_spans; i++)
  {
    for (j = 0; j != CACHE_IMAGE_N_HELPERS; j++)
    {
      start = text.file_offset + spans[i].code_offset + header->helpers[j];
      g_array_append_val (expected, start);
    }
  }
  for (i = 0; i != n_stubs; i++)
  {
    start = text.file_offset + stubs[i].offset;
    g_array_append_val (expected, start);
  }
  for (i = 0; i != n_blocks; i++)
  {
    const CacheImageBlock * block = &blocks[i];

    start = text.file_offset + block->code_offset;
    g_array_append_val (expected, start);

    if (block->slow_size != 0)
    {
      start = text.file_offset + block->slow_offset;
      g_array_append_val (expected, start);
    }
  }
  g_array_sort (expected, compare_function_starts);

  memset (&starts, 0, sizeof (starts));
  gum_macho_module_enumerate_function_starts (module, collect_function_starts,
      &starts);
  g_assert_cmpuint (starts.size, >, 0);

  actual = g_array_new (FALSE, FALSE, sizeof (guint64));
  cursor = file + starts.file_offset;
  end = cursor + starts.size;
  start = 0;
  while (cursor != end && *cursor != 0)
  {
    guint64 delta = 0;
    guint shift = 0;

    do
    {
      delta |= (guint64) (*cursor & 0x7f) << shift;
      shift += 7;
    }
    while ((*cursor++ & 0x80) != 0);

    start += delta;
    g_array_append_val (actual, start);
  }

  g_assert_cmpuint (actual->len, ==, expected->len);
  for (i = 0; i != expected->len; i++)
  {
    g_assert_cmphex (g_array_index (actual, guint64, i), ==,
        g_array_index (expected, guint64, i));
  }

  g_array_free (actual, TRUE);
  g_array_free (expected, TRUE);
}

static gboolean
collect_function_starts (const GumMachoFunctionStartsDetails * details,
                         gpointer user_data)
{
  GumMachoFunctionStartsDetails * starts = user_data;

  *starts = *details;

  return FALSE;
}

static gint
compare_function_starts (gconstpointer a,
                         gconstpointer b)
{
  guint64 start_a = *((const guint64 *) a);
  guint64 start_b = *((const guint64 *) b);

  if (start_a < start_b)
    return -1;
  if (start_a > start_b)
    return 1;
  return 0;
}

#else

static gchar *
read_cache_image_id (const gchar * path)
{
  GBytes * build_id;
  const guint8 * data;
  gsize size, i;
  GString * id;

  build_id = read_cache_image_note (path, ".note.gnu.build-id",
      GUM_ELF_NOTE_OWNER_GNU, GUM_ELF_NOTE_GNU_BUILD_ID);
  data = g_bytes_get_data (build_id, &size);
  g_assert_cmpuint (size, ==, 16);

  id = g_string_sized_new (2 * size);
  for (i = 0; i != size; i++)
    g_string_append_printf (id, "%02x", data[i]);

  g_bytes_unref (build_id);

  return g_string_free (id, FALSE);
}

static GBytes *
read_cache_image_note (const gchar * path,
                       const gchar * section_name,
                       const gchar * owner,
                       guint32 type)
{
  GumElfModule * module;
  GumElfSectionDetails section;
  gchar * content;
  gsize size;
  GumElfNoteHeader note;
  const gchar * name;
  GBytes * description;

  module = load_cache_image (path);
  g_assert_true (find_cache_image_section (module, section_name, &section));
  g_object_unref (module);

  g_assert_true (g_file_get_contents (path, &content, &size, NULL));
  g_assert_cmpuint (section.offset + section.size, <=, size);
  g_assert_cmpuint (section.size, >=, sizeof (note));

  memcpy (&note, content + section.offset, sizeof (note));
  name = content + section.offset + sizeof (note);
  g_assert_cmpuint (note.type, ==, type);
  g_assert_cmpuint (note.name_size, ==, strlen (owner) + 1);
  g_assert_cmpstr (name, ==, owner);
  g_assert_cmpuint (sizeof (note) + GUM_ALIGN_SIZE (note.name_size, 4) +
      note.desc_size, <=, section.size);

  description = g_bytes_new (name + GUM_ALIGN_SIZE (note.name_size, 4),
      note.desc_size);

  g_free (content);

  return description;
}

static GumElfModule *
load_cache_image (const gchar * path)
{
  GumElfModule * module;
  GError * error = NULL;

  module = gum_elf_module_new_from_file (path, &error);
  g_assert_no_error (error);

  return module;
}

static gboolean
find_cache_image_section (GumElfModule * module,
                          const gchar * name,
                          GumElfSectionDetails * details)
{
  memset (details, 0, sizeof (GumElfSectionDetails));
  details->name = name;

  gum_elf_module_enumerate_sections (module, match_cache_image_section,
      details);

  return details->size != 0;
}

static gboolean
match_cache_image_section (const GumElfSectionDetails * details,
                           gpointer user_data)
{
  GumElfSectionDetails * wanted = user_data;

  if (strcmp (details->name, wanted->name) != 0)
    return TRUE;

  *wanted = *details;

  return FALSE;
}

static void
assert_cache_image_is_elf_shared_object (const gchar * path)
{
  const GumElfSectionFlags alloc = GUM_ELF_SECTION_FLAG_ALLOC;
  static const gchar * table_names[] = {
    ".gum.blocks",
    ".gum.lookup",
    ".gum.spans",
    ".gum.data_groups",
    ".gum.chunks",
    ".gum.units",
    ".gum.region_names",
    ".gum.region_extents",
    ".gum.excluded_calls",
    ".gum.links",
    ".gum.late_links",
    ".gum.link_stubs",
    ".gum.data_runs",
    ".gum.cache_data",
    ".gum.slot_groups",
    ".gum.slots",
    ".gum.manifest",
  };
  GumElfModule * module;
  GArray * segments;
  const GumElfSegmentDetails * code_segment, * tables_segment;
  guint i;
  GumElfSectionDetails details, header_section;
  GBytes * note;
  CacheImageFileHeader header;
  gchar * content;
  gsize size;

  module = load_cache_image (path);

  g_assert_cmpint (gum_elf_module_get_etype (module), ==, GUM_ELF_DYN);
  g_assert_cmpint (gum_elf_module_get_machine (module), ==,
      CACHE_IMAGE_ELF_MACHINE);
  g_assert_cmpuint (gum_elf_module_get_pointer_size (module), ==,
      sizeof (gpointer));
  g_assert_cmpint (gum_elf_module_get_byte_order (module), ==, G_BYTE_ORDER);

  segments = g_array_new (FALSE, FALSE, sizeof (GumElfSegmentDetails));
  gum_elf_module_enumerate_segments (module, collect_cache_image_segment,
      segments);
  g_assert_cmpuint (segments->len, ==, 2);
  code_segment = &g_array_index (segments, GumElfSegmentDetails, 0);
  tables_segment = &g_array_index (segments, GumElfSegmentDetails, 1);
  g_assert_cmpuint (code_segment->file_offset, ==, 0);
  g_assert_cmpint (code_segment->protection, ==, GUM_PAGE_RX);
  g_assert_cmpuint (tables_segment->file_offset, ==,
      code_segment->file_offset + code_segment->file_size);
  g_assert_cmpint (tables_segment->protection, ==, GUM_PAGE_READ);
  for (i = 0; i != segments->len; i++)
  {
    const GumElfSegmentDetails * segment =
        &g_array_index (segments, GumElfSegmentDetails, i);

    g_assert_cmphex (segment->vm_address, ==, segment->file_offset);
  }

  assert_cache_image_section (module, ".note.gnu.build-id",
      GUM_ELF_SECTION_NOTE, alloc, GUM_PAGE_RX);
  assert_cache_image_section (module, ".note.gum.stalker-cache",
      GUM_ELF_SECTION_NOTE, alloc, GUM_PAGE_RX);
  assert_cache_image_section (module, ".gum.header", GUM_ELF_SECTION_PROGBITS,
      alloc, GUM_PAGE_RX);
  assert_cache_image_section (module, ".text", GUM_ELF_SECTION_PROGBITS,
      alloc | GUM_ELF_SECTION_FLAG_EXECINSTR, GUM_PAGE_RX);
  for (i = 0; i != G_N_ELEMENTS (table_names); i++)
  {
    if (find_cache_image_section (module, table_names[i], &details))
    {
      g_assert_cmpuint (details.type, ==, GUM_ELF_SECTION_PROGBITS);
      g_assert_cmphex (details.flags, ==, alloc);
      g_assert_cmpint (details.protection, ==, GUM_PAGE_READ);
    }
  }
  assert_cache_image_section (module, ".gum.blocks", GUM_ELF_SECTION_PROGBITS,
      alloc, GUM_PAGE_READ);
  g_assert_true (find_cache_image_section (module, ".shstrtab", &details));
  g_assert_cmpuint (details.type, ==, GUM_ELF_SECTION_STRTAB);
  g_assert_cmphex (details.flags, ==, 0);

  note = read_cache_image_note (path, ".note.gum.stalker-cache", "Gum",
      0x67616d69);
  g_assert_cmpuint (g_bytes_get_size (note), ==, sizeof (header));
  memcpy (&header, g_bytes_get_data (note, NULL), sizeof (header));
  g_bytes_unref (note);

  g_assert_true (find_cache_image_section (module, ".gum.header",
      &header_section));
  g_assert_cmpuint (header.payload_offset, ==, header_section.offset);
  g_assert_cmpuint (header.payload_offset + header.payload_size, ==,
      tables_segment->file_offset + tables_segment->file_size);

  g_assert_true (g_file_get_contents (path, &content, &size, NULL));
  assert_cache_image_mapping_symbols (module, (const guint8 *) content);
  g_free (content);

  g_array_free (segments, TRUE);
  g_object_unref (module);
}

static gboolean
collect_cache_image_segment (const GumElfSegmentDetails * details,
                             gpointer user_data)
{
  GArray * segments = user_data;

  g_array_append_val (segments, *details);

  return TRUE;
}

static void
assert_cache_image_section (GumElfModule * module,
                            const gchar * name,
                            GumElfSectionType type,
                            guint64 flags,
                            GumPageProtection protection)
{
  GumElfSectionDetails details;

  g_assert_true (find_cache_image_section (module, name, &details));
  g_assert_cmpuint (details.type, ==, type);
  g_assert_cmphex (details.flags, ==, flags);
  g_assert_cmpint (details.protection, ==, protection);
}

static void
assert_cache_image_mapping_symbols (GumElfModule * module,
                                    const guint8 * file)
{
  GumElfSectionDetails header_section, text, spans_section, blocks_section,
      groups_section, slots_section;
  const CacheImageHeader * header;
  const CacheImageSpan * spans;
  const CacheImageBlock * blocks;
  const CacheImageSlotGroup * groups;
  const guint32 * slots;
  guint n_spans, n_blocks, n_groups, i, j;
  GArray * symbols;
  const GumElfSymbolDetails * first_data;
#ifdef HAVE_ARM
  const gchar * helper_kind = "$a";
  guint n_thumb_symbols = 0, n_thumb_blocks = 0;
#else
  const gchar * helper_kind = "$x";
#endif

  g_assert_true (find_cache_image_section (module, ".gum.header",
      &header_section));
  g_assert_true (find_cache_image_section (module, ".text", &text));
  g_assert_true (find_cache_image_section (module, ".gum.spans",
      &spans_section));
  g_assert_true (find_cache_image_section (module, ".gum.blocks",
      &blocks_section));
  g_assert_true (find_cache_image_section (module, ".gum.slot_groups",
      &groups_section));
  g_assert_true (find_cache_image_section (module, ".gum.slots",
      &slots_section));

  header = (const CacheImageHeader *) (file + header_section.offset);
  spans = (const CacheImageSpan *) (file + spans_section.offset);
  n_spans = spans_section.size / sizeof (CacheImageSpan);
  blocks = (const CacheImageBlock *) (file + blocks_section.offset);
  n_blocks = blocks_section.size / sizeof (CacheImageBlock);
  g_assert_cmpuint (n_blocks, >, 0);
  groups = (const CacheImageSlotGroup *) (file + groups_section.offset);
  n_groups = groups_section.size / sizeof (CacheImageSlotGroup);
  g_assert_cmpuint (n_groups, >, 0);
  slots = (const guint32 *) (file + slots_section.offset);

  symbols = g_array_new (FALSE, FALSE, sizeof (GumElfSymbolDetails));
  gum_elf_module_enumerate_symbols (module, collect_mapping_symbol, symbols);
#ifdef HAVE_I386
  g_assert_cmpuint (symbols->len, ==, 0);
  g_array_free (symbols, TRUE);
  return;
#endif
  g_assert_cmpuint (symbols->len, >=, 3);

  first_data = NULL;
  for (i = 0; i != symbols->len; i++)
  {
    const GumElfSymbolDetails * symbol =
        &g_array_index (symbols, GumElfSymbolDetails, i);

#ifdef HAVE_ARM
    if (i == 0)
      g_assert_cmpstr (symbol->name, ==, "$a");
    else
      g_assert_true (strcmp (symbol->name, "$a") == 0 ||
          strcmp (symbol->name, "$t") == 0 ||
          strcmp (symbol->name, "$d") == 0);
    if (i != 0)
    {
      g_assert_cmpstr (symbol->name, !=,
          g_array_index (symbols, GumElfSymbolDetails, i - 1).name);
    }
    if (strcmp (symbol->name, "$t") == 0)
      n_thumb_symbols++;
#else
    g_assert_cmpstr (symbol->name, ==, ((i % 2) == 0) ? "$x" : "$d");
#endif
    if (first_data == NULL && strcmp (symbol->name, "$d") == 0)
      first_data = symbol;
    g_assert_cmpint (symbol->type, ==, GUM_ELF_SYMBOL_NOTYPE);
    g_assert_cmpint (symbol->bind, ==, GUM_ELF_BIND_LOCAL);
    g_assert_cmpstr (symbol->section->name, ==, ".text");
    if (i != 0)
    {
      g_assert_cmphex (symbol->address, >,
          g_array_index (symbols, GumElfSymbolDetails, i - 1).address);
    }
  }
  g_assert_cmphex (g_array_index (symbols, GumElfSymbolDetails, 0).address,
      ==, text.address);

  g_assert_nonnull (first_data);
  for (i = 0; i != CACHE_IMAGE_N_HELPERS; i++)
    g_assert_cmphex (text.address + header->helpers[i], <, first_data->address);
  for (i = 0; i != n_spans; i++)
  {
    for (j = 0; j != CACHE_IMAGE_N_HELPERS; j++)
    {
      g_assert_cmpstr (mapping_symbol_at (symbols,
          text.address + spans[i].code_offset + header->helpers[j]), ==,
          helper_kind);
    }
  }
  for (i = 0; i != n_blocks; i++)
  {
    const CacheImageBlock * block = &blocks[i];
    const gchar * kind = cache_image_block_mapping_symbol (block);

    g_assert_cmphex (text.address + block->code_offset, >,
        first_data->address);
    g_assert_cmpstr (mapping_symbol_at (symbols,
        text.address + block->code_offset), ==, kind);
    if (block->slow_size != 0)
    {
      g_assert_cmpstr (mapping_symbol_at (symbols,
          text.address + block->slow_offset), ==, kind);
    }
#ifdef HAVE_ARM
    if ((block->flags & CACHE_IMAGE_BLOCK_THUMB) != 0)
      n_thumb_blocks++;
#endif
  }
  for (i = 0; i != n_groups; i++)
  {
    for (j = 0; j != groups[i].n_slots; j++)
    {
      g_assert_true (mapping_symbols_mark_data (symbols,
          text.address + slots[j], sizeof (gpointer)));
    }
    slots += groups[i].n_slots;
  }
#ifdef HAVE_ARM
  g_assert_cmpuint (n_thumb_symbols != 0, ==, n_thumb_blocks != 0);
#endif

  g_array_free (symbols, TRUE);
}

static gboolean
collect_mapping_symbol (const GumElfSymbolDetails * details,
                        gpointer user_data)
{
  GArray * symbols = user_data;

  if (details->name[0] == '$')
    g_array_append_val (symbols, *details);

  return TRUE;
}

static gboolean
mapping_symbols_mark_data (GArray * symbols,
                           GumAddress address,
                           gsize size)
{
  const gchar * kind = NULL;
  guint i;

  for (i = 0; i != symbols->len; i++)
  {
    const GumElfSymbolDetails * symbol =
        &g_array_index (symbols, GumElfSymbolDetails, i);

    if (symbol->address >= address + size)
      break;

    if (symbol->address > address)
      return FALSE;

    kind = symbol->name;
  }

  return kind != NULL && strcmp (kind, "$d") == 0;
}

static const gchar *
cache_image_block_mapping_symbol (const CacheImageBlock * block)
{
#ifdef HAVE_ARM
  return ((block->flags & CACHE_IMAGE_BLOCK_THUMB) != 0) ? "$t" : "$a";
#else
  return "$x";
#endif
}

static const gchar *
mapping_symbol_at (GArray * symbols,
                   GumAddress address)
{
  const gchar * kind = NULL;
  guint i;

  for (i = 0; i != symbols->len; i++)
  {
    const GumElfSymbolDetails * symbol =
        &g_array_index (symbols, GumElfSymbolDetails, i);

    if (symbol->address > address)
      break;

    kind = symbol->name;
  }

  return kind;
}

#endif

static goffset
measure_cache_records (const gchar * cache_dir)
{
  goffset total = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path, * contents;
    const CacheRecordsHeader * header;

    if (!is_current_cache_file (cache_dir, name, CACHE_RECORDS_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
    header = (const CacheRecordsHeader *) contents;
    total += header->committed_size - header->residue_size;
    g_free (contents);
    g_free (path);
  }
  g_dir_close (dir);

  return total;
}

static goffset
measure_cache_files (const gchar * cache_dir,
                     const gchar * suffix)
{
  goffset total = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;
    GStatBuf st;

    if (!g_str_has_suffix (name, suffix))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    g_assert_cmpint (g_stat (path, &st), ==, 0);
    total += st.st_size;
    g_free (path);
  }
  g_dir_close (dir);

  return total;
}

static guint
count_duplicate_cache_records (const gchar * cache_dir)
{
  guint n_duplicates = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path, * contents;
    const CacheRecordsHeader * header;
    GHashTable * latest;
    guint64 offset;

    if (!g_str_has_suffix (name, CACHE_RECORDS_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
    header = (const CacheRecordsHeader *) contents;
    latest = g_hash_table_new (g_int64_hash, g_int64_equal);

    for (offset = sizeof (CacheRecordsHeader);
        offset != header->committed_size; )
    {
      const CacheRecordHeader * record =
          (const CacheRecordHeader *) (contents + offset);

      if (record->magic == CACHE_RECORD_MAGIC)
      {
        const CacheRecordHeader * previous =
            g_hash_table_lookup (latest, &record->key);

        if (previous != NULL && previous->size == record->size &&
            memcmp (previous + 1, record + 1, record->size) == 0)
        {
          n_duplicates++;
        }
        g_hash_table_insert (latest, (gpointer) &record->key,
            (gpointer) record);

        offset += sizeof (CacheRecordHeader) +
            GUM_ALIGN_SIZE (record->size, 8);
      }
      else if (record->magic == CACHE_INDEX_MAGIC)
      {
        const CacheIndexHeader * index = (const CacheIndexHeader *) record;

        offset += sizeof (CacheIndexHeader) +
            (index->n_entries * sizeof (CacheIndexEntry));
      }
      else
      {
        g_assert_cmphex (record->magic, ==, 0);
        offset += sizeof (guint64);
      }
    }

    g_hash_table_unref (latest);
    g_free (contents);
    g_free (path);
  }
  g_dir_close (dir);

  return n_duplicates;
}

static GumStalkerTransformer *
make_recording_transformer (GArray * starts)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (record_and_keep, starts,
      NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "count-and-keep", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL,
      NULL);
  g_object_unref (inner);

  return transformer;
}

static void
record_and_keep (GumStalkerIterator * iterator,
                 GumStalkerOutput * output,
                 gpointer user_data)
{
  GArray * starts = user_data;
  const cs_insn * insn;
  gboolean is_first = TRUE;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first)
    {
      GumAddress start = insn->address;

      g_array_append_val (starts, start);
      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static GumStalkerTransformer *
make_marking_transformer (InvalidationTestState * state)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (mark_leaf_and_keep,
      state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "mark-leaf-and-keep", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL,
      NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
mark_leaf_and_keep (GumStalkerIterator * iterator,
                    GumStalkerOutput * output,
                    gpointer user_data)
{
  InvalidationTestState * state = user_data;
  const cs_insn * insn;
  gboolean is_first = TRUE;

  state->n_transforms++;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first && state->mark_leaf &&
        GSIZE_TO_POINTER (insn->address) ==
            cache_code_start (cache_workload_leaf))
    {
      gum_stalker_iterator_put_callout (iterator, count_marked_run, state,
          NULL);
    }
    is_first = FALSE;

    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_marked_run (GumCpuContext * cpu_context,
                  gpointer user_data)
{
  InvalidationTestState * state = user_data;

  state->n_marked_runs++;
}

static gboolean
block_starts_contain (GArray * starts,
                      gconstpointer address)
{
  GumAddress needle = GUM_ADDRESS (cache_code_start (address));
  guint i;

  for (i = 0; i != starts->len; i++)
  {
    if (g_array_index (starts, GumAddress, i) == needle)
      return TRUE;
  }

  return FALSE;
}

static gconstpointer
cache_code_start (gconstpointer function)
{
  GumAddress address;

  address = GUM_ADDRESS (gum_strip_code_pointer ((gpointer) function));
#ifdef HAVE_ARM
  address &= ~GUM_ADDRESS (1);
#endif

  return GSIZE_TO_POINTER (address);
}

static void
capture_own_module (const GumStalkerCacheModule * module,
                    gpointer user_data)
{
  OwnUnitMatch * match = user_data;

  memcpy (match->id, module->id, sizeof (match->id));
  match->base = module->base;
  match->size = module->size;
  g_array_append_vals (match->segments, module->segments, module->n_segments);
}

static void
check_own_unit_match (const GumStalkerCacheModule * module,
                      gpointer user_data)
{
  OwnUnitMatch * match = user_data;
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];

  if (module->base != match->base)
    return;

  g_assert_cmpuint (module->size, ==, match->size);
  g_assert_cmpmem (module->segments,
      module->n_segments * sizeof (GumStalkerCacheSegment),
      match->segments->data,
      match->segments->len * sizeof (GumStalkerCacheSegment));

  if (module->id != NULL)
  {
    memcpy (id, module->id, sizeof (id));
  }
  else
  {
    g_assert_true (_gum_stalker_cache_module_tracker_identify_module (
        match->tracker, module->base, id));
  }
  g_assert_cmpmem (id, sizeof (id), match->id, sizeof (match->id));

  match->n_matches++;
}

static void
assert_cache_dir_refused (GumStalkerCacheObstacle obstacle,
                          const gchar * reason)
{
  gchar * cache_dir;
  GumStalker * stalker;
  GError * error = NULL;

  if (skip_if_cache_is_unsupported ())
    return;

  cache_dir = make_cache_dir ();

  stalker = gum_stalker_new ();
  _gum_stalker_set_cache_obstacle (stalker, obstacle);

  g_assert_false (gum_stalker_check_cache_support (stalker, &error));
  g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED);
  g_assert_nonnull (strstr (error->message, reason));
  g_clear_error (&error);

  g_assert_false (gum_stalker_set_cache_dir (stalker, cache_dir, &error));
  g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED);
  g_assert_nonnull (strstr (error->message, reason));
  g_clear_error (&error);
  g_assert_null (gum_stalker_get_cache_dir (stalker));

  g_object_unref (stalker);

  remove_cache_dir (cache_dir);
}

#ifdef CACHE_HAVE_RESERVED_THREAD_CELLS

static void
get_reserved_cell_range (gssize * start,
                         gssize * end)
{
  const GumExecCtxSlot * slot = &_gum_stalker_exec_ctx_slot;
  guint i;

  *start = G_MAXSSIZE;
  *end = G_MINSSIZE;

  for (i = 0; i != slot->n_cells; i++)
  {
    const GumThreadCellLayout * layout = &slot->cells[i].layout;
    gssize offset = (gssize) layout->thread_pointer_bias +
        (gssize) layout->value_offset;

    *start = MIN (*start, offset);
    *end = MAX (*end, offset + (gssize) sizeof (gpointer));
  }
}

static gssize
load_late_static_tls (GumStalker * stalker,
                      gssize cells_start,
                      gssize cells_end)
{
  gssize block_offset;
  gchar * data_dir, * path;
  gpointer module;
  StaticTlsBlockFunc get_block;
  StaticTlsSizeFunc get_size;
  LateStaticTlsThread threads[STATIC_TLS_N_THREADS];
  GThread * handles[STATIC_TLS_N_THREADS];
  guint expected_result, size, i;

  data_dir = test_util_get_data_dir ();
  path = g_build_filename (data_dir, "stalker-static-tls.so", NULL);
  module = dlopen (path, RTLD_NOW);
  g_assert_nonnull (module);

  get_block = (StaticTlsBlockFunc) dlsym (module,
      "stalker_static_tls_get_block");
  get_size = (StaticTlsSizeFunc) dlsym (module, "stalker_static_tls_get_size");
  g_assert_nonnull (get_block);
  g_assert_nonnull (get_size);
  size = get_size ();
  expected_result = static_tls_workload ();

  for (i = 0; i != STATIC_TLS_N_THREADS; i++)
  {
    LateStaticTlsThread * t = &threads[i];

    t->stalker = stalker;
    t->get_block = get_block;
    t->size = size;
    t->pattern = 0x5a ^ i;
    handles[i] = g_thread_new ("stalker-late-tls",
        fill_late_static_tls_while_followed, t);
  }
  for (i = 0; i != STATIC_TLS_N_THREADS; i++)
    g_thread_join (handles[i]);

  block_offset = threads[0].block_offset;
  for (i = 0; i != STATIC_TLS_N_THREADS; i++)
  {
    LateStaticTlsThread * t = &threads[i];

    g_assert_cmpint (t->block_offset, ==, block_offset);
    g_assert_true (t->followed);
    g_assert_true (t->intact);
    g_assert_cmpuint (t->result, ==, expected_result);
  }
  g_assert_true (block_offset + (gssize) size <= cells_start ||
      block_offset >= cells_end);

  g_assert_cmpint (dlclose (module), ==, 0);

  g_free (path);
  g_free (data_dir);

  return block_offset;
}

static gpointer
fill_late_static_tls_while_followed (gpointer data)
{
  LateStaticTlsThread * t = data;
  guint8 * block;
  guint i;

  gum_stalker_follow_me (t->stalker, NULL, NULL);

  block = t->get_block ();
  memset (block, t->pattern, t->size);
  t->result = static_tls_workload ();
  t->intact = TRUE;
  for (i = 0; i != t->size; i++)
  {
    if (block[i] != t->pattern)
      t->intact = FALSE;
  }
  t->followed = gum_stalker_is_following_me (t->stalker);

  gum_stalker_unfollow_me (t->stalker);

  t->block_offset = block - _gum_stalker_get_thread_pointer ();

  return NULL;
}

static gpointer
scribble_on_reserved_cells (gpointer data)
{
  const GumExecCtxSlot * slot = &_gum_stalker_exec_ctx_slot;
  const guint8 * thread_pointer;
  guint i;

  thread_pointer = _gum_stalker_get_thread_pointer ();

  for (i = 0; i != slot->n_cells; i++)
  {
    const GumThreadCellLayout * layout = &slot->cells[i].layout;

    *((guint64 *) (thread_pointer + layout->thread_pointer_bias +
        layout->value_offset)) = STATIC_TLS_GARBAGE;
  }

  return NULL;
}

static gpointer
follow_on_recycled_block (gpointer data)
{
  RecycledTlsThread * t = data;
  const GumExecCtxSlot * slot = &_gum_stalker_exec_ctx_slot;
  const guint8 * thread_pointer;
  guint i;

  thread_pointer = _gum_stalker_get_thread_pointer ();
  t->n_stale_cells = 0;
  for (i = 0; i != slot->n_cells; i++)
  {
    const GumThreadCellLayout * layout = &slot->cells[i].layout;

    if (*((const guint64 *) (thread_pointer + layout->thread_pointer_bias +
        layout->value_offset)) == STATIC_TLS_GARBAGE)
    {
      t->n_stale_cells++;
    }
  }

  t->followed_before = gum_stalker_is_following_me (t->stalker);

  gum_stalker_follow_me (t->stalker, NULL, NULL);
  t->result = static_tls_workload ();
  t->followed_during = gum_stalker_is_following_me (t->stalker);
  gum_stalker_unfollow_me (t->stalker);

  t->followed_after = gum_stalker_is_following_me (t->stalker);

  return NULL;
}

static guint
static_tls_workload (void)
{
  volatile guint n = 1000;
  guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
    acc = (acc * 31) ^ (i * 7919);

  return acc;
}

#endif

static void
test_cache_of_duplicated_module (gsize journal_threshold)
{
  gchar * module_dir, * cache_dir;
  guint cold[CACHE_DUPLICATE_N_COPIES], warm[CACHE_DUPLICATE_N_COPIES];

  module_dir = make_cache_dir ();
  copy_duplicated_module (module_dir);
  cache_dir = make_cache_dir ();

  run_cache_duplicate_helper (cache_dir, journal_threshold, module_dir, cold);
  run_cache_duplicate_helper (cache_dir, journal_threshold, module_dir, warm);

  g_assert_cmpuint (cold[0], >, 0);
  g_assert_cmpuint (warm[0], ==, 0);
  g_assert_cmpuint (warm[1], ==, 0);

  remove_cache_dir (cache_dir);
  remove_cache_dir (module_dir);
}

static void
copy_duplicated_module (const gchar * directory)
{
  gchar * data_dir, * source_path, * contents;
  gsize size;
  guint i;

  data_dir = test_util_get_data_dir ();
  source_path = g_build_filename (data_dir, CACHE_DUPLICATE_FILENAME, NULL);
  g_assert_true (g_file_get_contents (source_path, &contents, &size, NULL));

  for (i = 0; i != CACHE_DUPLICATE_N_COPIES; i++)
  {
    gchar * path = make_duplicate_path (directory, i);

    test_util_set_file_contents (path, contents, size);
    g_free (path);
  }

  g_free (contents);
  g_free (source_path);
  g_free (data_dir);
}

static gchar *
make_duplicate_path (const gchar * directory,
                     guint index)
{
  gchar * name, * path;

  name = g_strdup_printf ("copy-%u-" CACHE_DUPLICATE_FILENAME, index);
  path = g_build_filename (directory, name, NULL);
  g_free (name);

  return path;
}

static void
run_cache_duplicate_helper (const gchar * cache_dir,
                            gsize journal_threshold,
                            const gchar * module_dir,
                            guint * n_transforms)
{
  gchar ** envp;
  gchar * threshold, * output;
  const gchar * line;

  threshold = g_strdup_printf ("%" G_GSIZE_FORMAT, journal_threshold);

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_DIR_ENV, cache_dir, TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_DUPLICATE_ENV, module_dir,
      TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_THRESHOLD_ENV, threshold, TRUE);

  output = run_test_helper ("/Core/Stalker/Cache/cache_duplicate_helper",
      envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, CACHE_DUPLICATE_HELPER_RESULT_FORMAT,
      &n_transforms[0], &n_transforms[1]), ==, CACHE_DUPLICATE_N_COPIES);

  g_free (output);
  g_strfreev (envp);
  g_free (threshold);
}

static void
run_duplicated_module_workload (const gchar * cache_dir,
                                gsize journal_threshold,
                                const gchar * module_dir,
                                guint * n_transforms)
{
  GumModule * modules[CACHE_DUPLICATE_N_COPIES];
  CounterFunc funcs[CACHE_DUPLICATE_N_COPIES];
  gint * expected[CACHE_DUPLICATE_N_COPIES];
  gint * counters[CACHE_DUPLICATE_N_COPIES];
  GArray * starts;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint i, j;

  for (i = 0; i != CACHE_DUPLICATE_N_COPIES; i++)
  {
    gchar * path;
    GError * error = NULL;

    path = make_duplicate_path (module_dir, i);
    modules[i] = gum_module_load (path, &error);
    g_assert_no_error (error);
    g_free (path);

    funcs[i] = GSIZE_TO_POINTER (gum_module_find_export_by_name (modules[i],
        CACHE_DUPLICATE_FUNCTION));
    g_assert_nonnull (funcs[i]);
    expected[i] = funcs[i] ();
  }
  g_assert_true (expected[0] != expected[1]);

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  gum_stalker_follow_me (stalker, transformer, NULL);
  for (i = 0; i != CACHE_DUPLICATE_N_COPIES; i++)
    counters[i] = funcs[i] ();
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  for (i = 0; i != CACHE_DUPLICATE_N_COPIES; i++)
  {
    const GumMemoryRange * range = gum_module_get_range (modules[i]);

    g_assert_true (counters[i] == expected[i]);

    n_transforms[i] = 0;
    for (j = 0; j != starts->len; j++)
    {
      if (GUM_MEMORY_RANGE_INCLUDES (range, g_array_index (starts, GumAddress,
          j)))
      {
        n_transforms[i]++;
      }
    }

    g_object_unref (modules[i]);
  }

  g_array_free (starts, TRUE);
}

static gboolean
skip_if_cache_is_unavailable (void)
{
  if (skip_if_stores_are_private ())
    return TRUE;

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
  if (!own_module_has_identity ())
  {
    g_test_skip ("Stalker cache is off: Gum's own module has neither a build "
        "ID nor a file identity");
    return TRUE;
  }
#endif

  return skip_if_cache_is_unsupported ();
}

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)

static gboolean
own_module_has_identity (void)
{
  gboolean has_identity;
  GumModule * module;

  module = gum_process_find_module_by_address (GUM_ADDRESS (gum_stalker_new));
  has_identity = module_has_build_id (module) ||
      mapping_has_file_identity (gum_module_get_range (module)->base_address);
  g_object_unref (module);

  return has_identity;
}

static gboolean
module_has_build_id (GumModule * module)
{
  gboolean found = FALSE;

  gum_module_enumerate_sections (module, find_build_id_section, &found);

  return found;
}

static gboolean
find_build_id_section (const GumSectionDetails * details,
                       gpointer user_data)
{
  gboolean * found = user_data;

  if (strcmp (details->name, ".note.gnu.build-id") != 0)
    return TRUE;

  *found = TRUE;
  return FALSE;
}

# ifdef HAVE_LINUX

static gboolean
mapping_has_file_identity (GumAddress address)
{
  gboolean has_identity = FALSE;
  gchar * maps;
  gchar ** lines, ** line;

  g_assert_true (g_file_get_contents ("/proc/self/maps", &maps, NULL, NULL));
  lines = g_strsplit (maps, "\n", -1);

  for (line = lines; *line != NULL; line++)
  {
    guint64 start, end, inode;
    gint path_offset = 0;
    struct stat st;

    if (sscanf (*line, "%" G_GINT64_MODIFIER "x-%" G_GINT64_MODIFIER "x %*s "
        "%*x %*x:%*x %" G_GINT64_MODIFIER "u %n", &start, &end, &inode,
        &path_offset) != 3)
    {
      continue;
    }

    if (address < start || address >= end)
      continue;

    has_identity = stat (*line + path_offset, &st) == 0 &&
        st.st_ino == inode;
    break;
  }

  g_strfreev (lines);
  g_free (maps);

  return has_identity;
}

# else

static gboolean
mapping_has_file_identity (GumAddress address)
{
  FileIdentityCheck check;

  check.address = address;
  check.has_identity = FALSE;

  _gum_freebsd_enumerate_vm_entries (getpid (), check_vm_entry_file_identity,
      &check);

  return check.has_identity;
}

static gboolean
check_vm_entry_file_identity (const struct kinfo_vmentry * entry,
                              gpointer user_data)
{
  FileIdentityCheck * check = user_data;
  struct stat st;

  if (check->address >= entry->kve_end)
    return TRUE;

  check->has_identity = check->address >= entry->kve_start &&
      entry->kve_type == KVME_TYPE_VNODE &&
      stat (entry->kve_path, &st) == 0 &&
      st.st_ino == entry->kve_vn_fileid;

  return FALSE;
}

# endif

#endif

static gboolean
skip_if_cache_is_unsupported (void)
{
  GumStalker * stalker;
  gboolean supported;
  GError * error = NULL;

  stalker = gum_stalker_new ();
  supported = gum_stalker_check_cache_support (stalker, &error);
  g_object_unref (stalker);

  if (supported)
    return FALSE;

  assert_cache_refusal_is_explained (error);
  g_print ("<skipping, %s> ", error->message);
  g_error_free (error);

  return TRUE;
}

static void
assert_cache_refusal_is_explained (const GError * error)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED);
#elif defined (HAVE_ARM) && __ARM_ARCH < 7
  if (cpu_has_thread_register ())
    g_assert_no_error (error);
  else
    g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED);
#elif defined (HAVE_ARM) && !defined (HAVE_FREEBSD)
  g_assert_no_error (error);
#elif defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_GLIBC) || \
    (defined (HAVE_ANDROID) && defined (HAVE_ARM64)) || \
    (defined (HAVE_FREEBSD) && !defined (HAVE_ARM))
  g_assert_no_error (error);
#else
  g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED);
  g_assert_false (_gum_stalker_generated_code_is_thread_agnostic ());
#endif
}

#if defined (HAVE_ARM) && __ARM_ARCH < 7

static gboolean
cpu_has_thread_register (void)
{
# ifdef HAVE_GETAUXVAL
  return (getauxval (AT_HWCAP) & (1U << 15)) != 0;
# else
  return FALSE;
# endif
}

#endif

static gboolean
skip_if_threads_cannot_be_modified (void)
{
  ParkedThread parked;
  GThread * thread;
  gboolean modified;

  g_mutex_init (&parked.mutex);
  g_cond_init (&parked.cond);
  parked.thread_id = 0;
  parked.released = FALSE;

  thread = g_thread_new ("stalker-test-parked", park_until_released, &parked);
  while (parked.thread_id == 0)
    g_thread_yield ();
  test_util_await_thread_parked (parked.thread_id);

  modified = gum_process_modify_thread (parked.thread_id,
      leave_thread_unmodified, NULL, GUM_MODIFY_THREAD_FLAGS_NONE);

  g_mutex_lock (&parked.mutex);
  parked.released = TRUE;
  g_cond_signal (&parked.cond);
  g_mutex_unlock (&parked.mutex);
  g_thread_join (thread);

  g_cond_clear (&parked.cond);
  g_mutex_clear (&parked.mutex);

  if (!modified)
    g_print ("<skipping, threads cannot be modified> ");

  return !modified;
}

static gpointer
park_until_released (gpointer data)
{
  ParkedThread * parked = data;

  g_mutex_lock (&parked->mutex);
  parked->thread_id = gum_process_get_current_thread_id ();
  while (!parked->released)
    g_cond_wait (&parked->cond, &parked->mutex);
  g_mutex_unlock (&parked->mutex);

  return NULL;
}

static void
leave_thread_unmodified (GumThreadId thread_id,
                         GumCpuContext * cpu_context,
                         gpointer user_data)
{
}

#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX) || \
    defined (HAVE_FREEBSD) || defined (HAVE_QNX)

static void
test_cache_of_module_copy (ModuleChangeFunc change)
{
  gchar * module_dir, * module_path;

  module_dir = make_cache_dir ();
  module_path = copy_module_without_build_id (module_dir);

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX)
  if (!skip_if_file_identity_is_unavailable (module_path))
#endif
    test_cache_of_module_file (module_path, change);

  remove_cache_dir (module_dir);
  g_free (module_path);
}

static gchar *
copy_module_without_build_id (const gchar * directory)
{
  gchar * data_dir, * source_path, * contents, * path;
  gsize size;

  data_dir = test_util_get_data_dir ();
  source_path = g_build_filename (data_dir, CACHE_TARGET_FILENAME, NULL);
  g_assert_true (g_file_get_contents (source_path, &contents, &size, NULL));

  path = g_build_filename (directory, CACHE_TARGET_FILENAME, NULL);
  test_util_set_file_contents (path, contents, size);

  g_free (contents);
  g_free (source_path);
  g_free (data_dir);

  return path;
}

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)

static gboolean
skip_if_file_identity_is_unavailable (const gchar * path)
{
  GMappedFile * file;
  gboolean available;

  file = g_mapped_file_new (path, FALSE, NULL);
  g_assert_nonnull (file);
  available = mapping_has_file_identity (
      GUM_ADDRESS (g_mapped_file_get_contents (file)));
  g_mapped_file_unref (file);

  if (available)
    return FALSE;

  g_test_skip ("File system reports other device numbers in maps than in "
      "stat");

  return TRUE;
}

#elif defined (HAVE_QNX)

static gboolean
skip_if_file_identity_is_unavailable (const gchar * path)
{
  if (test_util_loader_keeps_file_identity (path))
    return FALSE;

  g_test_skip ("Loader maps files without their identity");

  return TRUE;
}

#endif

static void
test_cache_of_module_file (const gchar * module_path,
                           ModuleChangeFunc change)
{
  gchar * cache_dir;

  cache_dir = make_cache_dir ();

  g_assert_cmpuint (run_cache_module_helper (cache_dir, module_path), >, 0);
  g_assert_cmpuint (run_cache_module_helper (cache_dir, module_path), ==, 0);

  if (change != NULL)
  {
    change (module_path);
    g_assert_cmpuint (run_cache_module_helper (cache_dir, module_path), >, 0);
  }

  remove_cache_dir (cache_dir);
}

static guint
run_cache_module_helper (const gchar * cache_dir,
                         const gchar * module_path)
{
  guint n_module_transforms;
  gchar ** envp;
  gchar * output;
  const gchar * line;

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_DIR_ENV, cache_dir, TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_MODULE_ENV, module_path, TRUE);

  output = run_test_helper ("/Core/Stalker/Cache/cache_module_helper", envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, CACHE_MODULE_HELPER_RESULT_FORMAT,
      &n_module_transforms), ==, 1);

  g_free (output);
  g_strfreev (envp);

  return n_module_transforms;
}

static void
replace_module_with_copy (const gchar * path)
{
  guint64 mtime;
  gchar * contents;
  gsize size;
#ifdef HAVE_QNX
  gint old_fd;
#else
  gchar * copy_path;
#endif

  mtime = query_modification_time (path);
  g_assert_true (g_file_get_contents (path, &contents, &size, NULL));

#ifdef HAVE_QNX
  old_fd = open (path, O_RDONLY);
  g_assert_cmpint (old_fd, !=, -1);
  test_util_set_file_contents (path, contents, size);
  set_modification_time (path, mtime);
  close (old_fd);
#else
  copy_path = g_strconcat (path, ".copy", NULL);
  test_util_set_file_contents (copy_path, contents, size);
  set_modification_time (copy_path, mtime);
  g_assert_cmpint (g_rename (copy_path, path), ==, 0);
  g_free (copy_path);
#endif

  g_free (contents);
}

#if defined (HAVE_WINDOWS)

static guint64
query_modification_time (const gchar * path)
{
  HANDLE file;
  FILETIME mtime;

  file = open_file_attributes (path, FILE_READ_ATTRIBUTES);
  g_assert_true (GetFileTime (file, NULL, NULL, &mtime));
  CloseHandle (file);

  return ((guint64) mtime.dwHighDateTime << 32) | mtime.dwLowDateTime;
}

static HANDLE
open_file_attributes (const gchar * path,
                      DWORD access)
{
  gunichar2 * path_utf16;
  HANDLE file;

  path_utf16 = g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  file = CreateFileW ((const WCHAR *) path_utf16, access,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
      OPEN_EXISTING, 0, NULL);
  g_assert_true (file != INVALID_HANDLE_VALUE);
  g_free (path_utf16);

  return file;
}

static void
set_modification_time (const gchar * path,
                       guint64 mtime)
{
  FILETIME time;
  HANDLE file;

  time.dwLowDateTime = (DWORD) mtime;
  time.dwHighDateTime = (DWORD) (mtime >> 32);

  file = open_file_attributes (path, FILE_WRITE_ATTRIBUTES);
  g_assert_true (SetFileTime (file, NULL, NULL, &time));
  CloseHandle (file);
}

#elif defined (HAVE_QNX)

static guint64
query_modification_time (const gchar * path)
{
  struct stat st;

  g_assert_cmpint (stat (path, &st), ==, 0);

  return st.st_mtime;
}

static void
set_modification_time (const gchar * path,
                       guint64 mtime)
{
  struct stat st;
  struct utimbuf times;

  g_assert_cmpint (stat (path, &st), ==, 0);
  times.actime = st.st_atime;
  times.modtime = mtime;

  g_assert_cmpint (utime (path, &times), ==, 0);
}

#else

static guint64
query_modification_time (const gchar * path)
{
  struct stat st;

  g_assert_cmpint (stat (path, &st), ==, 0);

  return ((guint64) st.st_mtim.tv_sec * MODIFICATION_TIME_UNITS_PER_SECOND) +
      st.st_mtim.tv_nsec;
}

static void
set_modification_time (const gchar * path,
                       guint64 mtime)
{
#ifdef HAVE_LINUX
  KernelTimespec times[2];
#else
  struct timespec times[2];
#endif

  times[0].tv_sec = 0;
  times[0].tv_nsec = UTIME_OMIT;
  times[1].tv_sec = mtime / MODIFICATION_TIME_UNITS_PER_SECOND;
  times[1].tv_nsec = mtime % MODIFICATION_TIME_UNITS_PER_SECOND;

#ifdef HAVE_LINUX
  g_assert_cmpint (syscall (__NR_utimensat, AT_FDCWD, path, times, 0), ==, 0);
#else
  g_assert_cmpint (utimensat (AT_FDCWD, path, times, 0), ==, 0);
#endif
}

#endif

static void
append_to_module (const gchar * path)
{
  guint64 mtime;
  FILE * file;
  const guint8 padding[16] = { 0, };

  mtime = query_modification_time (path);

  file = g_fopen (path, "ab");
  g_assert_nonnull (file);
  g_assert_cmpuint (fwrite (padding, 1, sizeof (padding), file), ==,
      sizeof (padding));
  g_assert_cmpint (fclose (file), ==, 0);

  set_modification_time (path, mtime);
}

static void
touch_module (const gchar * path)
{
  set_modification_time (path,
      query_modification_time (path) + MODIFICATION_TIME_UNITS_PER_SECOND);
}

static GumModule *
load_module (const gchar * path)
{
  GumModule * module;
  GError * error = NULL;

  module = gum_module_load (path, &error);
  g_assert_no_error (error);

  return module;
}

static guint
run_module_helper_workload (const gchar * cache_dir,
                            GumModule * module)
{
  guint n_module_transforms = 0;
  DataModuleFunc func;
  gint expected_result, result;
  GArray * starts;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  const GumMemoryRange * range;
  guint i;

  func = GSIZE_TO_POINTER (gum_module_find_export_by_name (module,
      CACHE_TARGET_FUNCTION));
  g_assert_nonnull (func);
  expected_result = func ();

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  gum_stalker_follow_me (stalker, transformer, NULL);
  result = func ();
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpint (result, ==, expected_result);

  range = gum_module_get_range (module);
  for (i = 0; i != starts->len; i++)
  {
    GumAddress start = g_array_index (starts, GumAddress, i);

    if (GUM_MEMORY_RANGE_INCLUDES (range, start))
      n_module_transforms++;
  }

  g_array_free (starts, TRUE);

  return n_module_transforms;
}

#endif

#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)

static gint
create_anonymous_file (const gchar * name)
{
  gint fd;

  fd = syscall (__NR_memfd_create, name, 0);
  g_assert_cmpint (fd, !=, -1);

  return fd;
}

static GumModule *
load_module_from_fd (gint fd)
{
  GumModule * module;
  gchar * path;

  path = g_strdup_printf ("/proc/self/fd/%d", fd);
  module = load_module (path);
  g_free (path);

  return module;
}

#elif defined (HAVE_FREEBSD) && !defined (HAVE_PROSPERO)

static gint
create_anonymous_file (const gchar * name)
{
  gint fd;

  fd = memfd_create (name, 0);
  g_assert_cmpint (fd, !=, -1);

  return fd;
}

static GumModule *
load_module_from_fd (gint fd)
{
  gpointer handle;
  GumModule * module;

  handle = fdlopen (fd, RTLD_LAZY);
  g_assert_nonnull (handle);

  module = gum_process_find_module_by_address (
      GUM_ADDRESS (dlsym (handle, CACHE_TARGET_FUNCTION)));
  g_assert_nonnull (module);

  return module;
}

#endif

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX)

static void
test_cache_of_module (GumModule * module,
                      const gchar * function_name,
                      gboolean expect_cached)
{
  DataModuleFunc func;
  gint expected_result;
  gchar * cache_dir;
  GArray * cold_starts, * warm_starts;

  func = GSIZE_TO_POINTER (gum_module_find_export_by_name (module,
      function_name));
  g_assert_nonnull (func);
  expected_result = func ();

  cache_dir = make_cache_dir ();
  cold_starts = run_data_module_workload (cache_dir, func, expected_result);
  warm_starts = run_data_module_workload (cache_dir, func, expected_result);

  g_assert_true (block_starts_contain (cold_starts, func));
  g_assert_true (block_starts_contain (cold_starts, cache_workload_leaf));
  g_assert_false (block_starts_contain (warm_starts, cache_workload_leaf));
  if (expect_cached)
    g_assert_false (block_starts_contain (warm_starts, func));
  else
    g_assert_true (block_starts_contain (warm_starts, func));

  g_array_free (warm_starts, TRUE);
  g_array_free (cold_starts, TRUE);
  remove_cache_dir (cache_dir);
}

static GArray *
run_data_module_workload (const gchar * cache_dir,
                          DataModuleFunc func,
                          gint expected_result)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  GArray * starts;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint workload_result;
  gint func_result;

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);

  stalker = make_cache_stalker (cache_dir, CACHE_KEEP_JOURNAL);

  gum_stalker_follow_me (stalker, transformer, NULL);
  workload_result = cache_workload (iterations);
  func_result = func ();
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (workload_result, ==,
      cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpint (func_result, ==, expected_result);

  return starts;
}

static void
test_cache_of_data_module (const gchar * filename,
                           const gchar * function_name,
                           gboolean expect_cached)
{
  gchar * data_dir, * path;
  GumModule * module;

  data_dir = test_util_get_data_dir ();
  path = g_build_filename (data_dir, filename, NULL);
  module = load_module (path);

  test_cache_of_module (module, function_name, expect_cached);

  g_object_unref (module);
  g_free (path);
  g_free (data_dir);
}

#endif
