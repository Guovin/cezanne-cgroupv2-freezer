/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Redmi M2006J10C, V12.5.11.0.RJNCNXM, 4.14.186-gbc682460573f.
 * Image SHA256 70642b0e7cd4c575ed27906a7dbcf4dd1f3359d73d22a42f2b4823cdffae7bd1.
 * Compile-time profile only. Never use these values as a generic 4.14 fallback. */
#include <common.h>

#define CEZ_WCHAN "proc_pid_wchan$c0c0851e7ebb6aa02913309d05058bb8"
#define CEZ_EVENTS "cgroup_events_show$3faf53fef6e1888a28d77ffd38cf929b"
#define CEZ_PROCS "cgroup_procs_write$3faf53fef6e1888a28d77ffd38cf929b"

static const struct struct_offset struct_offset = {
    .cgroup_flags = 0xb8,                 // cgroup_clone_children_read
    .css_set_dfl_cgrp = 0x40,             // cgroup_procs_write, cgroup_fork's init_css_set relocation
    .seq_file_private = 0x78,             // cgroup_seqfile_show
    .signal_struct_flags = 0x6c,          // do_group_exit
    .signal_struct_group_exit_task = 0x60,
    .task_struct_flags = 0x44,            // freezing_slow_path
    .task_struct_jobctl = 0x578,          // task_clear_jobctl_trapping
    .task_struct_signal = 0x7c8,          // tty_audit_fork, do_group_exit
    .task_struct_state = 0x30,            // schedule_timeout_interruptible
    .css_task_iter_start_arity = 3,
    .cgroup_kn_lock_live_arity = 2,
    .cftype_flags_offset = 0x50,
    .cftype_show_offset = 0x98,
    .cftype_write_offset = 0xc8,
    .cftype_stride = 0xd8,
    .kernfs_owner_fixup = 0,              // cgroup_addrm_files already calls kernfs_setattr
};

_Static_assert(sizeof(struct css_task_iter) >= 0x80, "iterator storage");
_Static_assert(__builtin_offsetof(struct kernfs_node, parent) == 8, "kernfs parent");
_Static_assert(__builtin_offsetof(struct kernfs_node, name) == 16, "kernfs name");
_Static_assert(__builtin_offsetof(struct cgroup_subsys_state, cgroup) == 0, "css prefix");
_Static_assert(__builtin_offsetof(struct cgroup, self) == 0, "cgroup prefix");

static int (*cez_events_show)(struct seq_file*, void*);
static int (*cez_sigtimedwait)(void*, void*, void*);
static bool (*cez_on_dfl)(struct cgroup*);

/* Verified on this Image, including the pair in do_send_sig_info
 * (0x1a13e0 and 0x1a1458..0x1a145c) and exit_signals at 0x1a4238. */
#define CEZ_SIGLOCK_OFFSET 0x808U
#define CEZ_PF_EXITING 0x4U
static void* (*cez_lock_signal)(struct task_struct*, unsigned long*);
static void (*cez_unlock_signal)(void*, unsigned long);
static void (*cez_usleep)(unsigned long, unsigned long);
static int (*cez_tid)(struct task_struct*, int, void*);

/* Compare symbol distances, independent of KASLR. Only call functions resolved
 * by name. Never synthesize a function pointer from an offset. */
static int cez_check_target(void) {
  if (kver != VERSION(4, 14, 186) || kpver != VERSION(0, 13, 3)) {
    logkm("cezanne: incompatible kernel=%x KP=%x\n", kver, kpver);
    return -ENODEV;
  }
  static const struct {
    const char* name;
    unsigned int pos;
  } expected[] = {
      {"__lock_task_sighand", 0x1a16f4}, {"_raw_spin_unlock_irqrestore", 0x141f160},
      {"signal_wake_up_state", 0x1a129c}, {"recalc_sigpending", 0x1a0824},
      {"__task_pid_nr_ns", 0x1bacdc}, {"usleep_range", 0x141e1fc}, {"exit_signals", 0x1a41b4},
      {"do_sigtimedwait", 0x1aa334}, {"do_notify_resume", 0x1666a0},
      {"get_signal", 0x1a32c4}, {CEZ_WCHAN, 0x4430f0}, {CEZ_PROCS, 0x28c618},
      {CEZ_EVENTS, 0x28d08c}, {"cgroup_on_dfl", 0x2819a8}, {"cgroup_addrm_files", 0x28a054},
      {"css_set_move_task", 0x289064}, {"css_task_iter_start", 0x28720c},
      {"cgroup_kn_lock_live", 0x282210}, {"cgroup_init_cftypes", 0x2884a0},
      {"task_clear_jobctl_trapping", 0x1a095c}, {"tty_audit_fork", 0x70763c},
      {"schedule_timeout_interruptible", 0x141e17c}, {"freezing_slow_path", 0x249e98},
  };
  unsigned long anchor = kallsyms_lookup_name("cgroup_fork");
  if (!anchor)
    return -ENOENT;
  for (unsigned int i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
    unsigned long address = kallsyms_lookup_name(expected[i].name);
    if (!address || address - anchor != (unsigned long)expected[i].pos - 0x288b60UL) {
      logkm("cezanne: kernel layout mismatch at %s\n", expected[i].name);
      return -ENODEV;
    }
  }
  proc_pid_wchan = (typeof(proc_pid_wchan))kallsyms_lookup_name(CEZ_WCHAN);
  cez_events_show = (typeof(cez_events_show))kallsyms_lookup_name(CEZ_EVENTS);
  cez_sigtimedwait = (typeof(cez_sigtimedwait))kallsyms_lookup_name("do_sigtimedwait");
  cez_on_dfl = (typeof(cez_on_dfl))kallsyms_lookup_name("cgroup_on_dfl");
  cez_lock_signal = (typeof(cez_lock_signal))kallsyms_lookup_name("__lock_task_sighand");
  cez_unlock_signal = (typeof(cez_unlock_signal))kallsyms_lookup_name("_raw_spin_unlock_irqrestore");
  cez_usleep = (typeof(cez_usleep))kallsyms_lookup_name("usleep_range");
  cez_tid = (typeof(cez_tid))kallsyms_lookup_name("__task_pid_nr_ns");
  return proc_pid_wchan && cez_events_show && cez_on_dfl && cez_lock_signal && cez_unlock_signal && cez_usleep
                 && cez_tid && cez_sigtimedwait && thread_info_in_task && sp_el0_is_current
             ? 0
             : -ENOENT;
}
