/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Read-time freezer completion for this device. A write to cgroup.freeze
 * requests a stop. Only a task inside our freezer trap can confirm it.
 * Table entries are compared by value, never dereferenced. A missing slot,
 * a pending stop, a disappearing group or a walk over budget fails closed.
 * No memory allocation or waiting on the signal path. */
#define CEZ_SLOT_COUNT 8192U
#define CEZ_PROBES 48U
#define CEZ_WALK_LIMIT 4096U
static unsigned int cez_slot_misses;
static uintptr_t cez_sleepers[CEZ_SLOT_COUNT];

static unsigned int cez_index(struct task_struct* t, unsigned int probe) {
  uintptr_t addr = (uintptr_t)t;
  // Mix aligned slab addresses before taking the high 13 bits.
  unsigned int mixed = (unsigned int)((addr >> 6) ^ (addr >> 32)) * 2654435761U;
  return ((mixed >> 19) + probe) & (CEZ_SLOT_COUNT - 1);
}

static uintptr_t* cez_park(struct task_struct* t) {
  for (unsigned int i = 0; i < CEZ_PROBES; ++i) {
    uintptr_t expected = 0;
    uintptr_t* slot = &cez_sleepers[cez_index(t, i)];
    if (__atomic_compare_exchange_n(slot, &expected, (uintptr_t)t, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
      return slot;
  }
  __atomic_fetch_add(&cez_slot_misses, 1U, __ATOMIC_RELAXED);
  return NULL;
}

static bool cez_parked(struct task_struct* t) {
  for (unsigned int i = 0; i < CEZ_PROBES; ++i) {
    uintptr_t* slot = &cez_sleepers[cez_index(t, i)];
    if (__atomic_load_n(slot, __ATOMIC_ACQUIRE) != (uintptr_t)t)
      continue;
    return (__atomic_load_n(task_jobctl_ptr(t), __ATOMIC_ACQUIRE) & JOBCTL_TRAP_FREEZE)
        && __atomic_load_n(task_state_ptr(t), __ATOMIC_ACQUIRE) == TASK_INTERRUPTIBLE
        && __atomic_load_n(slot, __ATOMIC_ACQUIRE) == (uintptr_t)t;
  }
  return false;
}

static bool cez_requested(struct cgroup* cg) {
  return (__atomic_load_n(cgroup_flags_ptr(cg), __ATOMIC_ACQUIRE) & (1UL << CGRP_FREEZE)) != 0;
}

static bool cfv2_active(void);

static bool cez_pending(struct task_struct* t) {
  // This Image stores thread_info at task offset zero, TIF_SIGPENDING is bit 0.
  return (__atomic_load_n(&((struct thread_info*)t)->flags, __ATOMIC_ACQUIRE) & (1UL << TIF_SIGPENDING)) != 0;
}

/* Do not use the signal lock helper in the css_set_move_task callback
 * (different lock context). Only called by a process-context group write. */
static bool cez_signal_task(struct task_struct* t, bool freeze, bool retry) {
  unsigned long irq;
  void* sighand = cez_lock_signal(t, &irq);
  if (!sighand)
    return false;
  bool sent = false;
  if (!retry) {
    if (!freeze || !(task_flags(t) & CEZ_PF_EXITING)) {
      cgroup_freeze_task(t, freeze);
      sent = true;
    }
  } else {
    unsigned long ctl = __atomic_load_n(task_jobctl_ptr(t), __ATOMIC_ACQUIRE);
    long state = __atomic_load_n(task_state_ptr(t), __ATOMIC_ACQUIRE);
    if ((ctl & (JOBCTL_PENDING_MASK | JOBCTL_TRAP_FREEZE)) == JOBCTL_TRAP_FREEZE
        && (state == 0 || state == TASK_INTERRUPTIBLE)
        && !(task_flags(t) & (PF_KTHREAD | CEZ_PF_EXITING)) && !cez_pending(t) && !cez_parked(t)) {
      // recalc_sigpending at 0x1a0824 tests 0x1a in jobctl byte 2.
      // It does not account for this backport's bit 23. Re-notify only
      // an outstanding request, without modifying jobctl on a retry.
      signal_wake_up_state(t, 0);
      sent = true;
    }
  }
  cez_unlock_signal((char*)sighand + CEZ_SIGLOCK_OFFSET, irq);
  return sent;
}

struct cez_report {
  unsigned int tasks, parked, no_trap, pending, blocked, rearmed, incomplete;
  int tid;
  long state;
  unsigned int trap, tif, slot_misses;
};

/* Under the live cgroup lock. Never carry a task pointer across iterations.
 * Events are strictly observational and can short circuit on first failure. */
static bool cez_scan(struct cgroup* root, struct cez_report* report, bool retry) {
  struct cgroup_subsys_state* css;
  unsigned int groups = 0, tasks = 0;
  bool all = true;
  css_for_each_descendant_pre(css, &root->self) {
    if (++groups > CEZ_WALK_LIMIT || !css->cgroup || !cez_requested(css->cgroup))
      goto incomplete;
    struct css_task_iter it;
    struct task_struct* t;
    css_task_iter_start(css, 0, &it);
    while ((t = css_task_iter_next(&it))) {
      if (++tasks > CEZ_WALK_LIMIT) {
        css_task_iter_end(&it);
        goto incomplete;
      }
      bool kernel = (task_flags(t) & PF_KTHREAD) != 0;
      bool parked = !kernel && cez_parked(t);
      if (!parked)
        all = false;
      if (!report) {
        if (!parked) {
          css_task_iter_end(&it);
          return false;
        }
        continue;
      }
      ++report->tasks;
      if (parked) {
        ++report->parked;
        continue;
      }
      bool trap = (__atomic_load_n(task_jobctl_ptr(t), __ATOMIC_ACQUIRE) & JOBCTL_TRAP_FREEZE) != 0;
      long state = __atomic_load_n(task_state_ptr(t), __ATOMIC_ACQUIRE);
      bool tif = cez_pending(t);
      report->no_trap += !trap;
      report->pending += tif;
      report->blocked += (state != 0 && state != TASK_INTERRUPTIBLE);
      if (report->tasks == report->parked + 1) {
        report->tid = cez_tid(t, 0, NULL);
        report->state = state;
        report->trap = trap;
        report->tif = tif;
      }
      if (retry && !kernel && trap && !tif && report->rearmed < 64 && cez_signal_task(t, true, true))
        ++report->rearmed;
    }
    css_task_iter_end(&it);
  }
  if (groups && cez_requested(root))
    return all;
incomplete:
  if (report)
    report->incomplete = 1;
  return false;
}

// Bounded diagnostics on writes only. Never print addresses or process names.
static unsigned int cez_logs;
// Cumulative since load. A restored notification alone is never proof of a stop.
static unsigned int cez_wait_rearms;
static void cez_report_once(const char* stage, struct cez_report* r) {
  if (r->tasks < 2 && !r->incomplete && r->tasks == r->parked)
    return;
  if (__atomic_load_n(&cez_logs, __ATOMIC_RELAXED) >= 64 ||
      __atomic_fetch_add(&cez_logs, 1U, __ATOMIC_RELAXED) >= 64)
    return;
  r->slot_misses = __atomic_load_n(&cez_slot_misses, __ATOMIC_RELAXED);
  logkm("r6 %s parked=%u/%u no_trap=%u pending=%u blocked=%u retry=%u first_tid=%d state=%lx trap=%u tif=%u misses=%u incomplete=%u sigwait=%u\n",
        stage, r->parked, r->tasks, r->no_trap, r->pending, r->blocked, r->rearmed,
        r->tid, (unsigned long)r->state, r->trap, r->tif, r->slot_misses, r->incomplete,
        __atomic_load_n(&cez_wait_rearms, __ATOMIC_RELAXED));
}

/* The kernfs write owns the active file node. Delay only outside the
 * cgroup/iterator/signal locks. Never retain a cgroup or a task over a
 * sleep. If a thaw wins the race, leave it alone. No deferred work. */
static void cez_retry_write(struct kernfs_node* kn) {
  for (unsigned int n = 0; n < 2; ++n) {
    unsigned long us = n ? 8000 : 2000;
    cez_usleep(us, us + 500);
    struct cgroup* live = cgroup_kn_lock_live(kn, false);
    if (!live)
      return;
    if (!cez_requested(live)) {
      cgroup_kn_unlock(kn);
      return;
    }
    struct cez_report report = {};
    bool complete = cez_scan(live, &report, true);
    cgroup_kn_unlock(kn);
    cez_report_once(n ? "check2" : "check1", &report);
    if (complete || report.incomplete)
      return;
  }
}

/* Keep the native "populated" line. This 4.14 build has no native frozen
 * field. Append a snapshot only, without claiming POLLPRI notification support. */
static void cez_events_after(hook_fargs2_t* args, void* udata) {
  if (!cfv2_active() || (int)args->ret || !args->arg0)
    return;
  struct seq_file* seq = (struct seq_file*)args->arg0;
  struct kernfs_open_file* of = seq_file_private(seq);
  if (!of || !of->kn)
    return;
  struct cgroup_subsys_state* css = kfunc(of_css)(of);
  if (!css || !css->cgroup)
    return;
  bool frozen = false;
  if (cez_requested(css->cgroup)) {
    struct cgroup* live = cgroup_kn_lock_live(of->kn, false);
    if (live) {
      frozen = cez_scan(live, NULL, false);
      cgroup_kn_unlock(of->kn);
    }
  }
  kfunc(seq_printf)(seq, "frozen %d\n", (int)frozen);
}
