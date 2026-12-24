/*
 * linux/kernel/seccomp.c
 *
 * Copyright 2004-2005  Andrea Arcangeli <andrea@cpushare.com>
 * Copyright (C) 2012 Google, Inc.
 *   Will Drewry <wad@chromium.org>
 *
 * Backported SECCOMP_MODE_FILTER + seccomp(2) + TSYNC for Linux 3.4 (ARM).
 */

#include <linux/atomic.h>
#include <linux/audit.h>
#include <linux/compat.h>
#include <linux/filter.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <asm/syscall.h>

static int mode1_syscalls[] = {
	__NR_seccomp_read, __NR_seccomp_write, __NR_seccomp_exit, __NR_seccomp_sigreturn,
	0,
};

#ifdef CONFIG_SECCOMP_FILTER
#define MAX_INSNS_PER_PATH ((1 << 15) / sizeof(struct sock_filter))
#define SECCOMP_MAX_INSNS 4096
#ifndef BPF_XOR
#define BPF_XOR 0xa0
#endif

struct seccomp_filter {
	atomic_t usage;
	struct seccomp_filter *prev;
	unsigned short len;
	struct sock_filter insns[0];
};

static bool seccomp_bpf_load(const struct seccomp_data *sd, u32 k, u32 *val)
{
	if ((k & 3) || k >= sizeof(*sd))
		return false;
	memcpy(val, ((const u8 *)sd) + k, sizeof(u32));
	return true;
}

static int seccomp_check_filter(struct sock_filter *filter, unsigned int flen)
{
	unsigned int pc;

	if (flen == 0 || flen > SECCOMP_MAX_INSNS)
		return -EINVAL;

	for (pc = 0; pc < flen; pc++) {
		struct sock_filter *test = &filter[pc];
		u16 code = test->code;
		u32 k = test->k;

		switch (code) {
		case BPF_LD | BPF_W | BPF_ABS:
			if ((k & 3) || k >= sizeof(struct seccomp_data))
				return -EINVAL;
			break;
		case BPF_LD | BPF_W | BPF_LEN:
		case BPF_LDX | BPF_W | BPF_LEN:
		case BPF_LD | BPF_IMM:
		case BPF_LDX | BPF_IMM:
		case BPF_MISC | BPF_TAX:
		case BPF_MISC | BPF_TXA:
		case BPF_ALU | BPF_ADD | BPF_K:
		case BPF_ALU | BPF_ADD | BPF_X:
		case BPF_ALU | BPF_SUB | BPF_K:
		case BPF_ALU | BPF_SUB | BPF_X:
		case BPF_ALU | BPF_MUL | BPF_K:
		case BPF_ALU | BPF_MUL | BPF_X:
		case BPF_ALU | BPF_DIV | BPF_X:
		case BPF_ALU | BPF_AND | BPF_K:
		case BPF_ALU | BPF_AND | BPF_X:
		case BPF_ALU | BPF_OR | BPF_K:
		case BPF_ALU | BPF_OR | BPF_X:
		case BPF_ALU | BPF_XOR | BPF_K:
		case BPF_ALU | BPF_XOR | BPF_X:
		case BPF_ALU | BPF_LSH | BPF_K:
		case BPF_ALU | BPF_LSH | BPF_X:
		case BPF_ALU | BPF_RSH | BPF_K:
		case BPF_ALU | BPF_RSH | BPF_X:
		case BPF_ALU | BPF_NEG:
		case BPF_RET | BPF_K:
		case BPF_RET | BPF_A:
			break;
		case BPF_ALU | BPF_DIV | BPF_K:
			if (k == 0)
				return -EINVAL;
			break;
		case BPF_LD | BPF_MEM:
		case BPF_LDX | BPF_MEM:
		case BPF_ST:
		case BPF_STX:
			if (k >= BPF_MEMWORDS)
				return -EINVAL;
			break;
		case BPF_JMP | BPF_JA:
			if (k >= (unsigned int)(flen - pc - 1))
				return -EINVAL;
			break;
		case BPF_JMP | BPF_JEQ | BPF_K:
		case BPF_JMP | BPF_JEQ | BPF_X:
		case BPF_JMP | BPF_JGE | BPF_K:
		case BPF_JMP | BPF_JGE | BPF_X:
		case BPF_JMP | BPF_JGT | BPF_K:
		case BPF_JMP | BPF_JGT | BPF_X:
		case BPF_JMP | BPF_JSET | BPF_K:
		case BPF_JMP | BPF_JSET | BPF_X:
			if (pc + test->jt + 1 >= flen ||
			    pc + test->jf + 1 >= flen)
				return -EINVAL;
			break;
		default:
			return -EINVAL;
		}
	}

	if (BPF_CLASS(filter[flen - 1].code) != BPF_RET)
		return -EINVAL;

	return 0;
}

static u32 seccomp_run_bpf(const struct seccomp_data *sd,
			   const struct seccomp_filter *fp)
{
	u32 A = 0;
	u32 X = 0;
	u32 mem[BPF_MEMWORDS];
	unsigned int pc;

	memset(mem, 0, sizeof(mem));

	for (pc = 0; pc < fp->len; pc++) {
		const struct sock_filter *insn = &fp->insns[pc];
		u32 k = insn->k;

		switch (insn->code) {
		case BPF_LD | BPF_W | BPF_ABS:
			if (!seccomp_bpf_load(sd, k, &A))
				return SECCOMP_RET_KILL;
			break;
		case BPF_LD | BPF_W | BPF_LEN:
			A = sizeof(*sd);
			break;
		case BPF_LDX | BPF_W | BPF_LEN:
			X = sizeof(*sd);
			break;
		case BPF_LD | BPF_IMM: A = k; break;
		case BPF_LDX | BPF_IMM: X = k; break;
		case BPF_LD | BPF_MEM: A = mem[k]; break;
		case BPF_LDX | BPF_MEM: X = mem[k]; break;
		case BPF_ST: mem[k] = A; break;
		case BPF_STX: mem[k] = X; break;
		case BPF_MISC | BPF_TAX: X = A; break;
		case BPF_MISC | BPF_TXA: A = X; break;
		case BPF_ALU | BPF_ADD | BPF_K: A += k; break;
		case BPF_ALU | BPF_ADD | BPF_X: A += X; break;
		case BPF_ALU | BPF_SUB | BPF_K: A -= k; break;
		case BPF_ALU | BPF_SUB | BPF_X: A -= X; break;
		case BPF_ALU | BPF_MUL | BPF_K: A *= k; break;
		case BPF_ALU | BPF_MUL | BPF_X: A *= X; break;
		case BPF_ALU | BPF_DIV | BPF_K: A /= k; break;
		case BPF_ALU | BPF_DIV | BPF_X:
			if (X == 0)
				return SECCOMP_RET_KILL;
			A /= X;
			break;
		case BPF_ALU | BPF_AND | BPF_K: A &= k; break;
		case BPF_ALU | BPF_AND | BPF_X: A &= X; break;
		case BPF_ALU | BPF_OR | BPF_K:  A |= k; break;
		case BPF_ALU | BPF_OR | BPF_X:  A |= X; break;
		case BPF_ALU | BPF_XOR | BPF_K: A ^= k; break;
		case BPF_ALU | BPF_XOR | BPF_X: A ^= X; break;
		case BPF_ALU | BPF_LSH | BPF_K: A <<= k; break;
		case BPF_ALU | BPF_LSH | BPF_X: A <<= X; break;
		case BPF_ALU | BPF_RSH | BPF_K: A >>= k; break;
		case BPF_ALU | BPF_RSH | BPF_X: A >>= X; break;
		case BPF_ALU | BPF_NEG:         A = -A; break;
		case BPF_JMP | BPF_JA:
			pc += k;
			break;
		case BPF_JMP | BPF_JEQ | BPF_K:
			pc += (A == k) ? insn->jt : insn->jf;
			break;
		case BPF_JMP | BPF_JEQ | BPF_X:
			pc += (A == X) ? insn->jt : insn->jf;
			break;
		case BPF_JMP | BPF_JGE | BPF_K:
			pc += (A >= k) ? insn->jt : insn->jf;
			break;
		case BPF_JMP | BPF_JGE | BPF_X:
			pc += (A >= X) ? insn->jt : insn->jf;
			break;
		case BPF_JMP | BPF_JGT | BPF_K:
			pc += (A > k) ? insn->jt : insn->jf;
			break;
		case BPF_JMP | BPF_JGT | BPF_X:
			pc += (A > X) ? insn->jt : insn->jf;
			break;
		case BPF_JMP | BPF_JSET | BPF_K:
			pc += (A & k) ? insn->jt : insn->jf;
			break;
		case BPF_JMP | BPF_JSET | BPF_X:
			pc += (A & X) ? insn->jt : insn->jf;
			break;
		case BPF_RET | BPF_K:
			return k;
		case BPF_RET | BPF_A:
			return A;
		default:
			return SECCOMP_RET_KILL;
		}
	}
	return SECCOMP_RET_KILL;
}

static u32 seccomp_run_filters(int syscall)
{
	struct seccomp_filter *f = current->seccomp.filter;
	struct seccomp_data sd;
	struct pt_regs *regs = task_pt_regs(current);
	unsigned long args[6];
	u32 ret = SECCOMP_RET_ALLOW;
	int i;

	if (unlikely(!f))
		return SECCOMP_RET_KILL;

	memset(&sd, 0, sizeof(sd));
	sd.nr = syscall;
	sd.arch = syscall_get_arch(current, regs);
	sd.instruction_pointer = instruction_pointer(regs);
	syscall_get_arguments(current, regs, 0, 6, args);
	for (i = 0; i < 6; i++)
		sd.args[i] = args[i];

	for (; f; f = f->prev) {
		u32 cur_ret = seccomp_run_bpf(&sd, f);
		if ((cur_ret & SECCOMP_RET_ACTION) < (ret & SECCOMP_RET_ACTION))
			ret = cur_ret;
	}
	return ret;
}

static struct seccomp_filter *seccomp_prepare_filter(struct sock_fprog *fprog)
{
	struct seccomp_filter *sfilter;
	unsigned long fp_size;
	long ret;

	if (!fprog || !fprog->filter)
		return ERR_PTR(-EFAULT);
	if (fprog->len == 0 || fprog->len > SECCOMP_MAX_INSNS)
		return ERR_PTR(-EINVAL);

	fp_size = fprog->len * sizeof(struct sock_filter);
	sfilter = kzalloc(sizeof(*sfilter) + fp_size, GFP_KERNEL);
	if (!sfilter)
		return ERR_PTR(-ENOMEM);

	if (copy_from_user(sfilter->insns, fprog->filter, fp_size)) {
		ret = -EFAULT;
		goto free_filter;
	}

	ret = seccomp_check_filter(sfilter->insns, fprog->len);
	if (ret)
		goto free_filter;

	sfilter->len = fprog->len;
	atomic_set(&sfilter->usage, 1);
	return sfilter;

free_filter:
	kfree(sfilter);
	return ERR_PTR(ret);
}

static struct seccomp_filter *seccomp_prepare_user_filter(const char __user *user_filter)
{
	struct sock_fprog fprog;

	if (copy_from_user(&fprog, user_filter, sizeof(fprog)))
		return ERR_PTR(-EFAULT);

	return seccomp_prepare_filter(&fprog);
}

static void __put_seccomp_filter(struct seccomp_filter *orig)
{
	while (orig && atomic_dec_and_test(&orig->usage)) {
		struct seccomp_filter *freeme = orig;
		orig = orig->prev;
		kfree(freeme);
	}
}

void put_seccomp_filter(struct task_struct *tsk)
{
	__put_seccomp_filter(tsk->seccomp.filter);
	tsk->seccomp.filter = NULL;
}

void get_seccomp_filter(struct task_struct *tsk)
{
	struct seccomp_filter *orig = tsk->seccomp.filter;
	if (!orig)
		return;
	atomic_inc(&orig->usage);
}

void copy_seccomp(struct task_struct *p)
{
	get_seccomp_filter(p);
	if (p->seccomp.mode != SECCOMP_MODE_DISABLED)
		set_tsk_thread_flag(p, TIF_SECCOMP);
}

static inline int is_ancestor(struct seccomp_filter *parent,
			      struct seccomp_filter *child)
{
	if (!parent)
		return 1;
	for (; child; child = child->prev) {
		if (child == parent)
			return 1;
	}
	return 0;
}

static inline void seccomp_assign_mode(struct task_struct *task,
				       unsigned long seccomp_mode)
{
	task->seccomp.mode = seccomp_mode;
	smp_mb();
	set_tsk_thread_flag(task, TIF_SECCOMP);
}

static pid_t seccomp_can_sync_threads(void)
{
	struct task_struct *thread, *caller;

	caller = current;
	thread = caller;
	do {
		if (thread == caller)
			continue;
		if (thread->seccomp.mode == SECCOMP_MODE_DISABLED ||
		    (thread->seccomp.mode == SECCOMP_MODE_FILTER &&
		     is_ancestor(thread->seccomp.filter,
				 caller->seccomp.filter)))
			continue;
		return task_pid_vnr(thread);
	} while_each_thread(caller, thread);

	return 0;
}

static void seccomp_sync_threads(void)
{
	struct task_struct *thread, *caller = current;

	thread = caller;
	do {
		struct seccomp_filter *old;
		if (thread == caller)
			continue;
		old = thread->seccomp.filter;
		get_seccomp_filter(caller);
		thread->seccomp.filter = caller->seccomp.filter;
		if (thread->seccomp.mode == SECCOMP_MODE_DISABLED) {
			thread->no_new_privs = 1;
			seccomp_assign_mode(thread, SECCOMP_MODE_FILTER);
		}
		__put_seccomp_filter(old);
	} while_each_thread(caller, thread);
}

static long seccomp_attach_filter(unsigned int flags,
				  struct seccomp_filter *filter)
{
	unsigned long total_insns;
	struct seccomp_filter *walker;

	total_insns = filter->len;
	for (walker = current->seccomp.filter; walker; walker = walker->prev)
		total_insns += walker->len + 4;
	if (total_insns > MAX_INSNS_PER_PATH)
		return -ENOMEM;

	filter->prev = current->seccomp.filter;
	current->seccomp.filter = filter;

	if (flags & SECCOMP_FILTER_FLAG_TSYNC) {
		pid_t failed;
		failed = seccomp_can_sync_threads();
		if (failed) {
			current->seccomp.filter = filter->prev;
			filter->prev = NULL;
			return failed;
		}
		seccomp_sync_threads();
	}

	return 0;
}

static void seccomp_send_sigsys(int syscall, int reason)
{
	struct siginfo info;
	struct pt_regs *regs = task_pt_regs(current);

	memset(&info, 0, sizeof(info));
	info.si_signo = SIGSYS;
	info.si_code = SYS_SECCOMP;
	info.si_call_addr = (void __user *)instruction_pointer(regs);
	info.si_errno = reason;
	info.si_arch = syscall_get_arch(current, regs);
	info.si_syscall = syscall;
	force_sig_info(SIGSYS, &info, current);
}

static int __secure_computing_filter(int this_syscall)
{
	u32 action;
	int data;

	action = seccomp_run_filters(this_syscall);
	data = action & SECCOMP_RET_DATA;
	action &= SECCOMP_RET_ACTION;

	switch (action) {
	case SECCOMP_RET_ALLOW:
		return 0;
	case SECCOMP_RET_ERRNO:
		if (data > MAX_ERRNO)
			data = MAX_ERRNO;
		syscall_set_return_value(current, task_pt_regs(current),
					 -data, 0);
		return -1;
	case SECCOMP_RET_TRAP:
		syscall_rollback(current, task_pt_regs(current));
		seccomp_send_sigsys(this_syscall, data);
		return -1;
	case SECCOMP_RET_TRACE:
		syscall_set_return_value(current, task_pt_regs(current),
					 -ENOSYS, 0);
		return -1;
	case SECCOMP_RET_KILL:
	default:
		do_exit(SIGSYS);
		return -1;
	}
}
#else
static inline int __secure_computing_filter(int this_syscall)
{
	do_exit(SIGKILL);
	return -1;
}
#endif

int __secure_computing(int this_syscall)
{
	int mode = current->seccomp.mode;
	int *syscall;

	switch (mode) {
	case SECCOMP_MODE_STRICT:
		syscall = mode1_syscalls;
		do {
			if (*syscall == this_syscall)
				return 0;
		} while (*++syscall);
		do_exit(SIGKILL);
		return -1;
	case SECCOMP_MODE_FILTER:
		return __secure_computing_filter(this_syscall);
	default:
		BUG();
	}
	return 0;
}

long prctl_get_seccomp(void)
{
	return current->seccomp.mode;
}

static long seccomp_set_mode_strict(void)
{
	const unsigned long seccomp_mode = SECCOMP_MODE_STRICT;
	long ret = -EINVAL;

	spin_lock_irq(&current->sighand->siglock);
	if (current->seccomp.mode && current->seccomp.mode != seccomp_mode)
		goto out;
	current->seccomp.mode = seccomp_mode;
	set_thread_flag(TIF_SECCOMP);
	ret = 0;
out:
	spin_unlock_irq(&current->sighand->siglock);
	return ret;
}

#ifdef CONFIG_SECCOMP_FILTER
static long seccomp_set_mode_filter(unsigned int flags,
				    const char __user *filter)
{
	struct seccomp_filter *prepared;
	long ret;

	if (flags & ~SECCOMP_FILTER_FLAG_TSYNC)
		return -EINVAL;

	prepared = seccomp_prepare_user_filter(filter);
	if (IS_ERR(prepared))
		return PTR_ERR(prepared);

	spin_lock_irq(&current->sighand->siglock);

	if (!current->no_new_privs && !capable(CAP_SYS_ADMIN)) {
		ret = -EACCES;
		goto out_unlock;
	}

	if (current->seccomp.mode != SECCOMP_MODE_DISABLED &&
	    current->seccomp.mode != SECCOMP_MODE_FILTER) {
		ret = -EINVAL;
		goto out_unlock;
	}

	ret = seccomp_attach_filter(flags, prepared);
	if (ret)
		goto out_unlock;

	if (current->seccomp.mode == SECCOMP_MODE_DISABLED)
		seccomp_assign_mode(current, SECCOMP_MODE_FILTER);

	prepared = NULL;
out_unlock:
	spin_unlock_irq(&current->sighand->siglock);
	if (prepared)
		__put_seccomp_filter(prepared);
	return ret;
}

static long seccomp_get_action_avail(const char __user *uaction)
{
	u32 action;

	if (copy_from_user(&action, uaction, sizeof(action)))
		return -EFAULT;

	switch (action) {
	case SECCOMP_RET_ALLOW:
	case SECCOMP_RET_ERRNO:
	case SECCOMP_RET_TRACE:
	case SECCOMP_RET_TRAP:
	case SECCOMP_RET_KILL:
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}
#else
static long seccomp_set_mode_filter(unsigned int flags,
				    const char __user *filter)
{
	return -EINVAL;
}
static long seccomp_get_action_avail(const char __user *uaction)
{
	return -EOPNOTSUPP;
}
#endif

static long do_seccomp(unsigned int op, unsigned int flags,
		       const char __user *uargs)
{
	switch (op) {
	case SECCOMP_SET_MODE_STRICT:
		if (flags != 0 || uargs != NULL)
			return -EINVAL;
		return seccomp_set_mode_strict();
	case SECCOMP_SET_MODE_FILTER:
		return seccomp_set_mode_filter(flags, uargs);
	case SECCOMP_GET_ACTION_AVAIL:
		if (flags != 0)
			return -EINVAL;
		return seccomp_get_action_avail(uargs);
	default:
		return -EINVAL;
	}
}

SYSCALL_DEFINE3(seccomp, unsigned int, op, unsigned int, flags,
		const char __user *, uargs)
{
	return do_seccomp(op, flags, uargs);
}

long prctl_set_seccomp(unsigned long seccomp_mode, char __user *filter)
{
	unsigned int op;
	char __user *uargs;

	switch (seccomp_mode) {
	case SECCOMP_MODE_STRICT:
		op = SECCOMP_SET_MODE_STRICT;
		uargs = NULL;
		break;
	case SECCOMP_MODE_FILTER:
		op = SECCOMP_SET_MODE_FILTER;
		uargs = filter;
		break;
	default:
		return -EINVAL;
	}

	return do_seccomp(op, 0, uargs);
}
