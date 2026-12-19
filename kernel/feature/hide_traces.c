// SPDX-License-Identifier: GPL-2.0
/*
 * Hide KernelSU's LKM traces from app readers.
 *
 * Samsung EL2 RKP/KDP rejects text, rodata and fixmap patching, so this uses
 * plain kprobes only (the same mechanism as the Samsung SELinux fallbacks).
 * Root, shell and system UIDs keep seeing the real kernel state, which keeps
 * ksud/loader diagnostics and the stage scripts' liveness checks working.
 */
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/panic.h>
#include <linux/printk.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/sysctl.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "feature/hide_traces.h"
#include "infra/symbol_resolver.h"

#define HIDE_TRACES_MIN_UID 10000
#define HIDE_TRACES_MODULE_NAME "kernelsu"
#define HIDE_TRACES_SUSFS_MODULE_NAME "susfs_guard_lkm"

/*
 * Arm/probe only app processes.  Android app UIDs start at 10000; root (0),
 * shell (2000), system (1000) and vendor daemons stay below it.
 */
static inline bool hide_traces_should_filter(void)
{
	return current_uid().val >= HIDE_TRACES_MIN_UID;
}

static bool hide_traces_is_alnum(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9');
}

/* Match "ksu" as a token, not as part of words such as "checksum". */
static bool hide_traces_has_token(const char *name, const char *token)
{
	size_t tlen = strlen(token);
	const char *p = name;

	while ((p = strstr(p, token))) {
		bool left_ok = (p == name) || !hide_traces_is_alnum(p[-1]);
		bool right_ok = !hide_traces_is_alnum(p[tlen]);

		if (left_ok && right_ok)
			return true;
		p++;
	}
	return false;
}

static const char *const hide_traces_sym_prefixes[] = {
	"ksu_", "__ksu_", "susfs_", "susfs_guard_lkm", "ksud",
	"is_ksu_", "is_manager_", "escape_to_", "setup_selinux",
	"track_throne", "on_post_fs_data", "try_umount", "kernelsu",
	"__initcall__kmod_kernelsu", "apply_kernelsu", "handle_sepolicy",
	"getenforce", "setenforce", "is_zygote",
};

static bool hide_traces_sym_name_match(const char *name)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(hide_traces_sym_prefixes); i++) {
		const char *prefix = hide_traces_sym_prefixes[i];

		if (!strncmp(name, prefix, strlen(prefix)))
			return true;
	}
	return hide_traces_has_token(name, "ksu") ||
	       hide_traces_has_token(name, "ksud") ||
	       hide_traces_has_token(name, "susfs");
}

static bool hide_traces_module_name_match(const char *name)
{
	if (!name || !name[0])
		return false;
	if (!strcmp(name, HIDE_TRACES_MODULE_NAME) ||
	    !strcmp(name, HIDE_TRACES_SUSFS_MODULE_NAME))
		return true;
	return hide_traces_has_token(name, "ksu") ||
	       hide_traces_has_token(name, "susfs");
}

static bool hide_traces_addr_is_named_start(unsigned long addr, const char *name)
{
	char buf[KSYM_NAME_LEN];
	char *modname = NULL;
	unsigned long offset = 0;
	const char *sym;
	size_t namelen = strlen(name);

	if (!addr || !name || !name[0])
		return false;

	sym = kallsyms_lookup(addr, NULL, &offset, &modname, buf);
	if (!sym || modname || offset != 0)
		return false;
	if (!strncmp(buf, name, namelen)) {
		char tail = buf[namelen];

		if ((!tail || tail == '$' || tail == '.') &&
		    !strstr(buf, ".cfi_jt"))
			return true;
	}
	return false;
}

#ifdef CONFIG_KPROBES

static atomic_t hide_traces_modlines;
static atomic_t hide_traces_kallsyms;
static atomic_t hide_traces_tainted;

/*
 * /proc/modules show callback.  m_show(m, p) gets p = &module->list, and
 * skipping the function with a 0 return prints no line for that module.
 */
static const struct seq_operations *hide_traces_modules_op;
static struct kprobe hide_traces_m_show_kp;
static bool hide_traces_m_show_registered;

static int hide_traces_m_show_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m;
	struct module *mod;
	void *arg;

	(void)p;
	if (likely(!hide_traces_should_filter()))
		return 0;

	m = (struct seq_file *)regs_get_kernel_argument(regs, 0);
	if (!m || m->op != hide_traces_modules_op)
		return 0;

	arg = (void *)regs_get_kernel_argument(regs, 1);
	if (!arg)
		return 0;

	mod = container_of(arg, struct module, list);
	if (!hide_traces_module_name_match(mod->name))
		return 0;

	atomic_inc(&hide_traces_modlines);
	regs_set_return_value(regs, 0);
	regs->pc = regs->regs[30];
	return 1;
}

/*
 * /proc/kallsyms show callback.  The iterator is m->private, and a 0 return
 * from s_show after skipping its body omits the symbol line.
 *
 * Layout mirrors kernel/kallsyms.c's struct kallsym_iter for 6.1 (and the
 * pre-6.5 layout that still carries pos_arch_end).
 */
struct hide_traces_kallsym_iter {
	loff_t pos;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
	loff_t pos_arch_end;
#endif
	loff_t pos_mod_end;
	loff_t pos_ftrace_mod_end;
	loff_t pos_bpf_end;
	unsigned long value;
	unsigned int nameoff;
	char type;
	char name[KSYM_NAME_LEN];
	char module_name[MODULE_NAME_LEN];
	int exported;
	int show_value;
};

static const struct seq_operations *hide_traces_kallsyms_op;
static struct kprobe hide_traces_s_show_kp;
static bool hide_traces_s_show_registered;

static bool
hide_traces_iter_plausible(const struct hide_traces_kallsym_iter *iter)
{
	if (!iter || !iter->type ||
	    !strchr("aAbBdDgGijNnRrSsTtUuVvWw", iter->type))
		return false;
	if (strnlen(iter->name, sizeof(iter->name)) >= sizeof(iter->name))
		return false;
	return strnlen(iter->module_name, sizeof(iter->module_name)) <
	       sizeof(iter->module_name);
}

static int hide_traces_s_show_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m;
	struct hide_traces_kallsym_iter *iter;

	(void)p;
	if (likely(!hide_traces_should_filter()))
		return 0;

	m = (struct seq_file *)regs_get_kernel_argument(regs, 0);
	if (!m || m->op != hide_traces_kallsyms_op)
		return 0;

	iter = (struct hide_traces_kallsym_iter *)m->private;
	if (!hide_traces_iter_plausible(iter) || !iter->name[0])
		return 0;

	if (!hide_traces_sym_name_match(iter->name) &&
	    !hide_traces_module_name_match(iter->module_name))
		return 0;

	atomic_inc(&hide_traces_kallsyms);
	regs_set_return_value(regs, 0);
	regs->pc = regs->regs[30];
	return 1;
}

/*
 * /proc/sys/kernel/tainted.  proc_taint() calls do_proc_doulongvec_minmax()
 * with a local ctl_table whose data points at the stack copy of get_taint().
 * Masking the out-of-tree module bit there affects only that read.
 */
static unsigned long hide_traces_proc_taint;
static unsigned long hide_traces_do_doulong;
static struct kprobe hide_traces_tainted_kp;
static bool hide_traces_tainted_registered;

static int hide_traces_tainted_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct ctl_table *table;
	unsigned long *val;

	(void)p;
	if (likely(!hide_traces_should_filter()))
		return 0;

	if (regs_get_kernel_argument(regs, 1) != 0)	/* write */
		return 0;

	table = (struct ctl_table *)regs_get_kernel_argument(regs, 0);
	if (!table || (unsigned long)table->proc_handler != hide_traces_proc_taint)
		return 0;
	if (!table->data || table->maxlen != sizeof(unsigned long))
		return 0;

	val = (unsigned long *)table->data;
	if (*val & (1UL << TAINT_OOT_MODULE)) {
		WRITE_ONCE(*val, *val & ~(1UL << TAINT_OOT_MODULE));
		atomic_inc(&hide_traces_tainted);
	}
	return 0;
}

/*
 * Resolve a seq_operations table's .show pointer and validate that it really
 * is the named function start.  Under CFI the table may point at a
 * "bti c ; b body" entry stub; follow it, and keep a BTI landing pad intact
 * by probing the instruction after it.
 */
static int hide_traces_resolve_seq_show(struct kprobe *kp,
					const char *table_name,
					const char *show_name,
					const struct seq_operations **out)
{
	const struct seq_operations *op;
	unsigned long addr, show, target, pc;
	u32 insn;

	*out = NULL;
	addr = find_kernel_symbol_exact(table_name);
	if (!addr || !hide_traces_addr_is_named_start(addr, table_name))
		return -ENOENT;

	op = (const struct seq_operations *)addr;
	if (copy_from_kernel_nofault(&show, &op->show, sizeof(show)))
		return -EFAULT;
	if (!show || (show & 3))
		return -EINVAL;

	target = show;
	if (!hide_traces_addr_is_named_start(show, show_name)) {
		pc = show;
		if (copy_from_kernel_nofault(&insn, (void *)pc, sizeof(insn)))
			return -EFAULT;
		if (insn == 0xd503245f) {	/* bti c landing pad */
			pc += sizeof(insn);
			if (copy_from_kernel_nofault(&insn, (void *)pc,
						     sizeof(insn)))
				return -EFAULT;
		}
		if ((insn & 0xfc000000) != 0x14000000)	/* b */
			return -EINVAL;
		target = pc + (long)((s32)(insn << 6) >> 4);
		if (!target || (target & 3) ||
		    !hide_traces_addr_is_named_start(target, show_name))
			return -EINVAL;
	}

	if (!copy_from_kernel_nofault(&insn, (void *)target, sizeof(insn)) &&
	    insn == 0xd503245f)
		target += sizeof(insn);

	kp->addr = (kprobe_opcode_t *)target;
	*out = op;
	return 0;
}

static void hide_traces_register_one(struct kprobe *kp, kprobe_pre_handler_t pre,
				     const char *name, bool *registered)
{
	int ret;

	kp->pre_handler = pre;
	ret = register_kprobe(kp);
	if (ret) {
		pr_warn("hide_traces: register %s kprobe failed: %d\n", name,
			ret);
		kp->addr = NULL;
	} else {
		*registered = true;
		pr_info("hide_traces: %s probe armed at %px\n", name, kp->addr);
	}
}

static void hide_traces_unregister_one(struct kprobe *kp, bool *registered)
{
	if (!*registered)
		return;
	unregister_kprobe(kp);
	*registered = false;
	kp->addr = NULL;
}

#else

static inline void hide_traces_register_one(struct kprobe *kp,
					    kprobe_pre_handler_t pre,
					    const char *name, bool *registered)
{
}

static inline void hide_traces_unregister_one(struct kprobe *kp,
					      bool *registered)
{
}

#endif /* CONFIG_KPROBES */

void __init ksu_hide_traces_init(void)
{
#ifdef CONFIG_KPROBES
	int ret;

	ret = hide_traces_resolve_seq_show(&hide_traces_s_show_kp,
					   "kallsyms_op", "s_show",
					   &hide_traces_kallsyms_op);
	if (ret) {
		pr_warn("hide_traces: kallsyms_op.show validation failed: %d\n",
			ret);
		hide_traces_kallsyms_op = NULL;
	} else {
		hide_traces_register_one(&hide_traces_s_show_kp,
					 hide_traces_s_show_pre, "s_show",
					 &hide_traces_s_show_registered);
	}

	ret = hide_traces_resolve_seq_show(&hide_traces_m_show_kp,
					   "modules_op", "m_show",
					   &hide_traces_modules_op);
	if (ret) {
		pr_warn("hide_traces: modules_op.show validation failed: %d\n",
			ret);
		hide_traces_modules_op = NULL;
	} else {
		hide_traces_register_one(&hide_traces_m_show_kp,
					 hide_traces_m_show_pre, "m_show",
					 &hide_traces_m_show_registered);
	}

#ifdef CONFIG_PROC_SYSCTL
	hide_traces_proc_taint = find_kernel_symbol_exact("proc_taint");
	hide_traces_do_doulong =
		find_kernel_symbol_exact("do_proc_doulongvec_minmax");
	if (hide_traces_proc_taint && hide_traces_do_doulong &&
	    hide_traces_addr_is_named_start(hide_traces_proc_taint,
					    "proc_taint") &&
	    hide_traces_addr_is_named_start(hide_traces_do_doulong,
					    "do_proc_doulongvec_minmax")) {
		hide_traces_tainted_kp.addr =
			(kprobe_opcode_t *)hide_traces_do_doulong;
		hide_traces_register_one(&hide_traces_tainted_kp,
					 hide_traces_tainted_pre, "tainted",
					 &hide_traces_tainted_registered);
		if (!hide_traces_tainted_registered)
			hide_traces_do_doulong = 0;
	} else {
		pr_warn("hide_traces: tainted trace symbols missing (%px/%px)\n",
			(void *)hide_traces_proc_taint,
			(void *)hide_traces_do_doulong);
	}
#endif
#endif /* CONFIG_KPROBES */
}

void __exit ksu_hide_traces_exit(void)
{
#ifdef CONFIG_KPROBES
	bool any_registered = hide_traces_s_show_registered ||
			      hide_traces_m_show_registered ||
			      hide_traces_tainted_registered;

	hide_traces_unregister_one(&hide_traces_s_show_kp,
				   &hide_traces_s_show_registered);
	hide_traces_unregister_one(&hide_traces_m_show_kp,
				   &hide_traces_m_show_registered);
	hide_traces_unregister_one(&hide_traces_tainted_kp,
				   &hide_traces_tainted_registered);

	if (any_registered)
		synchronize_rcu();

	hide_traces_kallsyms_op = NULL;
	hide_traces_modules_op = NULL;
	hide_traces_proc_taint = 0;
	hide_traces_do_doulong = 0;

	pr_info("hide_traces: exit (modules=%d kallsyms=%d tainted=%d)\n",
		atomic_read(&hide_traces_modlines),
		atomic_read(&hide_traces_kallsyms),
		atomic_read(&hide_traces_tainted));
#endif
}
