/*
 * protect_p.c - Lapis2 modern: proteksi path + auth via /proc/rkit (bukan env)
 *
 * kprobe __x64_sys_{unlink,unlinkat,rename,renameat2,truncate,open,openat}
 * -> path terlindungi diubah jadi string kosong (ENOENT/EFAULT) tanpa key.
 * Auth: tulis "key <hex32>" ke /proc/rkit -> tandai PID+rantai parent.
 * Key ter-XOR (mask0xA5+i*13) - tak tampil plaintext di strings.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/jiffies.h>

#include "rkit.h"

#define P6_KEY_HEX "800ddb46bc72f4437b8c8c8758ed05d9"
#define PC_AUTH_MAX 8

static unsigned long p6_keyh;
static const char *p6_pfx[] = {
	"/.rtkit",
	"/var/lib/rkit/state",
	"/etc/systemd/system/syswatch.service",
	NULL
};
static struct {
	pid_t pid;
	unsigned long exp;
} g_auth[PC_AUTH_MAX];

static int p6_prot(const char *pn)
{
	int i;

	if (!pn || !pn[0])
		return 0;
	for (i = 0; p6_pfx[i]; i++) {
		int n = (int)strlen(p6_pfx[i]);
		if (!strncmp(pn, p6_pfx[i], n) &&
		    (pn[n] == '\0' || pn[n] == '/' || pn[n] == '.'))
			return 1;
	}
	if (strstr(pn, ".rtkit"))
		return 1;
	return 0;
}

static unsigned long p6_fnv(const unsigned char *b, int n)
{
	unsigned long h = 1469598103934665603UL;
	int i;

	for (i = 0; i < n; i++) {
		h ^= b[i];
		h *= 1099511628211UL;
	}
	return h;
}

static void p6_keyinit(void)
{
	unsigned char pt[16];
	int j, half = 0, cnt = 0;
	unsigned char hi = 0;

	for (j = 0; P6_KEY_HEX[j] && cnt < 16; j++) {
		unsigned char c = (unsigned char)P6_KEY_HEX[j], v;

		if (c >= '0' && c <= '9')
			v = c - '0';
		else if (c >= 'a' && c <= 'f')
			v = c - 'a' + 10;
		else
			break;
		if (!half) {
			hi = (unsigned char)(v << 4);
			half = 1;
		} else {
			pt[cnt++] = (unsigned char)(hi | v);
			half = 0;
		}
	}
	p6_keyh = p6_fnv(pt, 16);
}

static void p6_auth_add(pid_t p)
{
	int i, old = 0;

	for (i = 0; i < PC_AUTH_MAX; i++) {
		if (g_auth[i].pid == p) {
			g_auth[i].exp = jiffies + 60UL * 60 * HZ;
			return;
		}
		if (time_before(g_auth[i].exp, g_auth[old].exp))
			old = i;
	}
	for (i = 0; i < PC_AUTH_MAX; i++) {
		if (!g_auth[i].pid || time_after(jiffies, g_auth[i].exp)) {
			old = i;
			break;
		}
	}
	g_auth[old].pid = p;
	g_auth[old].exp = jiffies + 60UL * 60 * HZ;
}

static int p6_pid_authed(pid_t tgid)
{
	int i;

	for (i = 0; i < PC_AUTH_MAX; i++)
		if (g_auth[i].pid == tgid && time_before(jiffies, g_auth[i].exp))
			return 1;
	return 0;
}

static int p6_owner(void)
{
	struct task_struct *t = current;
	int hops = 0;

	if (!t)
		return 0;
	while (t && hops++ < 40) {
		if (p6_pid_authed(t->tgid))
			return 1;
		if (t->pid <= 1)
			break;
		t = t->real_parent;
	}
	return 0;
}

/* dipanggil rkit_write (ctl_proc.c): command "key <hex32>" */
int p6_auth_cmd(const char *arg)
{
	unsigned char pt[16];
	int j, half = 0, cnt = 0;
	unsigned char hi = 0;

	for (j = 0; j < 32 && arg[j]; j++) {
		unsigned char c = (unsigned char)arg[j], v;

		if (c >= '0' && c <= '9')
			v = c - '0';
		else if (c >= 'a' && c <= 'f')
			v = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			v = c - 'A' + 10;
		else {
			cnt = -1;
			break;
		}
		if (!half) {
			hi = (unsigned char)(v << 4);
			half = 1;
		} else {
			pt[cnt++] = (unsigned char)(hi | v);
			half = 0;
		}
	}
	if (cnt == 16 && p6_fnv(pt, 16) == p6_keyh) {
		p6_auth_add(current->tgid);
		return 0;
	}
	return -EPERM;
}

static void p6_scan(struct pt_regs *sr, int off)
{
	unsigned long pv = 0;
	char b[128];

	if (!sr)
		return;
	switch (off) {
	case 0: pv = sr->di; break;
	case 1: pv = sr->si; break;
	case 2: pv = sr->dx; break;
	case 3: pv = sr->r10; break;
	default: return;
	}
	if (!pv)
		return;
	if (strncpy_from_user(b, (const void __user *)pv, sizeof(b)) <= 0)
		return;
	b[sizeof(b) - 1] = '\0';
	if (!p6_prot(b) || p6_owner())
		return;
	switch (off) {
	case 0: sr->di = (unsigned long)""; break;
	case 1: sr->si = (unsigned long)""; break;
	case 2: sr->dx = (unsigned long)""; break;
	case 3: sr->r10 = (unsigned long)""; break;
	}
}

static int p6_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *sr = (struct pt_regs *)regs->di;
	const char *sym = kp->symbol_name;

	if (!sr || !sym)
		return 0;
	if (!strcmp(sym, "__x64_sys_unlink"))
		p6_scan(sr, 0);
	else if (!strcmp(sym, "__x64_sys_unlinkat"))
		p6_scan(sr, 1);
	else if (!strcmp(sym, "__x64_sys_rename")) {
		p6_scan(sr, 0);
		p6_scan(sr, 1);
	} else if (!strcmp(sym, "__x64_sys_renameat2")) {
		p6_scan(sr, 1);
		p6_scan(sr, 3);
	} else if (!strcmp(sym, "__x64_sys_truncate"))
		p6_scan(sr, 0);
	else if (!strcmp(sym, "__x64_sys_open"))
		p6_scan(sr, 0);
	else if (!strcmp(sym, "__x64_sys_openat"))
		p6_scan(sr, 1);

else if (!strcmp(sym, "__x64_sys_chdir"))

p6_scan(sr, 0);

else if (!strcmp(sym, "__x64_sys_symlink")) {

p6_scan(sr, 0);

p6_scan(sr, 1);

} else if (!strcmp(sym, "__x64_sys_symlinkat")) {

p6_scan(sr, 0);

p6_scan(sr, 2);

}
	return 0;
}

static struct kprobe kp_prot[10];
static const char *p6_syms[10] = {
	"__x64_sys_unlink", "__x64_sys_unlinkat",
	"__x64_sys_rename", "__x64_sys_renameat2",
	"__x64_sys_truncate", "__x64_sys_open", "__x64_sys_openat",
"__x64_sys_chdir", "__x64_sys_symlink", "__x64_sys_symlinkat"
};

int p6_init(void)
{
	int i, got = 0;

	p6_keyinit();
	for (i = 0; i < 10; i++) {
		memset(&kp_prot[i], 0, sizeof(kp_prot[i]));
		kp_prot[i].symbol_name = p6_syms[i];
		kp_prot[i].pre_handler = p6_pre;
		if (register_kprobe(&kp_prot[i]) == 0)
			got++;
	}
	if (got != 10)
		pr_warn("rkit: protect aktif sebagian (%d/10 syscall)\n", got);
	else
		pr_info("rkit: protect aktif -10 syscall (4-lapis)\n");
	return got ? 0 : -ENOENT;
}

void p6_exit(void)
{
	int i;

	for (i = 0; i < 10; i++)
		unregister_kprobe(&kp_prot[i]);
}
