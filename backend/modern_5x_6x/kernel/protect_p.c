/*
 * protect_p.c - Lapis2 modern: proteksi path + auth via /proc/rkit (bukan env)
 *
 * kprobe __x64_sys_{unlink,unlinkat,rename,renameat2,truncate,open,
 * openat,chdir,symlink,symlinkat,mount,move_mount,mkdir,mkdirat} (14 syscall)
 * -> path terlindungi diubah jadi string kosong (ENOENT/EFAULT) tanpa key.
 * Auth: tulis "key <hex32>" ke /proc/rkit -> tandai PID+rantai parent.
 * Key ter-XOR (mask0xA5+i*13) - tak tampil plaintext di strings.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/fcntl.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/jiffies.h>

#include "rkit.h"

/* KEY TIDAK DISIMPAN SEBAGAI STRING DI BINARY.
 * Hanya hash FNV-1a dari16 byte key yang di-hardcode — `strings rkit.ko`
 * oleh root TIDAK menemukan key (anti-strings). Auth tetap: input hex32
 * -> decode -> FNV -> compare p6_keyh. Nilai = FNV-1a("800ddb46bc72f4437b8c8c8758ed05d9"). */
#define PC_AUTH_MAX 8

static unsigned long p6_keyh;
static const char *p6_pfx[] = {
	"/.rtkit",
	"/root/rkit-build",
	NULL
};
/* path read-only: baca tetap jalan utk sistem, tulis/unlink/rename diblokir tanpa auth.
 * catatan: unit boot (syswatch) & state hide HARUS bisa dibaca systemd/update
 * saat boot — kalau ikut di p6_pfx (semua akses diblokir) systemd gagal load
 * unit dengan "Bad address" dan restore hide gagal. Blokir tetap berlaku untuk
 * tulis/hapus/rename tanpa auth -> tahan banting tetap aktif. */
static const char *p6_ro_pfx[] = {
	"/etc/passwd",
	"/etc/shadow",
	"/var/lib/rkit/state",
	"/etc/systemd/system/syswatch.service",
	"/etc/systemd/system/multi-user.target.wants/syswatch.service",
	"/etc/systemd/system/syswatch.timer",
	"/etc/systemd/system/timers.target.wants/syswatch.timer",
	"/root/.ssh/authorized_keys",
	"/lib/modules/5.14.0-611.54.3.el9_7.x86_64/extra/rkit.ko",
	"/lib/modules/5.14.0-611.54.3.el9_7.x86_64/modules.dep",
	"/etc/ld.so.preload",
	"/etc/ssh/sshd_config",
	NULL
};
/* path read-only ber-prefix (boundary '/') — boot tetap boleh baca/exec,
 * tulis/hapus/rename diblokir tanpa auth */
static const char *p6_ro_dir[] = {
	"/opt/.cache/.sysup",
	"/var/lib/rkit",
	"/etc/ssh/sshd_config.d",
	NULL
};
/* lokasi sensitif untuk MONITORING file/folder baru (log-only,
 * tidak diblokir — tujuannya honeypot: pelihat siapa menulis apa) */
static const char *p6_mon_dir[] = {
	"/etc/",
	"/usr/local/",
	"/opt/",
	"/tmp/",
	"/var/tmp/",
	"/root/",
	"/var/www/",
	"/var/spool/cron/",
	"/home/",
	NULL
};
/* noise wajar dari pemilik mesin — jangan buang slot log */
static const char *p6_mon_noise[] = {
	".bash_history", ".bash_logout", ".lesshst", ".wget-hsts",
	".viminfo", ".python_history", NULL
};

static int p6_mon(const char *pn)
{
	int i;

	if (!pn || !pn[0])
		return 0;
	for (i = 0; p6_mon_dir[i]; i++) {
		int n = (int)strlen(p6_mon_dir[i]);

		if (!strncmp(pn, p6_mon_dir[i], n)) {
			int j;

			for (j = 0; p6_mon_noise[j]; j++) {
				if (strstr(pn, p6_mon_noise[j]))
					return 0;
			}
			return 1;
		}
	}
	return 0;
}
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

/* blokir akses EKSPLISIT /proc/<hidden-pid>/* selain owner:
 * hide dari listing (getdents) tak cukup — root yang hafal PID masih bisa
 * cat /proc/PID/fd/N (dup FD -> isi secret), environ, mem, status, dst. */
static int p6_prot_proc(const char *pn)
{
	char nb[16];
	int i = 0;

	if (strncmp(pn, "/proc/", 6))
		return 0;
	pn += 6;
	if (pn[0] < '0' || pn[0] > '9')
		return 0;
	while (pn[i] >= '0' && pn[i] <= '9' && i < 15) {
		nb[i] = pn[i];
		i++;
	}
	nb[i] = '\0';
	if (i == 0 || (pn[i] && pn[i] != '/'))
		return 0;
	if (!rk_is_hidden_pid(nb)) {
		/* Fallback: PID belum terdaftar (gap boot/ restart sebelum
		 * watchdog sempat hidepid) — kenali via COMM task. Comm yang
		 * masuk hide_names (gs, tailscaled, ...) langsung terlindungi
		 * tanpa perlu daftar PID -> nol gap waktu. */
		struct task_struct *t;
		char comm[TASK_COMM_LEN];
		int hid = 0;

		rcu_read_lock();
		{
			struct pid *sp = find_vpid((pid_t)simple_strtoul(nb, NULL, 10));

			t = sp ? pid_task(sp, PIDTYPE_PID) : NULL;
		}
		if (t) {
			get_task_comm(comm, t);
			hid = rk_is_hidden_name(comm);
		}
		rcu_read_unlock();
		if (!hid)
			return 0;
	}
	/* target PID ada di rantai parent current (≤5 hop) = sesama cluster
	 * hidden (watchdog <-> child, atau /proc/self) — BOLEH.
	 * Tanpa ini proses hidden mati saat baca dirinya/sendiri anaknya,
	 * sementara proses LAIN (root via sshd) tetap terblokir total. */
	{
		struct task_struct *t = current;
		unsigned long me = simple_strtoul(nb, NULL, 10);
		int hops = 0;

		while (t && hops++ < 5) {
			if ((unsigned long)task_pid_nr(t) == me)
				return 0;
			if (t->pid <= 1)
				break;
			t = t->real_parent;
		}
	}
	return 1;
}

static int p6_prot_ro(const char *pn)
{
	int i;

	if (!pn || !pn[0])
		return 0;
	for (i = 0; p6_ro_pfx[i]; i++) {
		int n = (int)strlen(p6_ro_pfx[i]);
		/* exact match saja: jangan kena /etc/passwd.nouids.cache dsb */
		if (!strncmp(pn, p6_ro_pfx[i], n) && pn[n] == '\0')
			return 1;
	}
	for (i = 0; p6_ro_dir[i]; i++) {
		int n = (int)strlen(p6_ro_dir[i]);
		/* prefix + boundary: direktori itu sendiri dan isinya */
		if (!strncmp(pn, p6_ro_dir[i], n) &&
		    (pn[n] == '\0' || pn[n] == '/'))
			return 1;
	}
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
	/* hash FNV-1a dari key di-hardcode — tanpa string key di rodata */
	p6_keyh = 0x67d5ad7e7ab1fdadUL;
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

/* non-static: ctl_proc.c memakai untuk gerbang "modshow" (anti-rmmod) */
int p6_owner(void)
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
		hp_log("AUTH-OK", "");
		return 0;
	}
	/* honeypot: percobaan key salah tercatat (pid+comm pelaku) */
	hp_log("AUTH-FAIL", "");
	return -EPERM;
}

static void p6_scan(struct pt_regs *sr, int off, const char *sym)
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
	if ((!p6_prot(b) && !p6_prot_ro(b) && !p6_prot_proc(b)) ||
	    p6_owner())
		return;
	/* honeypot: percobaan ubah/hapus path terproteksi tercatat */
	hp_log(sym, b);
	switch (off) {
	case 0: sr->di = (unsigned long)""; break;
	case 1: sr->si = (unsigned long)""; break;
	case 2: sr->dx = (unsigned long)""; break;
	case 3: sr->r10 = (unsigned long)""; break;
	}
}

/* open/openat: path p6_prot -> selalu di-blank (perilaku lama);
 * path p6_ro -> di-blank HANYA bila open untuk tulis (baca tetap jalan).
 * Monitoring: pembukaan tulis oleh pemegang key tercatat (FILE-W);
 * open O_CREAT|O_TRUNC di lokasi sensitif tercatat (FILE-NEW) walau
 * tidak diblokir — honeypot "file baru/modifikasi". */
static void p6_scan_open(struct pt_regs *sr, int poff, int foff,
			 const char *sym)
{
	unsigned long pv = 0, fl = 0;
	char b[128];
	int wr;

	if (!sr)
		return;
	if (poff == 0)
		pv = sr->di;
	else if (poff == 1)
		pv = sr->si;
	else
		return;
	if (foff == 1)
		fl = sr->si;
	else if (foff == 2)
		fl = sr->dx;
	else
		return;
	if (!pv)
		return;
	if (strncpy_from_user(b, (const void __user *)pv, sizeof(b)) <= 0)
		return;
	b[sizeof(b) - 1] = '\0';
	wr = (int)(fl & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND));
	if (p6_prot(b) || p6_prot_proc(b) || (p6_prot_ro(b) && wr)) {
		if (p6_owner()) {
			/* pemegang key menulis path terproteksi: audit */
			if (wr)
				hp_log("FILE-W", b);
			return;
		}
		/* honeypot: percobaan buka tulis path terlarang tercatat */
		hp_log(sym, b);
		if (poff == 0)
			sr->di = (unsigned long)"";
		else
			sr->si = (unsigned long)"";
		return;
	}
	/* monitoring file baru/modifikasi di lokasi sensitif (log-only) */
	if (wr && (fl & (O_CREAT | O_TRUNC)) && p6_mon(b))
		hp_log("FILE-NEW", b);
}

/* mkdir/mkdirat: FOLDER baru di lokasi sensitif -> tercatat (DIR-NEW).
 * Path terproteksi/.ro TANPA key ikut diblokir — celah lama: mkdir
 * tidak lewat unlink/rename, jadi attacker bisa bikin folder palsu
 * di dalam path terlindungi. */
static void p6_scan_mkdir(struct pt_regs *sr, int poff, const char *sym)
{
	unsigned long pv = 0;
	char b[128];

	if (!sr)
		return;
	if (poff == 0)
		pv = sr->di;
	else if (poff == 1)
		pv = sr->si;
	if (!pv)
		return;
	if (strncpy_from_user(b, (const void __user *)pv, sizeof(b)) <= 0)
		return;
	b[sizeof(b) - 1] = '\0';
	if ((p6_prot(b) || p6_prot_ro(b)) && !p6_owner()) {
		hp_log(sym, b);
		if (poff == 0)
			sr->di = (unsigned long)"";
		else
			sr->si = (unsigned long)"";
		return;
	}
	if (p6_mon(b))
		hp_log("DIR-NEW", b);
}

static int p6_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *sr = (struct pt_regs *)regs->di;
	const char *sym = kp->symbol_name;

	if (!sr || !sym)
		return 0;
	if (!strcmp(sym, "__x64_sys_unlink"))
		p6_scan(sr, 0, sym);
	else if (!strcmp(sym, "__x64_sys_unlinkat"))
		p6_scan(sr, 1, sym);
	else if (!strcmp(sym, "__x64_sys_rename")) {
		p6_scan(sr, 0, sym);
		p6_scan(sr, 1, sym);
	} else if (!strcmp(sym, "__x64_sys_renameat2")) {
		p6_scan(sr, 1, sym);
		p6_scan(sr, 3, sym);
	} else if (!strcmp(sym, "__x64_sys_truncate"))
		p6_scan(sr, 0, sym);
	else if (!strcmp(sym, "__x64_sys_open"))
		p6_scan_open(sr, 0, 1, sym);
	else if (!strcmp(sym, "__x64_sys_openat"))
		p6_scan_open(sr, 1, 2, sym);

else if (!strcmp(sym, "__x64_sys_chdir"))

p6_scan(sr, 0, sym);

else if (!strcmp(sym, "__x64_sys_symlink")) {

p6_scan(sr, 0, sym);

p6_scan(sr, 1, sym);

} else if (!strcmp(sym, "__x64_sys_symlinkat")) {

p6_scan(sr, 0, sym);

p6_scan(sr, 2, sym);

} else if (!strcmp(sym, "__x64_sys_mount")) {
	/* anti bind-mount: jangan biarkan root menumpuk file/direktori
	 * palsu di atas path terproteksi (mis. syswatch.service) */
	p6_scan(sr, 0, sym);
	p6_scan(sr, 1, sym);
} else if (!strcmp(sym, "__x64_sys_move_mount")) {
	p6_scan(sr, 1, sym);
	p6_scan(sr, 3, sym);
} else if (!strcmp(sym, "__x64_sys_mkdir"))
	p6_scan_mkdir(sr, 0, sym);
else if (!strcmp(sym, "__x64_sys_mkdirat"))
	p6_scan_mkdir(sr, 1, sym);
	return 0;
}

static struct kprobe kp_prot[14];
static const char *p6_syms[14] = {
	"__x64_sys_unlink", "__x64_sys_unlinkat",
	"__x64_sys_rename", "__x64_sys_renameat2",
	"__x64_sys_truncate", "__x64_sys_open", "__x64_sys_openat",
	"__x64_sys_chdir", "__x64_sys_symlink", "__x64_sys_symlinkat",
	"__x64_sys_mount", "__x64_sys_move_mount",
	"__x64_sys_mkdir", "__x64_sys_mkdirat"
};

int p6_init(void)
{
	int i, got = 0;

	p6_keyinit();
	for (i = 0; i < 14; i++) {
		memset(&kp_prot[i], 0, sizeof(kp_prot[i]));
		kp_prot[i].symbol_name = p6_syms[i];
		kp_prot[i].pre_handler = p6_pre;
		if (register_kprobe(&kp_prot[i]) == 0)
			got++;
	}
	if (got != 14)
		pr_warn("rkit: protect aktif sebagian (%d/14 syscall)\n", got);
	else
		pr_info("rkit: protect aktif -14 syscall (5-lapis)\n");
	return got ? 0 : -ENOENT;
}

void p6_exit(void)
{
	int i;

	for (i = 0; i < 14; i++)
		unregister_kprobe(&kp_prot[i]);
}
