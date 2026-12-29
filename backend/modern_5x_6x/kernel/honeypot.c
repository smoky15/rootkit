/*
 * honeypot.c — log aktivitas mencurigakan + monitoring file (real-time)
 *
 * Ring buffer di kernel. SENYAP: tanpa printk, jejak hanya ada di sini
 * dan hanya bisa dibaca pemegang key via /proc/rkit:
 *
 *   echo log > /proc/rkit     -> baca berikutnya menampilkan log
 *   cat /proc/rkit            -> isi log (otomatis kembali ke status)
 *   echo logclr > /proc/rkit  -> bersihkan log
 *
 * Sumber event:
 *   protect_p.c  : percobaan buka/tulis path terproteksi (diblokir),
 *                  gagal/berhasil auth key, file baru di lokasi sensitif
 *   ctl_proc.c   : perintah /proc/rkit diterima & ditolak tanpa key
 *   hook_kill.c  : percobaan kill proses tersembunyi tanpa key
 *
 * Desain: kprobe context (atomic) — hp_log hanya menulis struct statis
 * via atomic counter, tanpa lock, tanpa sleep.
 */
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/timekeeping.h>
#include <linux/atomic.h>
#include "rkit.h"

#define HP_MAX  256		/* slot ring (event lama tertimpa) */
#define HP_INFO 112		/* bytes info per event */

struct hp_ev {
	u64	ts;		/* detik sejak epoch (waktu nyata) */
	pid_t	pid;
	char	comm[TASK_COMM_LEN];
	char	info[HP_INFO];
};

static struct hp_ev g_hp[HP_MAX];
static atomic_t g_hp_seq;	/* total event sejak boot/clear */

void hp_log(const char *tag, const char *info)
{
	int seq = atomic_inc_return(&g_hp_seq) - 1;
	struct hp_ev *e = &g_hp[seq % HP_MAX];

	e->ts = ktime_get_real_seconds();
	e->pid = task_pid_nr(current);
	get_task_comm(e->comm, current);
	if (tag && info && info[0])
		snprintf(e->info, HP_INFO, "%s %s", tag, info);
	else if (tag)
		snprintf(e->info, HP_INFO, "%s", tag);
	else
		e->info[0] = '\0';
}

/* isi buf dengan seluruh log (oldest -> newest), return panjang */
int hp_dump(char *buf, size_t sz)
{
	int seq = atomic_read(&g_hp_seq);
	int n = seq < HP_MAX ? seq : HP_MAX;
	int start = seq < HP_MAX ? 0 : seq % HP_MAX;
	size_t off = 0;
	int i;

	if (sz == 0)
		return 0;
	if (n <= 0)
		return snprintf(buf, sz, "honeypot: kosong (0 event)\n");
	for (i = 0; i < n && off + 1 < sz; i++) {
		struct hp_ev *e = &g_hp[(start + i) % HP_MAX];
		int m = snprintf(buf + off, sz - off,
				 "%llu pid=%d comm=%s %s\n",
				 (unsigned long long)e->ts,
				 (int)e->pid, e->comm, e->info);

		if (m < 0)
			break;
		if ((size_t)m >= sz - off) {
			off = sz - 1;
			buf[off] = '\0';
			break;
		}
		off += (size_t)m;
	}
	return (int)off;
}

void hp_clear(void)
{
	memset(g_hp, 0, sizeof(g_hp));
	atomic_set(&g_hp_seq, 0);
}
