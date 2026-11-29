/*
 * resolver.c — cari ALAMAT symbol kernel yang tidak diekspor.
 *
 * Masalah era5.7+: kallsyms_lookup_name / kallsyms_on_each_symbol
 * tidak lagi EXPORT_SYMBOL -> modul yang memanggilnya langsung
 * GAGAL di tahap modpost ("undefined!").
 *
 * Solusi (pola kprobe klasik era5.7+):
 *   1. register_kprobe sementara dengan .symbol_name = "kallsyms_lookup_name"
 *      -> kprobe menerjemahkan nama -> alamat diisi di kp.addr
 *      (kprobe boleh mengakses symbol yang TIDAK diekspor)
 *   2. simpan alamatnya, lepas kprobe lagi
 *   3. panggil langsung: addr = kallsyms_lookup_name("nama_symbol")
 *
 * RIWAYAT BUG (WAJIB DIBACA — jangan dikembalikan ke metode lama):
 *   v1 (lama) memakai kprobe di kallsyms_on_each_symbol + callback
 *   iterasi. PADA KERNEL6.8.0-71-generic (Ubuntu) metode itu
 *   mengembalikan alamat SAMPAH untuk symbol yang ditemukan
 *   (nama cocok, addr = ffffffff8b200000 tak terpetakan):
 *     BUG: unable to handle page fault for address: ffffffff8b200000
 *     RIP: mutex_lock+0x1d <- rk_modhide_hide   (Comm: rkit, oops)
 *   -> hide mod membunuh proses & melukai kernel (tainted B D W).
 *   Penyebab: pemanggilan callback iterasi tidak kompatibel di kernel
 *   baru (susunan/ABI argumen callback berbeda dari yang diasumsikan).
 *
 *   v2 (sekarang) memakai kallsyms_lookup_name — fungsi dengan ABI
 *   tunggal (const char *) yang stabil sejak era2.6, TANPA callback:
 *   - jika kprobe gagal / alamat kosong -> resolver NONAKTIF,
 *     semua rk_lookup() mengembalikan0 -> fitur yang bergantung
 *     resolver (self-hide modul, LPE) mati dengan AMAN (tanpa oops);
 *   - bukti v1: oops "Comm: rkit" di6.8.0-71 (2026-11-29).
 */
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/printk.h>
#include "rkit.h"

typedef unsigned long (*rk_ksn_t)(const char *name);
static rk_ksn_t g_ksn;

int rk_resolver_init(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	int ret;

	ret = register_kprobe(&kp);
	if (ret < 0) {
		pr_err("rkit: resolver: register_kprobe(kallsyms_lookup_name) gagal (%d)\n",
		       ret);
		g_ksn = NULL;
		return ret;
	}
	g_ksn = (rk_ksn_t)kp.addr;
	unregister_kprobe(&kp);

	if (!g_ksn) {
		pr_err("rkit: resolver: alamat kallsyms_lookup_name kosong\n");
		return -ENOENT;
	}
	pr_info("rkit: resolver siap (kallsyms_lookup_name via kprobe)\n");
	return 0;
}

unsigned long rk_lookup(const char *sym)
{
	if (!g_ksn || !sym)
		return 0;
	return g_ksn(sym);
}

void rk_resolver_exit(void)
{
	g_ksn = NULL;
}
