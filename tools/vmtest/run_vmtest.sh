#!/bin/bash
# run_vmtest.sh — jalankan TES VM rootkit di host mesin web.theconference.id.
#
# Isolasi: module di-load HANYA di dalam VM (qemu TCG, tanpa /dev/kvm).
# Host tidak tersentuh sama sekali. Kalau module bikin panic, yang mati VM-nya.
#
# Pakai:  bash run_vmtest.sh
# Hasil:  /tmp/vmtest.log  ->  baris VMTEST_RESULT=PASS/FAIL
set -e
DIR=/root/rkit4x/tools/vmtest
KO=/root/rkit4x/backend/legacy_4x/kernel/rkit4x.ko
KIMG=/boot/vmlinuz-$(uname -r)
LOG=/tmp/vmtest.log

cd "$DIR"
# bersihkan sisa: file tersembunyi dari getdents (hide=rkit4x.ko aktif di
# host) TIDAK terhapus oleh rm -rf biasa -> hapus via path langsung dulu
rm -f root/rkit4x.ko root/mod.ko 2>/dev/null || true
rm -rf root initramfs.img
: > "$LOG"

echo "[1/4] compile init (dynamic)" | tee -a "$LOG"
gcc -O2 -o init init.c
echo "  ldd:" | tee -a "$LOG"
ldd ./init | tee -a "$LOG"

echo "[2/4] susun initramfs" | tee -a "$LOG"
mkdir -p root/dev root/proc root/sys root/etc
cp init root/init
# NAMA FILE DIPENTING: host menjalankan rootkit dengan hide=rkit4x.ko ->
# getdents (find/ls) menyembunyikan file bernama rkit4x.ko DI HOST, jadi
# `find . | cpio` tak pernah mengarsipkannya. Pakai nama netral mod.ko
# (di dalam VM module belum load saat file dibaca, aman).
cp "$KO" root/mod.ko
chmod +x root/init
# bawa loader + libc (dynamic linking, pola dracut)
for p in $(ldd ./init | grep -oE '/[^ ]+'); do
	cp --parents "$p" root/
done
# ld.so.cache bantu resolver (opsional, kalau ada)
[ -f /etc/ld.so.cache ] && cp --parents /etc/ld.so.cache root/ || true
( cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9 > ../initramfs.img )
ls -la initramfs.img | tee -a "$LOG"

echo "[3/4] boot VM (TCG, panic=1 -> reboot -> qemu exit)" | tee -a "$LOG"
# -no-reboot: panic/reboot keluar dari qemu (tak hang). timeout jaring pengaman.
timeout 600 /usr/libexec/qemu-kvm \
	-machine accel=tcg -cpu max -m 512 -smp 1 \
	-kernel "$KIMG" -initrd "$DIR/initramfs.img" \
	-append "rdinit=/init console=ttyS0 panic=1 loglevel=4" \
	-nographic -no-reboot -monitor none \
	>> "$LOG" 2>&1 || echo "qemu exit rc=$?" >> "$LOG"

echo "[4/4] hasil" | tee -a "$LOG"
grep -E 'VMTEST_START|CHECK |VMTEST_RESULT|LOAD rc|KMSG|Kernel panic|BUG:' "$LOG" | tee -a "$LOG"
echo "DONE rc=$(grep -c 'VMTEST_RESULT=PASS' "$LOG")" >> "$LOG"
