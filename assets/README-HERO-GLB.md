# Hero GLB KayKit — TERHUBUNG (2026-12-13, belum publish)

Mode Jelajah NORMAL/ULTRA memakai model KayKit; HEMAT dan semua jalur
gagal-muat memakai hero prosedural Desa Kakang (fallback utama).

| Hero | Karakter KayKit | Senjata (handslot) | Attack | Skill |
|---|---|---|---|---|
| justin | Knight | sword_1handed (r) + shield_round (l) | Melee_1H_Attack_Chop | Melee_1H_Attack_Slice_Horizontal |
| sinta | Ranger | bow_withString (l) | Ranged_Bow_Release | Ranged_Magic_Shoot |
| bima | Barbarian | axe_2handed (r) | Melee_2H_Attack_Chop | Melee_2H_Attack_Slice |
| dewi | Mage | staff (r) | Ranged_Magic_Shoot | Ranged_Magic_Spellcasting |
| arka | Rogue_Hooded | dagger (r) + dagger (l) | Melee_Dualwield_Attack_Slice | Melee_Dualwield_Attack_Chop |

Klip bersama: idle `Idle_A` (sinta `Ranged_Bow_Idle`), walk `Walking_A`,
run `Running_A` (sinta `Running_HoldingBow`), jump `Jump_Full_Short`,
spin `Melee_2H_Attack_Spinning`, dash `Dodge_Forward`, hit `Hit_A`,
death `Death_A`. Klip sekali-putar di-timeScale agar pas durasi jurus
game (jump 0,74 dtk, spin 0,8, dash 0,44, attack/skill 0,62).
Hit/death belum punya pemicu gameplay di Mode Jelajah; mapping siap dan
bisa dipicu QA lewat `__jelajahHeroGLBPlay("hit"|"death")`.

## Cara muat (lazy, hemat kuota)

- Hanya saat Mode Jelajah dibuka kualitas NORMAL/ULTRA, dan hanya
  karakter hero **terpilih** (+ senjatanya): `assets/vendor/GLTFLoader.js`
  (three.js r128 resmi, MIT, ±97 KB) → `assets/hero-manifest.json` →
  1 GLB karakter (334–485 KB) → subset animasi → senjata (24–64 KB).
- Animasi: `kaykit/animations/KayKit_Rig_Medium_Animations_Subset.glb`
  493.244 B (gzip ±187 KB), 19 klip gameplay disubset dari gabungan
  77 klip `KayKit_Rig_Medium_Animations.glb` (2.191.636 B); data klip
  terverifikasi byte-identik dengan sumber. File 77 klip tetap disimpan
  sebagai sumber subset, tidak dimuat game.
- Ganti hero: karakter+senjata hero baru dimuat, klip animasi di-cache
  di memori (tidak unduh ulang). Browser/GitHub Pages meng-cache file
  statis antar sesi.
- **Quaternius UAL tidak dipakai**: rig 65 tulang tidak cocok dengan rig
  KayKit `Rig_Medium` 23 tulang (hanya `root` yang sama namanya).
  Animasi native KayKit rig-nya identik persis dengan karakternya.
- Senjata di `kaykit/weapons/*.glb`: repack `.gltf`+`.bin`+PNG resmi
  KayKit menjadi GLB (data tidak diubah), dipasang transform identitas
  ke `handslot.r/l` (GLTFLoader r128 men-sanitize nama jadi
  `handslotr/l`; kode menangani keduanya). Gagal muat senjata = hero
  tampil tanpa senjata.
- Skala dinormalisasi ke `targetHeight` manifest (2,0–2,2 unit),
  grounding minY=0, hadap +Z (sama dengan hero prosedural, rotationY 0).
  Naik naga: GLB disembunyikan, pose naik prosedural yang tampil.
- Cek status konsol: `__jelajahHeroGLB()` (state/character/weapons/
  clipMap/current), `__jelajahHeroMove()`.

## Lisensi & kredit

- KayKit Adventurers 2.0 FREE + Character Animations 1.1 FREE oleh
  **Kay Lousberg (www.kaylousberg.com)**, **CC0** — bebas personal/
  komersial, atribusi tidak wajib; kredit tetap dicantumkan di sheet
  Hero dalam game dan di sini. Teks lisensi: `kaykit/LICENSE-*.txt`.
  Sumber resmi & hash ZIP: `kaykit/README-CANDIDATE.md`.
- GLTFLoader: MIT, © 2010–2021 Three.js Authors
  (`vendor/LICENSE-three.txt`).
- Rogue.glb (non-hooded) ikut di repo tapi tidak dimuat game.

## Belum terverifikasi

Uji visual HP fisik (skala/grounding/hadap/senjata di tangan, FPS,
draw call ±10 main + ±10 shadow untuk hero GLB) — wajib sebelum publish.
