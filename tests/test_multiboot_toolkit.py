#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Unit & integration tests for the TB322FC (elden) multi-OS coexistence toolkit."""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
import uuid
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import elden_multiboot  # noqa: E402
from multiboot.boot_hook_elden import (  # noqa: E402
    ELDEN_RAMOOPS_BASE_U64,
    ERHAI_RAMOOPS_CONSOLE_U64,
    PARTITION_BYTES,
    STAGE0_META_MAGIC,
    V4_HEADER_BYTES,
    build_multiboot_boot_a,
    inspect_elden_boot_image,
    try_unhook_kernel,
)
from multiboot.doctor import audit_multiboot_bundle  # noqa: E402
from multiboot.gpt_planner import (  # noqa: E402
    BACKUP_GPT_BYTES,
    GPT_ENTRY_SIZE,
    GPT_HEADER_FMT,
    GPT_HEADER_SIZE,
    PRIMARY_GPT_BYTES,
    SECTOR_SIZE,
    USERDATA_FIRST_LBA,
    MultiBootSizing,
    carve_multiboot_gpt,
    inspect_lun0_gpt,
    load_protected_contract,
)
from multiboot.menu_builder import (  # noqa: E402
    generate_multiboot_unixnu_toml,
    set_default_in_toml,
    validate_unixnu_toml,
)
from multiboot.os_catalog import (  # noqa: E402
    GUID_ANDROID_USERDATA,
    GUID_EFI_SYSTEM,
    GUID_LINUX_FS,
    GUID_MACOS_NVRAM,
    GUID_MS_BASIC_DATA,
    normalize_systems,
)

BOARD_TOML = REPO_ROOT / "boards/elden/board.toml"


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def make_synthetic_stock_lun0_gpt(total_sectors: int = 123_871_232, num_entries: int = 32) -> bytes:
    """Build a valid TB322FC stock LUN0 primary GPT (24 KiB) matching boards/elden/board.toml."""
    prot = load_protected_contract(BOARD_TOML)
    last_usable = total_sectors - 6
    backup_lba = total_sectors - 1
    disk_guid = uuid.UUID("11223344-5566-7788-99aa-bbccddeeff00")

    entries = bytearray(4 * SECTOR_SIZE)
    for item in prot:
        idx0 = item["number"] - 1
        tguid = uuid.uuid5(uuid.NAMESPACE_DNS, f"elden.type.{item['name']}")
        uguid = uuid.uuid5(uuid.NAMESPACE_DNS, f"elden.uniq.{item['name']}")
        name_raw = item["name"].encode("utf-16-le").ljust(72, b"\x00")
        entries[idx0 * GPT_ENTRY_SIZE : (idx0 + 1) * GPT_ENTRY_SIZE] = struct.pack(
            "<16s16sQQQ72s", tguid.bytes_le, uguid.bytes_le, item["first"], item["last"], 0, name_raw
        )

    # sda16 userdata
    ud_type = uuid.UUID(GUID_ANDROID_USERDATA)
    ud_uniq = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    ud_name = "userdata".encode("utf-16-le").ljust(72, b"\x00")
    entries[15 * GPT_ENTRY_SIZE : 16 * GPT_ENTRY_SIZE] = struct.pack(
        "<16s16sQQQ72s", ud_type.bytes_le, ud_uniq.bytes_le, USERDATA_FIRST_LBA, last_usable, 0, ud_name
    )

    entries_crc = _crc32(bytes(entries[: num_entries * GPT_ENTRY_SIZE]))
    hdr_wo_crc = struct.pack(
        GPT_HEADER_FMT,
        b"EFI PART", 0x00010000, GPT_HEADER_SIZE, 0, 0,
        1, backup_lba, 6, last_usable, disk_guid.bytes_le, 2, num_entries, GPT_ENTRY_SIZE, entries_crc,
    )
    hdr_crc = _crc32(hdr_wo_crc)
    hdr = (hdr_wo_crc[:16] + struct.pack("<I", hdr_crc) + hdr_wo_crc[20:]).ljust(SECTOR_SIZE, b"\x00")

    mbr = bytearray(SECTOR_SIZE)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + hdr + bytes(entries)


def make_synthetic_stage0() -> bytes:
    """Build a structurally valid Stage 0 template binary (aligned STAGE0-META-V1 + 8 KiB stack)."""
    code = bytearray(144)
    # 16-byte aligned STAGE0-META-V1 marker + 256 zero bytes + 8192 zero stack bytes + padding
    return bytes(code) + STAGE0_META_MAGIC + (b"\x00" * (256 + 8192 + 128))


def make_synthetic_bootshim(*, poison_erhai: bool = False) -> bytes:
    """Build a synthetic ARM64 BootShim + UEFI FD blob."""
    shim_head = bytearray(4096)
    shim_head[128:143] = b"UEFI SHIM armed"
    if poison_erhai:
        shim_head[256:264] = ERHAI_RAMOOPS_CONSOLE_U64
    else:
        shim_head[256:264] = ELDEN_RAMOOPS_BASE_U64
    fd = bytearray(65536)
    fd[40:44] = b"_FVH"
    total = len(shim_head) + len(fd)
    struct.pack_into("<IIQQQ", shim_head, 0, 0xD503201F, 0x14000010, 0, total, 0x8)
    shim_head[56:60] = b"ARMd"
    return bytes(shim_head) + bytes(fd)


def make_synthetic_android_v4_boot() -> tuple[bytes, bytes]:
    """Build a synthetic stock Android GKI v4 boot_a image and return (boot_v4_bytes, orig_kernel)."""
    klen = 256 * 1024
    kern = bytearray(klen)
    orig_code1 = 0x14000040  # b +0x100
    struct.pack_into("<IIQQQ", kern, 0, 0xFA405A4D, orig_code1, 0, klen, 0xA)
    kern[56:60] = b"ARMd"
    # Deterministic payload body so byte-exact unhooking is verified
    for off in range(64, klen, 64):
        kern[off : off + 4] = struct.pack("<I", off)
    hdr = bytearray(4096)
    struct.pack_into("<8sIIII16sI", hdr, 0, b"ANDROID!", klen, 0, 0, V4_HEADER_BYTES, b"\x00" * 16, 4)
    return bytes(hdr) + bytes(kern), bytes(kern)


class TestOsCatalogAndTiers(unittest.TestCase):
    def test_tier_gating_blocks_experimental_and_research_without_flags(self):
        self.assertEqual(normalize_systems(["android", "macos", "ubuntu"]), ("macos", "linux", "android"))
        with self.assertRaises(ValueError):
            normalize_systems(["macos", "ipados"])
        with self.assertRaises(ValueError):
            normalize_systems(["macos", "windows"])
        self.assertEqual(
            normalize_systems(["win11", "ios", "android", "linux", "macos"], allow_experimental=True, allow_research=True),
            ("macos", "linux", "android", "ipados", "windows"),
        )


class TestMultiBootGptPlanner(unittest.TestCase):
    def test_triple_boot_512gb_and_256gb_carve_redlines(self):
        for sectors, expected_sku in ((247_742_464, "1TB"), (123_871_232, "512GB"), (61_400_000, "256GB")):
            stock = make_synthetic_stock_lun0_gpt(total_sectors=sectors)
            res = carve_multiboot_gpt(
                stock,
                ["android", "linux", "macos"],
                sizing=MultiBootSizing(shared_gib=16),
            )
            self.assertEqual(len(res["primary_blob"]), PRIMARY_GPT_BYTES)
            self.assertEqual(len(res["backup_blob"]), BACKUP_GPT_BYTES)
            # Protected sda1..sda15 MUST be 100% byte-identical
            self.assertEqual(
                res["primary_blob"][2 * SECTOR_SIZE : 2 * SECTOR_SIZE + 15 * GPT_ENTRY_SIZE],
                stock[2 * SECTOR_SIZE : 2 * SECTOR_SIZE + 15 * GPT_ENTRY_SIZE],
            )
            lay = res["layout"]
            self.assertEqual(lay["sku_guess"], expected_sku)
            by_name = lay["by_name"]
            self.assertEqual(by_name["macos_esp"]["type_guid"], GUID_EFI_SYSTEM)
            self.assertGreaterEqual(by_name["macos_esp"]["start_sector"], 6_000_000)
            self.assertEqual(by_name["macos_nvram"]["type_guid"], GUID_MACOS_NVRAM)
            self.assertEqual(by_name["macos_nvram"]["size_mib"], 8)
            self.assertIn("shared_data", by_name)
            self.assertEqual(by_name["shared_data"]["type_guid"], GUID_LINUX_FS)
            self.assertNotEqual(by_name["shared_data"]["type_guid"], GUID_MS_BASIC_DATA)
            self.assertGreater(by_name["macos"]["macos_disk_size_mib"], 60_000)
            # Only ONE EF00 partition and ZERO 0700 partitions on LUN0 (Pitfall #115)
            ef00 = [p["name"] for p in res["inspected"]["partitions"] if p["type_guid"] == GUID_EFI_SYSTEM]
            self.assertEqual(ef00, ["macos_esp"])
            ms_basic = [p["name"] for p in res["inspected"]["partitions"] if p["type_guid"] == GUID_MS_BASIC_DATA]
            self.assertEqual(ms_basic, [])

    def test_all_5os_lab_fits_inside_stock_32_gpt_entries_on_512gb(self):
        stock = make_synthetic_stock_lun0_gpt(total_sectors=123_871_232, num_entries=32)
        res = carve_multiboot_gpt(
            stock,
            ["android", "linux", "macos", "ipados", "windows"],
            sizing=MultiBootSizing(
                android_gib=64,
                linux_gib=64,
                ipados_gib=48,
                windows_gib=80,
                shared_gib=16,
            ),
            allow_experimental=True,
            allow_research=True,
        )
        names = [p["name"] for p in res["layout"]["partitions"]]
        self.assertEqual(
            names,
            ["userdata", "macos_esp", "macos_nvram", "linux_rootfs", "ipados", "windows_msr", "windows", "shared_data", "macos"],
        )
        self.assertLessEqual(len(res["inspected"]["partitions"]), 32)
        self.assertGreaterEqual(res["layout"]["by_name"]["macos"]["size_gib"], 160.0)

    def test_all_5os_on_256gb_rejected_cleanly_for_insufficient_capacity(self):
        stock_256 = make_synthetic_stock_lun0_gpt(total_sectors=61_400_000)
        with self.assertRaises(ValueError):
            carve_multiboot_gpt(
                stock_256,
                ["android", "linux", "macos", "ipados", "windows"],
                allow_experimental=True,
                allow_research=True,
            )

    def test_tampered_protected_sda1_is_rejected(self):
        stock = bytearray(make_synthetic_stock_lun0_gpt())
        # Corrupt sda1 first_lba (offset 2*4096 + 32) and recompute CRCs
        struct.pack_into("<Q", stock, 2 * SECTOR_SIZE + 32, 7)
        ecrc = _crc32(bytes(stock[2 * SECTOR_SIZE : 2 * SECTOR_SIZE + 32 * GPT_ENTRY_SIZE]))
        struct.pack_into("<I", stock, SECTOR_SIZE + 88, ecrc)
        struct.pack_into("<I", stock, SECTOR_SIZE + 16, 0)
        hcrc = _crc32(bytes(stock[SECTOR_SIZE : SECTOR_SIZE + GPT_HEADER_SIZE]))
        struct.pack_into("<I", stock, SECTOR_SIZE + 16, hcrc)
        with self.assertRaises(ValueError) as ctx:
            inspect_lun0_gpt(bytes(stock))
        self.assertIn("REDLINE MISMATCH", str(ctx.exception))

    def test_keep_existing_blocks_shifting_carved_partitions(self):
        stock = make_synthetic_stock_lun0_gpt()
        first = carve_multiboot_gpt(stock, ["android", "macos"], sizing=MultiBootSizing(android_gib=64))
        # Identical layout with keep_existing=True succeeds and preserves unique GUIDs
        same = carve_multiboot_gpt(
            first["primary_blob"], ["android", "macos"], sizing=MultiBootSizing(android_gib=64), keep_existing=True
        )
        self.assertEqual(
            same["layout"]["by_name"]["macos"]["unique_guid"],
            first["layout"]["by_name"]["macos"]["unique_guid"],
        )
        # Changing android_gib shifts macos_esp and MUST be rejected
        with self.assertRaises(ValueError):
            carve_multiboot_gpt(
                first["primary_blob"], ["android", "macos"], sizing=MultiBootSizing(android_gib=128), keep_existing=True
            )


class TestMenuBuilder(unittest.TestCase):
    def test_triple_boot_and_5os_menu_invariants(self):
        toml_3 = generate_multiboot_unixnu_toml(["android", "linux", "macos"])
        v3 = validate_unixnu_toml(toml_3)
        self.assertTrue(v3["passed"], v3)
        self.assertIn("/EFI/UniXNU/Ext4Dxe.efi", v3["summary"]["driver_paths"])
        self.assertEqual(v3["summary"]["default"], "macos")

        # Update default in place
        toml_3_lin = set_default_in_toml(toml_3, "linux")
        self.assertEqual(validate_unixnu_toml(toml_3_lin)["summary"]["default"], "linux")

        # 5-OS menu now supports theme='picker' (upgraded PICKER_MAX_OS=6 on 3040x1904 rotated GOP)
        toml_5 = generate_multiboot_unixnu_toml(
            ["android", "linux", "macos", "ipados", "windows"],
            allow_experimental=True,
            allow_research=True,
        )
        v5 = validate_unixnu_toml(toml_5)
        self.assertTrue(v5["passed"], v5)
        self.assertEqual(v5["summary"]["theme"], "picker")
        self.assertGreaterEqual(len(v5["warnings"]), 2)

        # >6 OS cards (e.g. 7 synthetic entries) must still be rejected for theme='picker'
        too_many_picker = (
            'version = 1\n[boot]\ndefault = "os1"\ntimeout = 5\nfallback_timeout = 15\n'
            '[ui]\ntheme = "picker"\n'
            + "".join(
                f'[[entry]]\nid = "os{i}"\ntitle = "OS {i}"\ntype = "efi"\npath = "/EFI/os{i}.efi"\n'
                for i in range(1, 8)
            )
        )
        v_over = validate_unixnu_toml(too_many_picker)
        self.assertFalse(v_over["passed"])
        self.assertTrue(any("PICKER_MAX_OS=6" in e for e in v_over["errors"]))

    def test_picker_defaults_to_chinese_with_recovery_and_edl_utilities(self):
        text = generate_multiboot_unixnu_toml(["macos", "android"])
        doc = tomllib.loads(text)
        self.assertEqual(doc["ui"]["lang"], "zh")
        self.assertEqual(doc["ui"]["theme"], "picker")
        by_id = {e["id"]: e for e in doc["entry"]}
        self.assertEqual(list(by_id), ["macos", "android", "reset", "shutdown", "fastboot", "recovery", "edl"])
        for action in ("reset", "shutdown", "fastboot", "recovery", "edl"):
            self.assertEqual(by_id[action]["type"], "action")
            self.assertEqual(by_id[action]["action"], action)
        self.assertEqual(by_id["recovery"]["title"], "Recovery")
        self.assertEqual(by_id["edl"]["title"], "EDL 9008")
        check = validate_unixnu_toml(text)
        self.assertTrue(check["passed"], check)
        # Utilities are not operating systems: the picker's 6-OS cap still counts only macOS and Android.
        self.assertEqual(check["summary"]["os_ids"], ["macos", "android"])

        en = tomllib.loads(generate_multiboot_unixnu_toml(["macos"], lang="en"))
        self.assertEqual(en["ui"]["lang"], "en")  # switching control survives; English remains selectable

    def test_validator_catches_watchdog_timeout_and_missing_ext4(self):
        bad_timeout = (
            'version = 1\n[boot]\ndefault = "macos"\ntimeout = 5\nfallback_timeout = 25\n'
            '[[entry]]\nid = "macos"\ntitle = "macOS"\ntype = "xnu"\npath = "/EFI/DARWIN/BOOT.BIN"\n'
        )
        self.assertFalse(validate_unixnu_toml(bad_timeout)["passed"])

        bad_linux = (
            'version = 1\n[boot]\ndefault = "linux"\ntimeout = 5\nfallback_timeout = 15\n'
            '[[entry]]\nid = "linux"\ntitle = "Linux"\ntype = "linux"\nvolume = "linux_rootfs"\n'
            'path = "/boot/elden/vmlinuz"\ninitrd = "/boot/elden/initrd.img"\ndtb = "/boot/elden/dtb"\nargs_file = "/boot/elden/cmdline"\n'
        )
        res = validate_unixnu_toml(bad_linux)
        self.assertFalse(res["passed"])
        self.assertTrue(any("Ext4Dxe.efi" in e for e in res["errors"]))


class TestBootHookAndDoctorE2E(unittest.TestCase):
    def test_pitfall118_doctor_audits_existing_sparse_pair(self):
        import prepare_stage2b as stage

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle = root / "bundle"
            gpt = root / "gpt.bin"
            gpt.write_bytes(make_synthetic_stock_lun0_gpt())
            boot = root / "BOOT.BIN"
            boot.write_bytes(b"fixture")
            rc = elden_multiboot.main([
                "stage", "--preset", "android-macos", "--android-gib", "256", "--shared-gib", "0",
                "--gpt-main", str(gpt), "--out-dir", str(bundle), "--boot-bin", str(boot),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(audit_multiboot_bundle(bundle)["passed"])
            strict = audit_multiboot_bundle(bundle, require_user_payloads=True)
            self.assertTrue(any("missing disk.sparse" in err for err in strict["errors"]))

            layout = json.loads((bundle / "layout_summary.json").read_text())
            sectors = layout["by_name"]["macos"]["num_sectors"]
            raw, body, header = root / "disk.img", bundle / "disk.sparse", bundle / "disk-header.sparse"
            raw.write_bytes(bytes(4096))
            stage.write_android_sparse_pair(raw, body, header, partition_sectors=sectors)
            valid = audit_multiboot_bundle(bundle, require_user_payloads=True)
            self.assertTrue(valid["passed"], valid["errors"])
            for key in ("body_max_dont_care_blocks", "header_max_dont_care_blocks"):
                self.assertEqual(valid["store_sparse"][key], stage.MAX_DONT_CARE_PAGES)

            # Reproduce the old writer by merging the trailing holes after the leading RAW chunk.
            for path in (body, header):
                original = path.read_bytes()
                raw_blocks, raw_size = struct.unpack_from("<II", original, 32)
                legacy = bytearray(original[:28 + raw_size])
                struct.pack_into("<I", legacy, 20, 2)
                legacy.extend(struct.pack("<HHII", stage.CHUNK_TYPE_DONT_CARE, 0, sectors - raw_blocks, 12))
                path.write_bytes(legacy)
                errors = audit_multiboot_bundle(bundle)["errors"]
                self.assertTrue(any("#118" in err and path.name in err for err in errors), errors)
                path.write_bytes(original)

            header.unlink()
            self.assertFalse(audit_multiboot_bundle(bundle)["passed"])
            stage.write_android_sparse_pair(raw, body, header, partition_sectors=sectors - 1)
            errors = audit_multiboot_bundle(bundle)["errors"]
            self.assertTrue(any("target macos partition" in err for err in errors), errors)

    def test_hook_unhook_roundtrip_and_pitfall71_blocking(self):
        stage0 = make_synthetic_stage0()
        good_shim = make_synthetic_bootshim(poison_erhai=False)
        bad_shim = make_synthetic_bootshim(poison_erhai=True)
        android_v4, orig_kern = make_synthetic_android_v4_boot()

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            stock_boot = tdir / "stock_boot_a.img"
            stock_boot.write_bytes(android_v4)
            out_boot = tdir / "boot-hooked.img"

            # Pitfall #71: OnePlus erhai ramoops MUST be blocked
            with self.assertRaises(ValueError) as ctx:
                build_multiboot_boot_a(
                    stage0_bytes=stage0,
                    bootshim_uefi_bytes=bad_shim,
                    out_path=out_boot,
                    android_boot_path=stock_boot,
                    unsigned_avb=True,
                )
            self.assertIn("PITFALL #71", str(ctx.exception))

            # Clean TB322FC Stage 0 + Android hook -> exact 96 MiB AVB NONE + GKI v4
            rep = build_multiboot_boot_a(
                stage0_bytes=stage0,
                bootshim_uefi_bytes=good_shim,
                out_path=out_boot,
                android_boot_path=stock_boot,
                unsigned_avb=True,
            )
            self.assertTrue(rep["passed"], rep)
            self.assertEqual(rep["total_bytes"], PARTITION_BYTES)
            self.assertEqual(rep["boot_header_version"], 4)
            self.assertTrue(rep["have_android"])
            self.assertEqual(rep["stage0_meta"]["mailbox_base"], 0x9CB00000)
            self.assertEqual(rep["stage0_meta"]["sdam_offset"], 0x50)

            # Idempotent re-hook produces byte-identical output
            out_rehook = tdir / "boot-rehooked.img"
            build_multiboot_boot_a(
                stage0_bytes=stage0,
                bootshim_uefi_bytes=good_shim,
                out_path=out_rehook,
                android_boot_path=out_boot,
                unsigned_avb=True,
            )
            self.assertEqual(out_boot.read_bytes(), out_rehook.read_bytes())

            # Unhook recovers 100% byte-identical original Android kernel
            body = out_boot.read_bytes()[: rep["payload_bytes"]]
            ksz = struct.unpack_from("<I", body, 8)[0]
            unh = try_unhook_kernel(body[4096 : 4096 + ksz])
            self.assertIsNotNone(unh)
            self.assertEqual(hashlib.sha256(unh["orig_kernel"]).hexdigest(), hashlib.sha256(orig_kern).hexdigest())

    def test_route1_locked_bl_rsa4096_avb_signing_and_rollback_inheritance(self):
        from unittest import mock
        import multiboot.boot_hook_elden as bhe

        priv = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        sign_mod = bhe._load_sign_module()
        pk_sha1 = hashlib.sha1(sign_mod.encode_avb_pubkey(priv.public_key())).hexdigest()

        stage0 = make_synthetic_stage0()
        shim = make_synthetic_bootshim()
        android_v4, _ = make_synthetic_android_v4_boot()

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            key_path = tdir / "ephemeral_rsa4096.pem"
            key_path.write_bytes(pem)
            raw_ref = tdir / "raw_ref.img"
            raw_ref.write_bytes(android_v4)

            # Build a synthetic signed stock reference boot_a with rollback_index=1738713600 (.073/.259)
            stock_ref = tdir / "stock_ref_signed.img"
            with mock.patch.object(sign_mod, "EXPECTED_PUBKEY_SHA1", pk_sha1):
                # Craft an initial signed reference via sign_mod internals
                payload = android_v4
                orig_size = len(payload)
                vb_off = sign_mod.round_up(orig_size, 4096)
                salt = b"\x11" * 32
                desc = (
                    sign_mod.make_hash_desc("boot", payload, salt)
                    + sign_mod.make_prop_desc("com.android.build.boot.os_version", "16")
                )
                pk_blob = sign_mod.encode_avb_pubkey(priv.public_key())
                aux_raw = desc + pk_blob
                aux_sz = sign_mod.round_up(len(aux_raw), 64)
                aux = aux_raw.ljust(aux_sz, b"\x00")
                auth_sz = sign_mod.round_up(32 + 512, 64)
                header = struct.pack(
                    ">4sIIQQIQQQQQQQQQQQII48s80s",
                    b"AVB0", 1, 0, auth_sz, aux_sz, 2,
                    0, 32, 32, 512, len(desc), len(pk_blob), 0, 0, 0, len(desc),
                    1738713600, 0, 0, b"avbtool 1.3.0".ljust(48, b"\x00"), b"\x00" * 80,
                )
                signed_payload = header + aux
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import padding
                sig = priv.sign(signed_payload, padding.PKCS1v15(), hashes.SHA256())
                vb = header + (hashlib.sha256(signed_payload).digest() + sig).ljust(auth_sz, b"\x00") + aux
                footer = struct.pack(">4sIIQQQ28s", b"AVBf", 1, 0, orig_size, vb_off, len(vb), b"\x00" * 28)
                ref_img = bytearray(PARTITION_BYTES)
                ref_img[:orig_size] = payload
                ref_img[vb_off : vb_off + len(vb)] = vb
                ref_img[-64:] = footer
                stock_ref.write_bytes(bytes(ref_img))

                out_signed = tdir / "boot-multiboot-route1.img"
                with mock.patch.object(bhe, "_load_sign_module", return_value=sign_mod):
                    rep = build_multiboot_boot_a(
                        stage0_bytes=stage0,
                        bootshim_uefi_bytes=shim,
                        out_path=out_signed,
                        android_boot_path=stock_ref,
                        avb_key_path=key_path,
                        reference_boot_path=stock_ref,
                        match_reference_rollback=True,
                    )
                self.assertTrue(rep["passed"], rep)
                self.assertEqual(rep["sealing_mode"], "avb_rsa4096_locked_bl")
                ver = sign_mod.inspect_avb_boot(out_signed, expected_rollback_index=1738713600)
                self.assertTrue(ver["passed"], ver)
                self.assertTrue(ver["signature_valid"])
                self.assertTrue(ver["payload_hash_valid"])
                self.assertEqual(ver["rollback_index"], 1738713600)
                self.assertEqual(ver["props"].get("com.android.build.boot.os_version"), "16")

    def test_full_cli_stage_and_doctor_with_negative_counterexamples(self):
        stock_gpt = make_synthetic_stock_lun0_gpt()
        stage0 = make_synthetic_stage0()
        shim = make_synthetic_bootshim()
        android_v4, _ = make_synthetic_android_v4_boot()

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            p_gpt = tdir / "gpt_main0.bin"
            p_s0 = tdir / "stage0.bin"
            p_uefi = tdir / "uefi.bin"
            p_and = tdir / "boot_a.img"
            p_ux = tdir / "UniXNU.efi"
            p_ext4 = tdir / "Ext4Dxe.efi"
            p_gpt.write_bytes(stock_gpt)
            p_s0.write_bytes(stage0)
            p_uefi.write_bytes(shim)
            p_and.write_bytes(android_v4)
            p_ux.write_bytes(b"MZ" + b"\x00" * 256)
            p_ext4.write_bytes(b"MZ" + b"\x00" * 256)

            bundle = tdir / "tripleboot"
            rc = elden_multiboot.main([
                "stage",
                "--preset", "android-linux-macos",
                "--gpt-main", str(p_gpt),
                "--stage0", str(p_s0),
                "--uefi", str(p_uefi),
                "--unixnu-efi", str(p_ux),
                "--ext4-dxe", str(p_ext4),
                "--android-boot", str(p_and),
                "--unsigned-avb",
                "--shared-gib", "16",
                "--out-dir", str(bundle),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((bundle / "MULTIBOOT_RUNBOOK.md").is_file())
            self.assertTrue((bundle / "linux_kit/elden-linux-boot-healthy.service").is_file())

            # Doctor passes cleanly on valid bundle
            doc = audit_multiboot_bundle(bundle)
            self.assertTrue(doc["passed"], doc)

            # Issue #17: verify_release.py --custom-gpt must accept the emitted GPT metadata and Stage 2B XMLs
            import tomllib as _tomllib
            import verify_release as _vr
            _cfg = _tomllib.loads((REPO_ROOT / "config/elden_config.toml").read_text(encoding="utf-8"))
            e_gpt, _ = _vr.check_qdl_xml(bundle / "flash_gpt0_multiboot.xml", _cfg, custom_gpt=True)
            self.assertEqual(e_gpt, [], f"verify_release --custom-gpt rejected flash_gpt0_multiboot.xml: {e_gpt}")
            e_s2b, _ = _vr.check_qdl_xml(
                bundle / "flash_stage2b_multiboot.xml", _cfg, allow_boot_a=True, custom_gpt=True
            )
            self.assertEqual(e_s2b, [], f"verify_release --custom-gpt rejected flash_stage2b_multiboot.xml: {e_s2b}")

            # Negative counterexample 1: deleting Ext4Dxe.efi breaks Linux ESP verification
            (bundle / "esp_root/EFI/UniXNU/Ext4Dxe.efi").unlink()
            doc_no_ext4 = audit_multiboot_bundle(bundle)
            self.assertFalse(doc_no_ext4["passed"])
            self.assertTrue(any("Ext4Dxe.efi" in e for e in doc_no_ext4["errors"]))
            (bundle / "esp_root/EFI/UniXNU/Ext4Dxe.efi").write_bytes(b"MZ" + b"\x00" * 256)

            # Negative counterexample 2: XML overlapping protected sda15 LBA 5,972,391 MUST fail
            evil_xml = bundle / "evil_redline.xml"
            evil_xml.write_text(
                '<?xml version="1.0" ?><data>'
                '<program SECTOR_SIZE_IN_BYTES="4096" file_sector_offset="0" filename="x.bin" '
                'label="macos_esp" num_partition_sectors="10" physical_partition_number="0" start_sector="5972390"/>'
                "</data>\n",
                encoding="utf-8",
            )
            doc_evil = audit_multiboot_bundle(bundle)
            self.assertFalse(doc_evil["passed"])
            self.assertTrue(any("REDLINE VIOLATION" in e for e in doc_evil["errors"]))
            evil_xml.unlink()

            # Negative counterexample 3: boot_a with have_android=0 while unixnu.toml has android MUST fail
            build_multiboot_boot_a(
                stage0_bytes=stage0,
                bootshim_uefi_bytes=shim,
                out_path=bundle / "boot-elden-multiboot-unlocked.img",
                android_boot_path=None,
                unsigned_avb=True,
            )
            doc_no_and = audit_multiboot_bundle(bundle)
            self.assertFalse(doc_no_and["passed"])
            self.assertTrue(any("have_android=0" in e for e in doc_no_and["errors"]))

            # Negative counterexample 4: undersized EFI/UniXNU/touch.bin MUST fail doctor
            (bundle / "esp_root/EFI/UniXNU/touch.bin").write_bytes(b"\x00" * 1024)
            doc_bad_touch = audit_multiboot_bundle(bundle)
            self.assertFalse(doc_bad_touch["passed"])
            self.assertTrue(any("touch.bin" in e for e in doc_bad_touch["errors"]))

            # Valid TB322FC-sized touch.bin passes esp_touch_fw check
            (bundle / "esp_root/EFI/UniXNU/touch.bin").write_bytes(b"\xAA" * 253952)
            # Re-hook Android back so bundle passes completely
            build_multiboot_boot_a(
                stage0_bytes=stage0,
                bootshim_uefi_bytes=shim,
                out_path=bundle / "boot-elden-multiboot-unlocked.img",
                android_boot_path=p_and,
                unsigned_avb=True,
            )
            doc_touch_ok = audit_multiboot_bundle(bundle)
            self.assertTrue(doc_touch_ok["passed"], doc_touch_ok)
            self.assertTrue(any(c["check"] == "esp_touch_fw" and c["passed"] for c in doc_touch_ok["checks"]))

    def test_5os_ipados_and_windows_scaffolding_and_touch_fw_cli(self):
        stock = make_synthetic_stock_lun0_gpt()
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            gpt_p = tdir / "gpt_main0.bin"
            gpt_p.write_bytes(stock)
            touch_p = tdir / "novatek_ts_csot_3k_fw.bin"
            touch_p.write_bytes(b"\x5A" * 253952)
            ext4_p = tdir / "Ext4Dxe.efi"
            ext4_p.write_bytes(b"MZ" + b"\x00" * 256)
            bundle = tdir / "lab5os"
            rc = elden_multiboot.main([
                "stage",
                "--preset", "all-5os-lab",
                "--allow-experimental",
                "--allow-research",
                "--gpt-main", str(gpt_p),
                "--ext4-dxe", str(ext4_p),
                "--touch-fw", str(touch_p),
                "--lang", "zh",
                "--out-dir", str(bundle),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((bundle / "esp_root/EFI/UniXNU/touch.bin").is_file())
            self.assertTrue((bundle / "esp_root/EFI/IPADOS/unixnu-ipados.toml.example").is_file())
            self.assertTrue((bundle / "esp_root/EFI/Microsoft/Boot/README_WOA_BLOCKERS.md").is_file())
            toml_txt = (bundle / "esp_root/EFI/UniXNU/unixnu.toml").read_text(encoding="utf-8")
            self.assertIn('theme = "picker"', toml_txt)
            self.assertIn('lang = "zh"', toml_txt)
            doc_5os = audit_multiboot_bundle(bundle)
            self.assertTrue(doc_5os["passed"], doc_5os)
            self.assertTrue(any("PITFALL #115" in w for w in doc_5os["warnings"]), doc_5os["warnings"])

    def test_pitfall115_blocks_lun0_0700_spss_conflict_and_stages_sensors_pack(self):
        stock = make_synthetic_stock_lun0_gpt()
        stage0 = make_synthetic_stage0()
        shim = make_synthetic_bootshim()
        android_v4, _ = make_synthetic_android_v4_boot()

        # Build a minimal valid SSCPACK1 sensor pack for --sensors-pack regression (Issue #31: REPO_ROOT NameError)
        import elden_sensor_pack as esp_mod  # noqa: E402

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            vendor_dir = tdir / "vendor_a"
            (vendor_dir / "etc/sensors/config").mkdir(parents=True)
            (vendor_dir / "etc/sensors/sns_reg_config").write_text("version=1\n", encoding="utf-8")
            (vendor_dir / "etc/sensors/config/json.lst").write_text("test.json\n", encoding="utf-8")
            (vendor_dir / "etc/sensors/config/test.json").write_text("{}\n", encoding="utf-8")
            sensors_pack = tdir / "erhai-sensors.pack"
            esp_mod.build_elden_sensor_pack(vendor_sensors_root=vendor_dir / "etc/sensors", out_path=sensors_pack)

            p_gpt = tdir / "gpt_main0.bin"
            p_s0 = tdir / "stage0.bin"
            p_uefi = tdir / "uefi.bin"
            p_and = tdir / "boot_a.img"
            p_gpt.write_bytes(stock)
            p_s0.write_bytes(stage0)
            p_uefi.write_bytes(shim)
            p_and.write_bytes(android_v4)

            bundle = tdir / "dualboot-shared"
            rc = elden_multiboot.main([
                "stage",
                "--preset", "android-macos",
                "--gpt-main", str(p_gpt),
                "--stage0", str(p_s0),
                "--uefi", str(p_uefi),
                "--android-boot", str(p_and),
                "--unsigned-avb",
                "--android-gib", "192",
                "--shared-gib", "32",
                "--sensors-pack", str(sensors_pack),
                "--out-dir", str(bundle),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((bundle / "esp_root/EFI/DARWIN/erhai-sensors.pack").is_file())
            lay = json.loads((bundle / "layout_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(lay["by_name"]["shared_data"]["type_guid"], GUID_LINUX_FS)
            doc_ok = audit_multiboot_bundle(bundle)
            self.assertTrue(doc_ok["passed"], doc_ok)
            self.assertTrue(
                any(c["check"] == "gpt_no_0700_spss_conflict" and c["passed"] for c in doc_ok["checks"]),
                doc_ok["checks"],
            )

            # Negative counterexample: mutate sda19 shared_data Type GUID in primary GPT to 0700 (EBD0A0A2-...)
            pri_path = bundle / "gpt0_multiboot_primary.bin"
            pri = bytearray(pri_path.read_bytes())
            num_entries = struct.unpack_from("<I", pri, SECTOR_SIZE + 80)[0]
            # sda19 is 0-based index 18
            entry_off = 2 * SECTOR_SIZE + 18 * GPT_ENTRY_SIZE
            pri[entry_off : entry_off + 16] = uuid.UUID(GUID_MS_BASIC_DATA).bytes_le
            ecrc = _crc32(bytes(pri[2 * SECTOR_SIZE : 2 * SECTOR_SIZE + num_entries * GPT_ENTRY_SIZE]))
            struct.pack_into("<I", pri, SECTOR_SIZE + 88, ecrc)
            struct.pack_into("<I", pri, SECTOR_SIZE + 16, 0)
            hcrc = _crc32(bytes(pri[SECTOR_SIZE : SECTOR_SIZE + GPT_HEADER_SIZE]))
            struct.pack_into("<I", pri, SECTOR_SIZE + 16, hcrc)
            pri_path.write_bytes(bytes(pri))

            doc_bad = audit_multiboot_bundle(bundle)
            self.assertFalse(doc_bad["passed"])
            self.assertTrue(
                any("gpt_no_0700_spss_conflict" in e and "PITFALL #115" in e for e in doc_bad["errors"]),
                doc_bad["errors"],
            )

    def test_privacy_and_spdx_compliance_on_multiboot_files(self):
        import re
        import check_docs_and_pitfalls as cdp

        targets = [
            REPO_ROOT / "docs/MULTI_OS_COEXISTENCE_SPEC.md",
            REPO_ROOT / "scripts/elden_multiboot.py",
            *sorted((REPO_ROOT / "scripts/multiboot").glob("*.py")),
            Path(__file__),
        ]
        for fpath in targets:
            txt = fpath.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: BSD-2-Clause-Patent", txt, f"Missing SPDX in {fpath}")
            for pat, desc in cdp.PRIVACY_GENERIC_PATTERNS:
                self.assertIsNone(pat.search(txt), f"Privacy violation ({desc}) in {fpath}")
            for tok in set(re.findall(r"[A-Za-z0-9_./:-]{3,}", txt)):
                h = hashlib.sha256(tok.encode("utf-8")).hexdigest()[:16]
                self.assertNotIn(h, cdp.PRIVACY_TOKEN_SHA256_PREFIXES, f"Redlined privacy token in {fpath}")

        # Also verify every markdown link & scripts/elden_multiboot.py CLI flag in our spec
        spec_md = REPO_ROOT / "docs/MULTI_OS_COEXISTENCE_SPEC.md"
        link_errs = cdp.check_markdown_links(spec_md, REPO_ROOT)
        self.assertEqual(link_errs, [], f"Broken markdown links: {link_errs}")
        flag_map = cdp.collect_script_cli_flags(REPO_ROOT)
        flag_errs = cdp.check_markdown_cli_flags(spec_md, REPO_ROOT, flag_map)
        self.assertEqual(flag_errs, [], f"Invalid CLI flags in spec: {flag_errs}")


if __name__ == "__main__":
    unittest.main()
